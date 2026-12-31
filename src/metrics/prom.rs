//! Prometheus metrics integration for TLSChecker.
//!
//! This module provides functionality to export TLS certificate metrics to
//! a Prometheus Push Gateway for monitoring and alerting.
//!
//! # Exported Metrics
//!
//! - `tlschecker_days_before_expired` - Days until certificate expiration (gauge)
//! - `tlschecker_hours_before_expired` - Hours until certificate expiration (gauge)
//! - `tlschecker_revocation_status` - Certificate revocation status (gauge)
//! - `tlschecker_grade_score` - TLS configuration grade score, only when grading ran (gauge)
//! - `tlschecker_verdict` - Host status: 0 healthy, 1 warning, 2 critical — the same
//!   `tlschecker::verdict::assess` result the CLI status and exit code use (gauge)
//! - `tlschecker_below_min_validity` - Whether certificate is below the explicit
//!   `--min-validity` threshold; always 0 when `--min-validity` is unset (gauge)
//! - `tlschecker_post_quantum_key_exchange` - 1 if the negotiated key exchange is
//!   post-quantum (ML-KEM), 0 if classical; absent when it could not be
//!   determined (gauge)
//! - `tlschecker_post_quantum_supported` - with `--scan` only: 1 if the server
//!   accepts any post-quantum key exchange (found by the scan, or negotiated),
//!   0 if not (no TLS 1.3, or TLS 1.3 groups enumerated with none
//!   post-quantum); absent when that could not be established: TLS 1.3 groups
//!   not enumerated, cut short (`key_exchanges_complete` false) or none
//!   identified, or an OpenSSL without ML-KEM (gauge)
//! - `tlschecker_post_quantum_browser_group_supported` - with `--scan` only: the
//!   same for `X25519MLKEM768`, the post-quantum group browsers offer. `1` here
//!   with `tlschecker_post_quantum_key_exchange` `0` means the server prefers a
//!   classical group (gauge)
//! - `tlschecker_key_exchange_accepted` - with `--scan` only: `1` per key exchange
//!   the server accepts, labelled `protocol_version`, `key_exchange` and `post_quantum`;
//!   bounded by the scan's candidate groups (at most about 50 series per host,
//!   typically under 10) (gauge)
//! - `tlschecker_findings` - the number of findings of each code behind the
//!   host's status, labelled `code` (as in `--allow` and the JSON), `severity`
//!   (`info`/`warning`/`critical`, under the run's policy) and `allowed`
//!   (`true`/`false`); one series per code the host has, none when it has
//!   none, so bounded by the finding codes (#324) (gauge)
//! - `tlschecker_certificate_info` - Descriptive info metric (constant `1`), carrying
//!   the cipher/cipher_protocol_version/issuer/grade/key_exchange labels (the
//!   standard Prometheus "info metric" pattern)
//!
//! # Metric Labels
//!
//! Every metric carries the push **grouping key** — `job` and `instance` (the target:
//! `host`, or `host:port` when the port is not 443) — and nothing else. Only these
//! stable identity labels belong in the grouping key: a `PUT` to the push gateway
//! replaces series under the exact grouping key, so putting volatile labels (grade,
//! expired, cipher, …) there would orphan the previous run's series every time one of
//! those values changed. Descriptive, changeable labels live on
//! `tlschecker_certificate_info` instead:
//! - `cipher` - TLS cipher suite name
//! - `cipher_protocol_version` - TLS protocol version
//! - `issuer` - Certificate issuer organization, else its common name, else `-`
//!   (the summary table's Issuer column, via `issuer_name`)
//! - `grade` - TLS configuration grade letter (`N/A` when grading did not run)
//! - `key_exchange` - Negotiated key exchange, e.g. `X25519MLKEM768 (post-quantum)`
//!   or `ECDHE x25519` (`N/A` when it could not be determined)
//!
//! # Revocation Status Values
//!
//! The `tlschecker_revocation_status` metric uses the following values:
//! - `0.0` - Not checked
//! - `1.0` - Good (not revoked)
//! - `2.0` - Unknown (couldn't determine)
//! - `3.0` - Revoked

use std::collections::BTreeMap;
use std::ffi::OsString;

use percent_encoding::percent_decode_str;
use prometheus::proto::MetricFamily;
use prometheus::{labels, BasicAuthentication, Gauge, GaugeVec, Opts, Registry};
use tracing::warn;
use url::Url;

use tlschecker::verdict::{Assessment, Verdict};
use tlschecker::RevocationStatus;
use tlschecker::TLS;

use crate::{issuer_name, HostReport};

/// Returns whether a host's certificate is below the configured minimum validity.
///
/// Explicit-only: `min_validity <= 0` (including `--min-validity` unset) disables the
/// check, independent of the default expiry windows behind `tlschecker_verdict`; expired certificates are excluded (they are
/// already reported via the expiry metrics), so this specifically flags "valid but
/// running out".
fn is_below_min_validity(tls: &TLS, min_validity: i32) -> bool {
    min_validity > 0 && !tls.certificate.is_expired && tls.certificate.validity_days < min_validity
}

/// Builds the metric families for a single host's check result.
///
/// Each host gets a **fresh registry** so values never leak between hosts:
/// with shared global gauges, a host without a grade would push the previous
/// host's `tlschecker_grade_score` under its own labels. The grade gauge is
/// only registered when grading was actually performed for this host.
///
/// `status` is the host's assessment under the run's policy: its verdict is
/// `tlschecker_verdict` and its findings `tlschecker_findings`, so the two
/// cannot disagree.
pub(crate) fn host_metric_families(
    tls: &TLS,
    status: &Assessment,
    min_validity: i32,
) -> Vec<MetricFamily> {
    let verdict = status.verdict;
    let registry = Registry::new();

    let register = |opts: Opts, value: f64| {
        let name = opts.name.clone();
        match Gauge::with_opts(opts) {
            Ok(gauge) => {
                gauge.set(value);
                if let Err(e) = registry.register(Box::new(gauge)) {
                    warn!("Failed to register metric {}: {}", name, e);
                }
            }
            Err(e) => warn!("Failed to create metric {}: {}", name, e),
        };
    };
    let register_gauge =
        |name: &str, help: &str, value: f64| register(Opts::new(name, help), value);

    register_gauge(
        "tlschecker_days_before_expired",
        "days before expiration",
        f64::from(tls.certificate.validity_days),
    );
    register_gauge(
        "tlschecker_hours_before_expired",
        "hours before expiration",
        f64::from(tls.certificate.validity_hours),
    );

    // 0 = Not checked, 1 = Good, 2 = Unknown, 3 = Revoked
    let revocation_value = match tls.certificate.revocation_status {
        RevocationStatus::NotChecked => 0.0,
        RevocationStatus::Good => 1.0,
        RevocationStatus::Unknown => 2.0,
        RevocationStatus::Revoked(_) => 3.0,
    };
    register_gauge(
        "tlschecker_revocation_status",
        "certificate revocation status: 0 not checked, 1 good, 2 unknown, 3 revoked",
        revocation_value,
    );

    // Only exported when grading was performed for this host.
    if let Some(ref grade) = tls.grade {
        register_gauge(
            "tlschecker_grade_score",
            "TLS configuration grade score (0-100)",
            f64::from(grade.score),
        );
    }

    // 0 = healthy, 1 = warning, 2 = critical
    let verdict_value = match verdict {
        Verdict::Healthy => 0.0,
        Verdict::Warning => 1.0,
        Verdict::Critical => 2.0,
    };
    register_gauge(
        "tlschecker_verdict",
        "host status: 0 healthy, 1 warning, 2 critical (same rules as the CLI status and exit code)",
        verdict_value,
    );

    register_findings(&registry, status);

    register_gauge(
        "tlschecker_below_min_validity",
        "1 if certificate validity is below the configured minimum threshold, 0 otherwise",
        if is_below_min_validity(tls, min_validity) {
            1.0
        } else {
            0.0
        },
    );

    // Only exported when the key exchange is known: an unknown one is neither
    // post-quantum nor classical.
    if let Some(kex) = &tls.cipher.key_exchange {
        register_gauge(
            "tlschecker_post_quantum_key_exchange",
            "1 if the negotiated key exchange is post-quantum (ML-KEM), 0 if classical",
            if kex.is_post_quantum() { 1.0 } else { 0.0 },
        );
    }

    // Post-quantum support, only with --scan. Each gauge is absent when it
    // could not be established (TLS 1.3 groups not enumerated, or an OpenSSL
    // without ML-KEM): absence is never claimed. With the negotiated gauge above,
    // `supported == 1 and negotiated == 0` means the server prefers a
    // classical group.
    if let Some(scan) = &tls.scan {
        let gauge = |supported: Option<bool>, name: &str, help: &str| {
            if let Some(supported) = supported {
                register_gauge(name, help, if supported { 1.0 } else { 0.0 });
            }
        };
        // Read through `TLS`, not the scan alone: a negotiated post-quantum key
        // exchange proves support even where a probe timed out.
        gauge(
            tls.accepts_post_quantum(),
            "tlschecker_post_quantum_supported",
            "1 if the scan found the server accepting a post-quantum (ML-KEM) key exchange, 0 if not",
        );
        gauge(
            tls.accepts_browser_pq_group(),
            "tlschecker_post_quantum_browser_group_supported",
            &format!(
                "1 if the scan found the server accepting {}, the post-quantum group browsers offer, 0 if not",
                tlschecker::kex::BROWSER_PQ_GROUP
            ),
        );
        register_accepted_key_exchanges(&registry, scan);
    }

    // Info metric (constant 1) carrying the descriptive, changeable labels. Keeping
    // these off the push grouping key is what prevents stale series from piling up in
    // the gateway when a cipher/issuer/grade changes between runs.
    let info = Opts::new(
        "tlschecker_certificate_info",
        "TLS certificate metadata (constant 1); labels carry cipher/issuer/grade/key exchange",
    )
    .const_label("cipher", &tls.cipher.name)
    .const_label("cipher_protocol_version", &tls.cipher.version)
    // Not `issued.organization` alone: it is the placeholder "None" for the
    // many private and test CAs that set only a CN.
    .const_label("issuer", issuer_name(&tls.certificate.issued))
    .const_label(
        "grade",
        tls.grade.as_ref().map_or("N/A", |g| g.grade.as_str()),
    )
    .const_label(
        "key_exchange",
        tls.cipher
            .key_exchange
            .as_ref()
            .map_or_else(|| "N/A".to_string(), |k| k.label()),
    );
    register(info, 1.0);

    registry.gather()
}

/// Registers `tlschecker_findings`: for each finding code behind `status`, the
/// number of its findings (an intermediate's are counted with the leaf's),
/// labelled `code`, `severity` and `allowed`. A code can be split in two
/// series only by `allowed`. Nothing is registered for a host without
/// findings, so a fixed finding's series is gone at the next push.
fn register_findings(registry: &Registry, status: &Assessment) {
    const NAME: &str = "tlschecker_findings";
    if status.findings.is_empty() {
        return;
    }
    let mut counts: BTreeMap<(&str, &str, &str), u32> = BTreeMap::new();
    for finding in &status.findings {
        let allowed = if finding.allowed { "true" } else { "false" };
        *counts
            .entry((finding.code.as_str(), finding.severity.label(), allowed))
            .or_default() += 1;
    }
    let vec = match GaugeVec::new(
        Opts::new(
            NAME,
            "number of findings of each code behind the host's status (code as --allow takes it; severity under the run's policy; allowed by --allow)",
        ),
        &["code", "severity", "allowed"],
    ) {
        Ok(vec) => vec,
        Err(e) => {
            warn!("Failed to create metric {}: {}", NAME, e);
            return;
        }
    };
    for ((code, severity, allowed), count) in counts {
        vec.with_label_values(&[code, severity, allowed])
            .set(f64::from(count));
    }
    if let Err(e) = registry.register(Box::new(vec)) {
        warn!("Failed to register metric {}: {}", NAME, e);
    }
}

/// Registers `tlschecker_key_exchange_accepted` = 1 for every key exchange
/// the scan found accepted, labelled `protocol_version` (`TLSv1.2`/`TLSv1.3`),
/// `key_exchange` (`KeyExchange::label()`) and `post_quantum`
/// (`true`/`false`). Cardinality is bounded by the scan's candidate lists
/// (at most about 50 series per host, typically under 10). Nothing is
/// registered when no key exchange was enumerated.
fn register_accepted_key_exchanges(registry: &Registry, scan: &tlschecker::probe::TlsScan) {
    const NAME: &str = "tlschecker_key_exchange_accepted";
    let accepted: Vec<_> = scan.accepted_key_exchanges_by_version().collect();
    if accepted.is_empty() {
        return;
    }
    let vec = match GaugeVec::new(
        Opts::new(
            NAME,
            "1 for each key exchange the scan found the server accepting",
        ),
        &["protocol_version", "key_exchange", "post_quantum"],
    ) {
        Ok(vec) => vec,
        Err(e) => {
            warn!("Failed to create metric {}: {}", NAME, e);
            return;
        }
    };
    for (protocol, kex) in accepted {
        let label = kex.label();
        let post_quantum = if kex.is_post_quantum() {
            "true"
        } else {
            "false"
        };
        vec.with_label_values(&[protocol.label(), label.as_str(), post_quantum])
            .set(1.0);
    }
    if let Err(e) = registry.register(Box::new(vec)) {
        warn!("Failed to register metric {}: {}", NAME, e);
    }
}

/// The environment variables with the credentials of a Push Gateway behind
/// basic authentication. There is no flag for them, because the arguments of a
/// process are visible to every user of the machine.
const USERNAME_VAR: &str = "TLSCHECKER_PROMETHEUS_USERNAME";
const PASSWORD_VAR: &str = "TLSCHECKER_PROMETHEUS_PASSWORD";

/// The Push Gateway, with its credentials apart from its URL: the push client
/// quotes the URL in its errors, which are logged (#272).
struct Gateway {
    /// Never holds credentials.
    url: String,
    username: String,
    password: String,
}

impl Gateway {
    /// Reads `address`, which may hold credentials (`http://user:password@…`)
    /// and, like the push client, may leave out `http://`. A credential that
    /// `env` has takes the place of the one in the address. The error never
    /// quotes either.
    fn new(address: &str, env: impl Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        let address = if address.contains("://") {
            address.to_owned()
        } else {
            format!("http://{address}")
        };
        let mut url =
            Url::parse(&address).map_err(|e| format!("the gateway's address is not a URL: {e}"))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err("the gateway's address is not an http:// or https:// one".to_string());
        }
        // What is left of a password with a `/`, `?` or `#` in it, which ends
        // the host there. The push client appends to the path, so an address
        // with a query or a fragment never worked anyway.
        if url.path().contains('@') || url.query().is_some() || url.fragment().is_some() {
            return Err(
                "the gateway's address has a query, a fragment or an '@' in its path; special \
                 characters in a username or password must be percent-encoded, and so must an \
                 '@' in the path (%40)"
                    .to_string(),
            );
        }

        let credential = |name: &str, in_address: &str| match env(name) {
            Some(value) if !value.is_empty() => value
                .into_string()
                .map_err(|_| format!("the value of {name} is not valid UTF-8")),
            _ => Ok(percent_decode_str(in_address)
                .decode_utf8_lossy()
                .into_owned()),
        };
        let username = credential(USERNAME_VAR, url.username())?;
        let password = credential(PASSWORD_VAR, url.password().unwrap_or_default())?;
        // Only fails for a URL without a host, which http and https never lack.
        url.set_username("")
            .and_then(|()| url.set_password(None))
            .map_err(|()| "the gateway's address has no host".to_string())?;
        Ok(Gateway {
            url: url.into(),
            username,
            password,
        })
    }

    /// The credentials to push with, if there are any.
    fn basic_auth(&self) -> Option<BasicAuthentication> {
        (!self.username.is_empty() || !self.password.is_empty()).then(|| BasicAuthentication {
            username: self.username.clone(),
            password: self.password.clone(),
        })
    }
}

/// Pushes TLS certificate metrics to a Prometheus Push Gateway.
///
/// This function exports certificate metrics for each checked host to a Prometheus
/// Push Gateway, making the data available for monitoring, alerting, and visualization.
///
/// # Arguments
///
/// * `reports` - Checked hosts with their status
/// * `prometheus_address` - URL of the Prometheus Push Gateway (e.g., "http://localhost:9091").
///   Credentials for basic authentication come from the environment
///   (`TLSCHECKER_PROMETHEUS_USERNAME`, `TLSCHECKER_PROMETHEUS_PASSWORD`) or from this URL
/// * `min_validity` - Explicit `--min-validity` in days (0 = unset / disabled)
///
/// # Metrics Exported
///
/// For each certificate (one push per host, keyed by `instance=<target>`, i.e.
/// `host` or `host:port`):
/// - Days and hours until expiration
/// - Revocation status (0-3, see module documentation)
/// - Grade score (only when grading was performed)
/// - `tlschecker_verdict` (0 healthy, 1 warning, 2 critical)
/// - `below_min_validity` (0/1)
/// - `tlschecker_post_quantum_key_exchange` (1/0; absent when the key exchange is unknown)
/// - With `--scan`: `tlschecker_post_quantum_supported` and
///   `tlschecker_post_quantum_browser_group_supported` (1/0; absent when not
///   enumerated), and `tlschecker_key_exchange_accepted` per accepted key exchange
/// - `tlschecker_certificate_info` = 1, carrying the `cipher`/`cipher_protocol_version`/
///   `issuer`/`grade`/`key_exchange` labels
///
/// # Error Handling
///
/// A failed push (network error, gateway unavailable, etc.) is logged via
/// `tracing::warn!` (stderr) per host and skipped; one unreachable host never
/// aborts the others, and the function never panics. An address that is not
/// usable is logged once and nothing is pushed. No message holds credentials.
///
/// # Example
///
/// ```ignore
/// // `reports` come from `collect` in main.rs: each checked host with its status.
/// // `address` is the push gateway root — `/metrics/job/tlschecker/instance/<target>`
/// // is appended internally. `min_validity` (days, 0 = off) drives the
/// // `tlschecker_below_min_validity` gauge.
/// prometheus_metrics(&reports, "http://localhost:9091", 30);
/// ```
pub fn prometheus_metrics(reports: &[HostReport], prometheus_address: &str, min_validity: i32) {
    let gateway = match Gateway::new(prometheus_address, |name| std::env::var_os(name)) {
        Ok(gateway) => gateway,
        Err(reason) => {
            warn!("No metrics were pushed to Prometheus: {reason}");
            return;
        }
    };
    for report in reports {
        let tls = &report.tls;
        let metric_families = host_metric_families(tls, &report.status, min_validity);

        // Grouping key = stable identity only. A push_metrics PUT replaces the series
        // under this exact key, so `instance` = target is what lets each host own (and
        // overwrite) its own series without orphaning previous runs. The target
        // carries the port when it is not 443; with the bare hostname, two ports of
        // one host shared a key and each push replaced the other's series. Volatile
        // labels (grade, cipher, expired, …) are metric values or live on the info
        // metric.
        let instance = report.target();
        let prometheus_client = prometheus::push_metrics(
            "tlschecker",
            labels! {
                "instance".to_owned() => instance.clone(),
            },
            // Base URL only: push_metrics appends `/metrics/job/<job>/<label>/<value>…`
            // itself. Passing `<addr>/metrics/job` here doubled the path so the gateway
            // parsed "metrics" as the job name (job label came out as "metrics").
            &gateway.url,
            metric_families,
            gateway.basic_auth(),
        );

        if let Err(e) = prometheus_client {
            warn!(
                "Failed to push metrics to prometheus for {}: {}",
                instance, e
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlschecker::verdict::{FindingCode, VerdictPolicy};
    use tlschecker::{CertificateInfo, Cipher, Issuer, Subject};

    /// [`Gateway::new`] with the given environment, as (URL, username,
    /// password).
    fn gateway(address: &str, env: &[(&str, &str)]) -> Result<(String, String, String), String> {
        let lookup = |name: &str| {
            let found = env.iter().find(|(var, _)| *var == name);
            found.map(|(_, value)| value.into())
        };
        Gateway::new(address, lookup).map(|g| (g.url, g.username, g.password))
    }

    #[test]
    fn test_gateway_credentials_leave_the_url() {
        for (address, url, username, password) in [
            ("http://gw:9091", "http://gw:9091/", "", ""),
            ("gw:9091", "http://gw:9091/", "", ""),
            ("http://user:pw@gw:9091", "http://gw:9091/", "user", "pw"),
            ("user:pw@gw:9091", "http://gw:9091/", "user", "pw"),
            ("https://user@gw/push/", "https://gw/push/", "user", ""),
            ("https://gw/a%40b", "https://gw/a%40b", "", ""),
            ("http://:pw@[::1]:9091", "http://[::1]:9091/", "", "pw"),
            // Percent-encoded, as they must be in a URL.
            ("http://a%40b:p%2Fw%25@gw", "http://gw/", "a@b", "p/w%"),
        ] {
            let expected = (url.into(), username.into(), password.into());
            assert_eq!(gateway(address, &[]), Ok(expected), "{address}");
        }
    }

    #[test]
    fn test_gateway_credentials_from_the_environment_win() {
        let expected = |username: &str, password: &str| {
            Ok(("http://gw/".into(), username.into(), password.into()))
        };
        // As they are: nothing is decoded.
        let both = [(USERNAME_VAR, "env"), (PASSWORD_VAR, "p%2Fw")];
        assert_eq!(gateway("http://gw", &both), expected("env", "p%2Fw"));
        assert_eq!(
            gateway("http://user:pw@gw", &both),
            expected("env", "p%2Fw")
        );
        // Each on its own, and an empty one counts as unset.
        let password = [(USERNAME_VAR, ""), (PASSWORD_VAR, "secret")];
        assert_eq!(
            gateway("http://user:pw@gw", &password),
            expected("user", "secret")
        );
    }

    /// Falling back to the address, or to none, would push with credentials
    /// other than the ones that were set.
    #[test]
    #[cfg(unix)]
    fn test_gateway_credentials_that_are_not_text_are_an_error() {
        use std::os::unix::ffi::OsStringExt;
        let env = |name: &str| (name == PASSWORD_VAR).then(|| OsString::from_vec(vec![b's', 0xf1]));
        let error = Gateway::new("http://user:pw@gw", env).err().unwrap();
        assert_eq!(
            error,
            "the value of TLSCHECKER_PROMETHEUS_PASSWORD is not valid UTF-8"
        );
    }

    #[test]
    fn test_gateway_without_credentials_sends_none() {
        let gateway = Gateway::new("http://gw", |_| None).unwrap();
        assert!(gateway.basic_auth().is_none());
    }

    /// The push client panics on an address that is not a URL, and a special
    /// character in a password can turn the rest of it into something else.
    #[test]
    fn test_unusable_gateway_addresses_are_refused_without_quoting_them() {
        for address in [
            "",
            "http://",
            "ftp://bob:s3cret@gw",
            "http://bob:s3#cret@gw:9091",
            "http://bob:12/s3cret@gw:9091",
            "http://bob:12#s3cret@gw:9091",
            "http://bob:12?s3cret@gw:9091",
            "http://gw:9091?token=s3cret",
        ] {
            let error = gateway(address, &[]).unwrap_err();
            for secret in ["bob", "s3", "cret", "12"] {
                assert!(!error.contains(secret), "{address}: {error}");
            }
        }
    }

    fn make_test_tls() -> TLS {
        TLS {
            cipher: Cipher {
                name: "TLS_AES_256_GCM_SHA384".to_string(),
                version: "TLSv1.3".to_string(),
                bits: 256,
                alpn: None,
                key_exchange: Some(tlschecker::kex::KeyExchange {
                    method: tlschecker::kex::KexMethod::MlKem,
                    group: Some("X25519MLKEM768".to_string()),
                    bits: None,
                    dh_prime: None,
                }),
            },
            certificate: CertificateInfo {
                hostname: "test.example.com".to_string(),
                subject: Subject {
                    country_or_region: "US".to_string(),
                    state_or_province: "None".to_string(),
                    locality: "None".to_string(),
                    organization_unit: "None".to_string(),
                    organization: "Example Inc".to_string(),
                    common_name: "test.example.com".to_string(),
                },
                issued: Issuer {
                    country_or_region: "US".to_string(),
                    organization: "Test CA".to_string(),
                    common_name: "Test CA Root".to_string(),
                },
                valid_from: "Jan  1 00:00:00 2025 GMT".to_string(),
                valid_to: "Dec 31 23:59:59 2026 GMT".to_string(),
                valid_from_unix: 1_735_689_600,
                valid_to_unix: 1_798_761_599,
                validity_days: 100,
                validity_hours: 2400,
                is_expired: false,
                cert_sn: "1".to_string(),
                cert_ver: "2".to_string(),
                cert_alg: "sha256WithRSAEncryption".to_string(),
                sans: vec![],
                chain: None,
                revocation_status: RevocationStatus::NotChecked,
                revocation_detail: None,
                trust: tlschecker::TrustStatus::Unknown,
                is_self_signed: false,
                security_warnings: vec![],
                cert_key_bits: 2048,
                cert_key_algorithm: "RSA".to_string(),
                cert_sha256: String::new(),
                cert_sha1: String::new(),
                subject_key_id: None,
                authority_key_id: None,
                validation_level: None,
                key_usage: vec![],
                ext_key_usage: vec![],
                is_ca: false,
                path_len: None,
                ocsp_urls: vec![],
                ca_issuer_urls: vec![],
                crl_urls: vec![],
                scts: Vec::new(),
                pem: String::new(),
            },
            grade: None,
            scan: None,
            ct: None,
            ct_detail: None,
            revocation_reach: Default::default(),
        }
    }

    /// The host's metric families with its verdict under the default policy.
    fn families(tls: &TLS, min_validity: i32) -> Vec<MetricFamily> {
        host_metric_families(tls, &tls.assess(&VerdictPolicy::default()), min_validity)
    }

    fn gauge_value(families: &[MetricFamily], name: &str) -> f64 {
        families
            .iter()
            .find(|f| f.name() == name)
            .unwrap_or_else(|| panic!("{name} missing"))
            .get_metric()[0]
            .get_gauge()
            .value()
    }

    fn family_names(families: &[MetricFamily]) -> Vec<&str> {
        families.iter().map(|f| f.name()).collect()
    }

    #[test]
    fn test_no_grade_gauge_without_grade() {
        // Regression: with shared global gauges, a grade-less host pushed the
        // previous host's grade score under its own labels.
        let tls = make_test_tls();
        let families = families(&tls, 0);
        let names = family_names(&families);
        assert!(!names.contains(&"tlschecker_grade_score"));
        assert!(names.contains(&"tlschecker_days_before_expired"));
        assert!(names.contains(&"tlschecker_revocation_status"));
    }

    #[test]
    fn test_grade_gauge_present_with_grade() {
        let mut tls = make_test_tls();
        tls.grade = Some(tlschecker::grading::TLSGrade {
            grade: "A".to_string(),
            score: 90,
            categories: vec![],
        });
        let families = families(&tls, 0);
        let names = family_names(&families);
        assert!(names.contains(&"tlschecker_grade_score"));

        let grade_family = families
            .iter()
            .find(|f| f.name() == "tlschecker_grade_score")
            .unwrap();
        let value = grade_family.get_metric()[0].get_gauge().value();
        assert_eq!(value, 90.0);
    }

    #[test]
    fn test_certificate_info_metric_carries_descriptive_labels() {
        // Descriptive labels (cipher/issuer/grade) must live on the info metric, not
        // the push grouping key, so changing values don't orphan series in the gateway.
        let mut tls = make_test_tls();
        tls.grade = Some(tlschecker::grading::TLSGrade {
            grade: "A".to_string(),
            score: 90,
            categories: vec![],
        });
        let families = families(&tls, 0);
        let info = families
            .iter()
            .find(|f| f.name() == "tlschecker_certificate_info")
            .expect("info metric present");
        let metric = &info.get_metric()[0];
        assert_eq!(metric.get_gauge().value(), 1.0);
        let labels: std::collections::HashMap<_, _> = metric
            .get_label()
            .iter()
            .map(|l| (l.name(), l.value()))
            .collect();
        assert_eq!(labels.get("cipher"), Some(&"TLS_AES_256_GCM_SHA384"));
        assert_eq!(labels.get("cipher_protocol_version"), Some(&"TLSv1.3"));
        assert_eq!(labels.get("issuer"), Some(&"Test CA"));
        assert_eq!(labels.get("grade"), Some(&"A"));
        assert_eq!(
            labels.get("key_exchange"),
            Some(&"X25519MLKEM768 (post-quantum)")
        );
    }

    #[test]
    fn test_post_quantum_key_exchange_gauge() {
        let mut tls = make_test_tls(); // X25519MLKEM768
        assert_eq!(
            gauge_value(&families(&tls, 0), "tlschecker_post_quantum_key_exchange"),
            1.0
        );
        tls.cipher.key_exchange = Some(tlschecker::kex::KeyExchange {
            method: tlschecker::kex::KexMethod::Ecdhe,
            group: Some("x25519".to_string()),
            bits: Some(253),
            dh_prime: None,
        });
        assert_eq!(
            gauge_value(&families(&tls, 0), "tlschecker_post_quantum_key_exchange"),
            0.0
        );
        // Unknown is neither: the gauge is absent and the label says N/A.
        tls.cipher.key_exchange = None;
        let families = families(&tls, 0);
        assert!(!families
            .iter()
            .any(|f| f.name() == "tlschecker_post_quantum_key_exchange"));
        let info = families
            .iter()
            .find(|f| f.name() == "tlschecker_certificate_info")
            .unwrap();
        assert!(info.get_metric()[0]
            .get_label()
            .iter()
            .any(|l| l.name() == "key_exchange" && l.value() == "N/A"));
    }

    #[test]
    fn test_certificate_info_issuer_falls_back_like_the_summary() {
        // A CA with only a CN (common for private and test CAs) has the
        // organization placeholder "None", which the label must not carry.
        let issuer_label = |organization: &str, common_name: &str| {
            let mut tls = make_test_tls();
            tls.certificate.issued.organization = organization.to_string();
            tls.certificate.issued.common_name = common_name.to_string();
            families(&tls, 0)
                .iter()
                .find(|f| f.name() == "tlschecker_certificate_info")
                .expect("info metric present")
                .get_metric()[0]
                .get_label()
                .iter()
                .find(|l| l.name() == "issuer")
                .map(|l| l.value().to_string())
        };
        assert_eq!(
            issuer_label("Test CA", "Test CA Root"),
            Some("Test CA".into())
        );
        assert_eq!(
            issuer_label("None", "Private Root CA"),
            Some("Private Root CA".into())
        );
        assert_eq!(issuer_label("None", "None"), Some("-".into()));
    }

    #[test]
    fn test_certificate_info_grade_defaults_to_na() {
        let tls = make_test_tls(); // no grade
        let families = families(&tls, 0);
        let info = families
            .iter()
            .find(|f| f.name() == "tlschecker_certificate_info")
            .expect("info metric present");
        let grade = info.get_metric()[0]
            .get_label()
            .iter()
            .find(|l| l.name() == "grade")
            .map(|l| l.value().to_string());
        assert_eq!(grade, Some("N/A".to_string()));
    }

    #[test]
    fn test_below_min_validity_gauge() {
        let tls = make_test_tls(); // 100 days left
        let get_value = |min_validity: i32| {
            families(&tls, min_validity)
                .iter()
                .find(|f| f.name() == "tlschecker_below_min_validity")
                .unwrap()
                .get_metric()[0]
                .get_gauge()
                .value()
        };
        assert_eq!(get_value(0), 0.0); // disabled
        assert_eq!(get_value(30), 0.0); // above threshold
        assert_eq!(get_value(365), 1.0); // below threshold
    }

    // 35
    #[test]
    fn test_verdict_gauge() {
        let healthy = make_test_tls(); // 100 days left
        let mut self_signed = make_test_tls();
        self_signed.certificate.is_self_signed = true;
        let mut expired = make_test_tls();
        expired.certificate.is_expired = true;
        expired.certificate.validity_days = -2;

        for (tls, expected) in [(healthy, 0.0), (self_signed, 1.0), (expired, 2.0)] {
            assert_eq!(
                gauge_value(&families(&tls, 0), "tlschecker_verdict"),
                expected
            );
        }

        // The gauge carries the run's policy: an allowed finding no longer counts.
        let mut mismatch = make_test_tls();
        mismatch
            .certificate
            .security_warnings
            .push(tlschecker::SecurityWarning::HostnameMismatch(
                "not valid".to_string(),
            ));
        assert_eq!(
            gauge_value(&families(&mismatch, 0), "tlschecker_verdict"),
            2.0
        );
        let allowed = mismatch.assess(&VerdictPolicy {
            allow: vec![FindingCode::HostnameMismatch],
            ..VerdictPolicy::default()
        });
        assert_eq!(
            gauge_value(
                &host_metric_families(&mismatch, &allowed, 0),
                "tlschecker_verdict"
            ),
            0.0
        );
    }

    #[test]
    fn test_below_min_validity_stays_explicit_only() {
        // 10 days left is Critical by the default window, but without an
        // explicit --min-validity the gauge stays 0.
        let mut tls = make_test_tls();
        tls.certificate.validity_days = 10;
        let gauges = families(&tls, 0);
        assert_eq!(gauge_value(&gauges, "tlschecker_verdict"), 2.0);
        assert_eq!(gauge_value(&gauges, "tlschecker_below_min_validity"), 0.0);
    }

    fn kex(method: tlschecker::kex::KexMethod, group: &str) -> tlschecker::kex::KeyExchange {
        tlschecker::kex::KeyExchange {
            method,
            group: Some(group.to_string()),
            bits: None,
            dh_prime: None,
        }
    }

    /// A scan with TLS 1.2 (ECDHE x25519) and TLS 1.3 with `tls13` as its
    /// key exchanges (`None` = not enumerated).
    fn scan_with_tls13(
        tls13: Option<Vec<tlschecker::kex::KeyExchange>>,
    ) -> tlschecker::probe::TlsScan {
        use tlschecker::kex::KexMethod;
        use tlschecker::probe::{ProtoVersion, ProtocolSupport, TlsScan};
        TlsScan {
            timed_out: false,
            protocols: vec![
                ProtocolSupport {
                    version: ProtoVersion::Tls1_2,
                    tested: true,
                    supported: true,
                    ciphers: vec!["ECDHE-RSA-AES128-GCM-SHA256".to_string()],
                    ciphers_complete: true,
                    key_exchanges: Some(vec![kex(KexMethod::Ecdhe, "x25519")]),
                    key_exchanges_complete: true,
                },
                ProtocolSupport {
                    version: ProtoVersion::Tls1_3,
                    tested: true,
                    supported: true,
                    ciphers: vec!["TLS_AES_128_GCM_SHA256".to_string()],
                    ciphers_complete: true,
                    key_exchanges: tls13,
                    key_exchanges_complete: true,
                },
            ],
        }
    }

    /// The two scan-derived post-quantum gauges, `None` when absent.
    fn pq_gauges(tls: &TLS) -> (Option<f64>, Option<f64>) {
        let families = families(tls, 0);
        let get = |name: &str| {
            families
                .iter()
                .find(|f| f.name() == name)
                .map(|f| f.get_metric()[0].get_gauge().value())
        };
        (
            get("tlschecker_post_quantum_supported"),
            get("tlschecker_post_quantum_browser_group_supported"),
        )
    }

    /// A definite "no" for a scan gauge: `0` on a build that can offer
    /// ML-KEM, absent on one that cannot.
    fn definite_no() -> Option<f64> {
        cfg!(ossl350).then_some(0.0)
    }

    fn classical(tls: &mut TLS) {
        tls.cipher.key_exchange = Some(kex(tlschecker::kex::KexMethod::Ecdhe, "x25519"));
    }

    #[test]
    fn test_pq_supported_with_browser_group() {
        use tlschecker::kex::KexMethod;
        let mut tls = make_test_tls();
        classical(&mut tls);
        tls.scan = Some(scan_with_tls13(Some(vec![
            kex(KexMethod::Ecdhe, "x25519"),
            kex(KexMethod::MlKem, "X25519MLKEM768"),
        ])));
        assert_eq!(pq_gauges(&tls), (Some(1.0), Some(1.0)));
        // Supported but not negotiated: the server prefers the classical group.
        assert_eq!(
            gauge_value(&families(&tls, 0), "tlschecker_post_quantum_key_exchange"),
            0.0
        );
    }

    #[test]
    fn test_pq_supported_only_through_a_non_browser_group() {
        let mut tls = make_test_tls();
        classical(&mut tls);
        tls.scan = Some(scan_with_tls13(Some(vec![kex(
            tlschecker::kex::KexMethod::MlKem,
            "SecP256r1MLKEM768",
        )])));
        assert_eq!(pq_gauges(&tls), (Some(1.0), definite_no()));
    }

    #[test]
    fn test_pq_unsupported_when_enumerated_without_pq() {
        let mut tls = make_test_tls();
        classical(&mut tls);
        tls.scan = Some(scan_with_tls13(Some(vec![kex(
            tlschecker::kex::KexMethod::Ecdhe,
            "x25519",
        )])));
        assert_eq!(pq_gauges(&tls), (definite_no(), definite_no()));
    }

    #[test]
    fn test_pq_unsupported_without_tls13() {
        // Every post-quantum group is TLS 1.3 only, so no TLS 1.3 is a definitive 0.
        let mut tls = make_test_tls();
        classical(&mut tls);
        tls.cipher.version = "TLSv1.2".to_string();
        let mut scan = scan_with_tls13(None);
        scan.protocols[1].supported = false;
        tls.scan = Some(scan);
        assert_eq!(pq_gauges(&tls), (definite_no(), definite_no()));
        // Unless the connection itself used TLS 1.3: then the scan's TLS 1.3
        // probes got no answer, and their "no" proves nothing.
        tls.cipher.version = "TLSv1.3".to_string();
        assert_eq!(pq_gauges(&tls), (None, None));
    }

    #[test]
    fn test_pq_gauges_absent_when_not_enumerated() {
        // "Not enumerated" must never read as "not supported".
        let mut tls = make_test_tls();
        classical(&mut tls);
        tls.scan = Some(scan_with_tls13(None));
        assert_eq!(pq_gauges(&tls), (None, None));
        // TLS 1.3 could not be probed at all: unknown too.
        let mut scan = scan_with_tls13(None);
        scan.protocols[1].tested = false;
        scan.protocols[1].supported = false;
        tls.scan = Some(scan);
        assert_eq!(pq_gauges(&tls), (None, None));
    }

    #[test]
    fn test_pq_gauges_absent_when_tls13_enumeration_found_nothing() {
        // A TLS 1.3 handshake always agrees on a group: an empty list is a
        // failed enumeration, not proof the server lacks post-quantum groups.
        let mut tls = make_test_tls();
        classical(&mut tls);
        tls.scan = Some(scan_with_tls13(Some(vec![])));
        assert_eq!(pq_gauges(&tls), (None, None));
    }

    #[test]
    fn test_negotiated_pq_counts_as_supported() {
        // The connection negotiated X25519MLKEM768 but the scan missed it (a
        // probe timed out): the gauges must not contradict the negotiated one.
        let mut tls = make_test_tls(); // negotiated X25519MLKEM768
        tls.scan = Some(scan_with_tls13(Some(vec![kex(
            tlschecker::kex::KexMethod::Ecdhe,
            "x25519",
        )])));
        assert_eq!(pq_gauges(&tls), (Some(1.0), Some(1.0)));
        // A non-browser post-quantum group proves only the first gauge.
        tls.cipher.key_exchange =
            Some(kex(tlschecker::kex::KexMethod::MlKem, "SecP384r1MLKEM1024"));
        assert_eq!(pq_gauges(&tls), (Some(1.0), definite_no()));
    }

    #[test]
    fn test_pq_gauges_absent_when_the_listing_was_cut_short() {
        // A probe got no answer partway: what was listed has no post-quantum
        // group, but one may have been missed.
        let mut tls = make_test_tls();
        classical(&mut tls);
        let mut scan =
            scan_with_tls13(Some(vec![kex(tlschecker::kex::KexMethod::Ecdhe, "x25519")]));
        scan.protocols[1].key_exchanges_complete = false;
        tls.scan = Some(scan);
        assert_eq!(pq_gauges(&tls), (None, None));
        // The series for what was found are still exported.
        assert!(family_names(&families(&tls, 0)).contains(&"tlschecker_key_exchange_accepted"));
    }

    #[test]
    fn test_pq_scan_metrics_absent_without_scan() {
        let tls = make_test_tls();
        assert_eq!(pq_gauges(&tls), (None, None));
        assert!(!family_names(&families(&tls, 0)).contains(&"tlschecker_key_exchange_accepted"));
    }

    #[test]
    fn test_key_exchange_accepted_series() {
        use tlschecker::kex::KexMethod;
        let mut tls = make_test_tls();
        tls.scan = Some(scan_with_tls13(Some(vec![
            kex(KexMethod::MlKem, "X25519MLKEM768"),
            kex(KexMethod::Ecdhe, "x25519"),
        ])));
        let gathered = families(&tls, 0);
        let family = gathered
            .iter()
            .find(|f| f.name() == "tlschecker_key_exchange_accepted")
            .expect("accepted key exchanges exported");
        let mut series: Vec<(String, String, String)> = family
            .get_metric()
            .iter()
            .map(|m| {
                assert_eq!(m.get_gauge().value(), 1.0);
                let label = |name: &str| {
                    m.get_label()
                        .iter()
                        .find(|l| l.name() == name)
                        .map(|l| l.value().to_string())
                        .unwrap()
                };
                (
                    label("protocol_version"),
                    label("key_exchange"),
                    label("post_quantum"),
                )
            })
            .collect();
        series.sort();
        let expected = [
            ("TLSv1.2", "ECDHE x25519", "false"),
            ("TLSv1.3", "ECDHE x25519", "false"),
            ("TLSv1.3", "X25519MLKEM768 (post-quantum)", "true"),
        ];
        let expected: Vec<_> = expected
            .iter()
            .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()))
            .collect();
        assert_eq!(series, expected);

        // Nothing enumerated: no family at all rather than an empty one.
        let mut scan = scan_with_tls13(None);
        scan.protocols[0].key_exchanges = None;
        tls.scan = Some(scan);
        assert!(!family_names(&families(&tls, 0)).contains(&"tlschecker_key_exchange_accepted"));
    }

    /// The `tlschecker_findings` series of `families`: (code, severity,
    /// allowed) and the count, in the order Prometheus keeps them.
    fn findings(families: &[MetricFamily]) -> Vec<(String, String, String, f64)> {
        let Some(family) = families.iter().find(|f| f.name() == "tlschecker_findings") else {
            return Vec::new();
        };
        family
            .get_metric()
            .iter()
            .map(|m| {
                let label = |name: &str| {
                    m.get_label()
                        .iter()
                        .find(|l| l.name() == name)
                        .unwrap()
                        .value()
                        .to_string()
                };
                (
                    label("code"),
                    label("severity"),
                    label("allowed"),
                    m.get_gauge().value(),
                )
            })
            .collect()
    }

    /// #324: one series per finding code, counting its findings, with the
    /// severity and `allowed` of the run's policy; none for a healthy host.
    #[test]
    fn test_findings_metric() {
        use tlschecker::SecurityWarning::{HostnameMismatch, QuantumVulnerableKey};

        let healthy = make_test_tls();
        assert!(findings(&families(&healthy, 0)).is_empty());
        assert!(!families(&healthy, 0)
            .iter()
            .any(|f| f.name() == "tlschecker_findings"));

        let mut tls = make_test_tls();
        tls.certificate.is_self_signed = true;
        let warnings = &mut tls.certificate.security_warnings;
        warnings.push(QuantumVulnerableKey("leaf".into()));
        warnings.push(QuantumVulnerableKey("intermediate".into()));
        warnings.push(HostnameMismatch("name".into()));
        let status = tls.assess(&VerdictPolicy {
            allow: vec![FindingCode::HostnameMismatch],
            ..VerdictPolicy::default()
        });
        let mut series = findings(&host_metric_families(&tls, &status, 0));
        series.sort_by(|a, b| a.0.cmp(&b.0));
        let s = |code: &str, severity: &str, allowed: &str, n: f64| {
            (
                code.to_string(),
                severity.to_string(),
                allowed.to_string(),
                n,
            )
        };
        assert_eq!(
            series,
            [
                s("hostname-mismatch", "critical", "true", 1.0),
                s("quantum-vulnerable-key", "info", "false", 2.0),
                s("self-signed", "warning", "false", 1.0),
            ]
        );
        // The same findings as the verdict: the highest severity not allowed.
        assert_eq!(status.verdict, tlschecker::verdict::Verdict::Warning);
        assert_eq!(
            gauge_value(
                &host_metric_families(&tls, &status, 0),
                "tlschecker_verdict"
            ),
            1.0
        );
    }

    /// #324: `--require-pq` raises `classical-key-exchange` in the findings
    /// metric too.
    #[test]
    fn test_findings_metric_under_require_pq() {
        let mut tls = make_test_tls();
        classical(&mut tls);
        tls.apply_pq_check();
        let severity = |require_pq| {
            let status = tls.assess(&VerdictPolicy {
                require_pq,
                ..VerdictPolicy::default()
            });
            findings(&host_metric_families(&tls, &status, 0))
                .into_iter()
                .find(|(code, ..)| code == "classical-key-exchange")
                .map(|(_, severity, ..)| severity)
        };
        assert_eq!(severity(false).as_deref(), Some("info"));
        assert_eq!(severity(true).as_deref(), Some("warning"));
    }

    #[test]
    fn test_verdict_gauge_under_require_pq() {
        // --require-pq reaches Prometheus through the policy: a classical host is
        // Healthy by default and a warning when post-quantum key exchange is required.
        let mut tls = make_test_tls();
        classical(&mut tls);
        tls.apply_pq_check();
        assert_eq!(gauge_value(&families(&tls, 0), "tlschecker_verdict"), 0.0);
        let status = tls.assess(&VerdictPolicy {
            require_pq: true,
            ..VerdictPolicy::default()
        });
        assert_eq!(
            gauge_value(
                &host_metric_families(&tls, &status, 0),
                "tlschecker_verdict"
            ),
            1.0
        );
    }
}
