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
//!
//! - `tlschecker_findings` - Number of findings behind `tlschecker_verdict`, by
//!   `code` (as `--allow` takes it), `severity` (under the run's policy, so
//!   `--require-pq` shows) and `allowed` (`true`/`false`); absent when there are
//!   none (gauge)
//! - `tlschecker_check_success` - 1 if the host was checked, 0 if it could not be
//!   (DNS, connection, handshake…) (gauge)
//! - `tlschecker_last_success_timestamp_seconds` - Unix time of the last run that
//!   checked the host, which is how old the other values are (gauge)
//! - `tlschecker_check_error_info` - Constant `1` with the failure `kind` (as in
//!   the JSON `error.kind`), only while the last check failed (gauge)
//!
//! - `tlschecker_certificate_info` - Descriptive info metric (constant `1`), carrying
//!   the cipher/issuer/grade labels (the standard Prometheus "info metric" pattern)
//!
//! # Hosts that could not be checked
//!
//! A checked host's push is a `PUT`: it replaces everything in the host's group,
//! so findings that are gone and an earlier failure disappear with it. A host
//! that could not be checked is pushed with a `POST`, which replaces only the
//! metrics it carries (`tlschecker_check_success` = 0 and
//! `tlschecker_check_error_info`): the last known certificate values stay, and
//! `tlschecker_last_success_timestamp_seconds` says how old they are. An address
//! that could not be parsed has no instance name and is not pushed.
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
//! - `issuer` - Certificate issuer: its organization, else its common name, else `-`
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
use std::time::{SystemTime, UNIX_EPOCH};

use prometheus::proto::MetricFamily;
use prometheus::{labels, Gauge, GaugeVec, Opts, Registry};
use tracing::warn;

use tlschecker::verdict::{Assessment, Verdict};
use tlschecker::RevocationStatus;
use tlschecker::TLS;

use crate::{issuer_name, HostFailure, HostReport};

const CHECK_SUCCESS: &str = "tlschecker_check_success";
const CHECK_SUCCESS_HELP: &str = "1 if the host was checked, 0 if it could not be checked";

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
/// `status` is the host's assessment under the run's policy, exported as
/// `tlschecker_verdict` and `tlschecker_findings`; `checked_at` (Unix seconds)
/// becomes `tlschecker_last_success_timestamp_seconds`.
pub(crate) fn host_metric_families(
    tls: &TLS,
    status: &Assessment,
    min_validity: i32,
    checked_at: f64,
) -> Vec<MetricFamily> {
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
        "certificate revocation status",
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

    register_gauge(CHECK_SUCCESS, CHECK_SUCCESS_HELP, 1.0);
    register_gauge(
        "tlschecker_last_success_timestamp_seconds",
        "Unix time of the last run that checked this host",
        checked_at,
    );

    // 0 = healthy, 1 = warning, 2 = critical
    let verdict_value = match status.verdict {
        Verdict::Healthy => 0.0,
        Verdict::Warning => 1.0,
        Verdict::Critical => 2.0,
    };
    register_gauge(
        "tlschecker_verdict",
        "host status: 0 healthy, 1 warning, 2 critical (same rules as the CLI status and exit code)",
        verdict_value,
    );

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

    // One series per (code, severity, allowed), counting the findings behind it
    // (e.g. two expiring intermediates). The message stays out: it is free
    // text, and a label per message would grow without bound.
    let mut findings: BTreeMap<(&str, &str, &str), u32> = BTreeMap::new();
    for f in &status.findings {
        let allowed = if f.allowed { "true" } else { "false" };
        *findings
            .entry((f.code.as_str(), f.severity.label(), allowed))
            .or_default() += 1;
    }
    if !findings.is_empty() {
        let opts = Opts::new(
            "tlschecker_findings",
            "findings behind tlschecker_verdict, by code, severity (under the run's policy) and allowed",
        );
        match GaugeVec::new(opts, &["code", "severity", "allowed"]) {
            Ok(vec) => {
                for ((code, severity, allowed), n) in findings {
                    vec.with_label_values(&[code, severity, allowed])
                        .set(f64::from(n));
                }
                if let Err(e) = registry.register(Box::new(vec)) {
                    warn!("Failed to register metric tlschecker_findings: {}", e);
                }
            }
            Err(e) => warn!("Failed to create metric tlschecker_findings: {}", e),
        }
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

/// The metric families pushed for a host that could not be checked:
/// `tlschecker_check_success` = 0 and `tlschecker_check_error_info{kind}` = 1.
pub(crate) fn failure_metric_families(kind: &str) -> Vec<MetricFamily> {
    let registry = Registry::new();
    let gauges = [
        (Opts::new(CHECK_SUCCESS, CHECK_SUCCESS_HELP), 0.0),
        (
            Opts::new(
                "tlschecker_check_error_info",
                "why the last check of this host failed (constant 1, only while it fails)",
            )
            .const_label("kind", kind),
            1.0,
        ),
    ];
    for (opts, value) in gauges {
        let name = opts.name.clone();
        match Gauge::with_opts(opts) {
            Ok(gauge) => {
                gauge.set(value);
                if let Err(e) = registry.register(Box::new(gauge)) {
                    warn!("Failed to register metric {}: {}", name, e);
                }
            }
            Err(e) => warn!("Failed to create metric {}: {}", name, e),
        }
    }
    registry.gather()
}

/// Pushes TLS certificate metrics to a Prometheus Push Gateway.
///
/// This function exports certificate metrics for each checked host to a Prometheus
/// Push Gateway, making the data available for monitoring, alerting, and visualization.
///
/// # Arguments
///
/// * `reports` - Checked hosts with their status
/// * `failures` - Hosts that could not be checked (see the module documentation)
/// * `prometheus_address` - URL of the Prometheus Push Gateway (e.g., "http://localhost:9091")
/// * `min_validity` - Explicit `--min-validity` in days (0 = unset / disabled)
///
/// # Metrics Exported
///
/// For each certificate (one push per host, keyed by `instance=<target>`, i.e.
/// `host` or `host:port`):
/// - Days and hours until expiration
/// - Revocation status (0-3, see module documentation)
/// - Grade score (only when grading was performed)
/// - `tlschecker_verdict` (0 healthy, 1 warning, 2 critical) and the
///   `tlschecker_findings` behind it
/// - `below_min_validity` (0/1)
/// - `tlschecker_post_quantum_key_exchange` (when the key exchange is known)
/// - `tlschecker_check_success` = 1 and `tlschecker_last_success_timestamp_seconds`
/// - `tlschecker_certificate_info` = 1, carrying the
///   `cipher`/`cipher_protocol_version`/`issuer`/`grade`/`key_exchange` labels
///
/// For each host that could not be checked, a `POST` of
/// `tlschecker_check_success` = 0 and `tlschecker_check_error_info{kind}`,
/// which keeps the host's last known values.
///
/// # Error Handling
///
/// A failed push (network error, gateway unavailable, etc.) is logged via
/// `tracing::warn!` (stderr) per host and skipped; one unreachable host never
/// aborts the others, and the function never panics.
///
/// # Example
///
/// ```ignore
/// // `reports` come from `collect` in main.rs: each checked host with its status.
/// // `address` is the push gateway root — `/metrics/job/tlschecker/instance/<target>`
/// // is appended internally. `min_validity` (days, 0 = off) drives the
/// // `tlschecker_below_min_validity` gauge.
/// prometheus_metrics(&reports, &failures, "http://localhost:9091", 30);
/// ```
pub fn prometheus_metrics(
    reports: &[HostReport],
    failures: &[HostFailure],
    prometheus_address: &str,
    min_validity: i32,
) {
    let checked_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64().floor());
    for report in reports {
        let tls = &report.tls;
        let metric_families = host_metric_families(tls, &report.status, min_validity, checked_at);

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
            prometheus_address,
            metric_families,
            None,
        );

        if let Err(e) = prometheus_client {
            warn!(
                "Failed to push metrics to prometheus for {}: {}",
                instance, e
            );
        }
    }

    // POST, not PUT: replace only these two metrics, so the host's last known
    // certificate values stay (with their last-success timestamp).
    for failure in failures {
        let Some(instance) = failure.target() else {
            continue; // an unparsable address has no instance name
        };
        if let Err(e) = prometheus::push_add_metrics(
            "tlschecker",
            labels! {
                "instance".to_owned() => instance.clone(),
            },
            prometheus_address,
            failure_metric_families(failure.kind),
            None,
        ) {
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
        }
    }

    /// The host's metric families with its status under the default policy.
    fn families(tls: &TLS, min_validity: i32) -> Vec<MetricFamily> {
        families_under(tls, &VerdictPolicy::default(), min_validity)
    }

    fn families_under(tls: &TLS, policy: &VerdictPolicy, min_validity: i32) -> Vec<MetricFamily> {
        host_metric_families(tls, &tls.assess(policy), min_validity, 1_800_000_000.0)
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
        let allowed = VerdictPolicy {
            allow: vec![FindingCode::HostnameMismatch],
            ..VerdictPolicy::default()
        };
        assert_eq!(
            gauge_value(
                &families_under(&mismatch, &allowed, 0),
                "tlschecker_verdict"
            ),
            0.0
        );
    }

    /// Every series of `name` as (sorted `label=value` pairs, value).
    fn series(families: &[MetricFamily], name: &str) -> Vec<(String, f64)> {
        let mut out: Vec<(String, f64)> = families
            .iter()
            .filter(|f| f.name() == name)
            .flat_map(|f| f.get_metric())
            .map(|m| {
                let mut labels: Vec<String> = m
                    .get_label()
                    .iter()
                    .map(|l| format!("{}={}", l.name(), l.value()))
                    .collect();
                labels.sort();
                (labels.join(","), m.get_gauge().value())
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[test]
    fn test_findings_gauge_counts_by_code_severity_and_allowed() {
        let tls = make_test_tls();
        assert!(!family_names(&families(&tls, 0)).contains(&"tlschecker_findings"));

        let mut tls = make_test_tls();
        tls.certificate.is_self_signed = true;
        tls.certificate.security_warnings = vec![
            tlschecker::SecurityWarning::ExpiringIntermediate("a".to_string()),
            tlschecker::SecurityWarning::ExpiringIntermediate("b".to_string()),
            tlschecker::SecurityWarning::HostnameMismatch("c".to_string()),
        ];
        let policy = VerdictPolicy {
            allow: vec![FindingCode::HostnameMismatch],
            ..VerdictPolicy::default()
        };
        assert_eq!(
            series(&families_under(&tls, &policy, 0), "tlschecker_findings"),
            vec![
                (
                    "allowed=false,code=expiring-intermediate,severity=warning".to_string(),
                    2.0
                ),
                (
                    "allowed=false,code=self-signed,severity=warning".to_string(),
                    1.0
                ),
                (
                    "allowed=true,code=hostname-mismatch,severity=critical".to_string(),
                    1.0
                ),
            ]
        );
    }

    #[test]
    fn test_findings_gauge_uses_the_run_policy_severity() {
        let mut tls = make_test_tls();
        tls.certificate.security_warnings =
            vec![tlschecker::SecurityWarning::ClassicalKeyExchange(
                "x25519".to_string(),
            )];
        let label = |policy: &VerdictPolicy| {
            series(&families_under(&tls, policy, 0), "tlschecker_findings")[0]
                .0
                .clone()
        };
        assert_eq!(
            label(&VerdictPolicy::default()),
            "allowed=false,code=classical-key-exchange,severity=info"
        );
        let require_pq = VerdictPolicy {
            require_pq: true,
            ..VerdictPolicy::default()
        };
        assert_eq!(
            label(&require_pq),
            "allowed=false,code=classical-key-exchange,severity=warning"
        );
    }

    #[test]
    fn test_checked_host_reports_success_and_when() {
        let gauges = families(&make_test_tls(), 0);
        assert_eq!(gauge_value(&gauges, "tlschecker_check_success"), 1.0);
        assert_eq!(
            gauge_value(&gauges, "tlschecker_last_success_timestamp_seconds"),
            1_800_000_000.0
        );
        // The failure info only exists while a check fails.
        assert!(!family_names(&gauges).contains(&"tlschecker_check_error_info"));
    }

    #[test]
    fn test_failure_metric_families() {
        let gauges = failure_metric_families("dns");
        assert_eq!(
            family_names(&gauges),
            vec!["tlschecker_check_error_info", "tlschecker_check_success"]
        );
        assert_eq!(gauge_value(&gauges, "tlschecker_check_success"), 0.0);
        assert_eq!(
            series(&gauges, "tlschecker_check_error_info"),
            vec![("kind=dns".to_string(), 1.0)]
        );
    }

    #[test]
    fn test_issuer_label_falls_back_to_the_common_name() {
        let issuer = |tls: &TLS| {
            families(tls, 0)
                .iter()
                .find(|f| f.name() == "tlschecker_certificate_info")
                .unwrap()
                .get_metric()[0]
                .get_label()
                .iter()
                .find(|l| l.name() == "issuer")
                .unwrap()
                .value()
                .to_string()
        };
        let mut tls = make_test_tls();
        assert_eq!(issuer(&tls), "Test CA");
        // No organization: the library's "None" placeholder is not a name.
        tls.certificate.issued.organization = "None".to_string();
        assert_eq!(issuer(&tls), "Test CA Root");
        tls.certificate.issued.common_name = "None".to_string();
        assert_eq!(issuer(&tls), "-");
    }

    #[test]
    fn test_checked_hosts_are_put_and_failures_posted() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::{TcpListener, TcpStream};

        // A gateway that records each request line until it gets /stop.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let gateway = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some(v) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                stream
                    .write_all(
                        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                let request = request.trim_end().to_string();
                if request.starts_with("GET /stop") {
                    break;
                }
                requests.push(request);
            }
            requests
        });

        let tls = make_test_tls();
        let reports = [HostReport {
            index: 0,
            label: "test.example.com".to_string(),
            port: 443,
            status: tls.assess(&VerdictPolicy::default()),
            tls,
        }];
        let failure = |label: &str, kind| HostFailure {
            index: 1,
            label: label.to_string(),
            kind,
            detail: String::new(),
        };
        let failures = [
            failure("down.example:8443", "dns"),
            // No instance name: not pushed.
            failure("example.com:99999", "invalid"),
        ];
        prometheus_metrics(&reports, &failures, &format!("http://{addr}"), 0);

        TcpStream::connect(addr)
            .unwrap()
            .write_all(b"GET /stop HTTP/1.1\r\n\r\n")
            .unwrap();
        assert_eq!(
            gateway.join().unwrap(),
            vec![
                // Replaces the host's whole group...
                "PUT /metrics/job/tlschecker/instance/test.example.com HTTP/1.1",
                // ...while a failure keeps its last known values.
                "POST /metrics/job/tlschecker/instance/down.example:8443 HTTP/1.1",
            ]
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
}
