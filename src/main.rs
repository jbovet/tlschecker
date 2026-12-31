use std::collections::VecDeque;
use std::io::IsTerminal;
use std::panic;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
mod config;
mod diagnostics;
mod escape;
mod exit;
mod json;
mod metrics;
mod tui;

use clap::error::{ContextKind, ContextValue};
use clap::{CommandFactory, Parser, ValueEnum};
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Attribute, Cell, CellAlignment, Color, ContentArrangement, Table};

use tlschecker::verdict::{Assessment, Finding, FindingCode, Verdict, VerdictPolicy};
use tlschecker::Reach;
use tlschecker::RevocationStatus;
use tlschecker::TrustStatus;
use tlschecker::TLS;
use url::Url;

use anyhow::Result;
use config::{Config, ConfigError};
use escape::{escape, escape_cell, Report};
use exit::{FailOn, Gate, RunStatus, RunTally};
use tlschecker::TLSError;
use tracing::{error, info, warn};

/// The config file read from the current directory when `--config` is not
/// given.
const DEFAULT_CONFIG_FILE: &str = "tlschecker.toml";

/// The exit-status table appended to `--help`.
const EXIT_STATUS_HELP: &str = "\
Exit status:
  0  OK: no checked host reached the --fail-on level and every host was checked
     (with --allow-unreachable: at least one host was checked)
  1  Certificate problem: a host's status is at or above --fail-on (default
     critical: expired, revoked, hostname mismatch, or inside the critical
     expiry window)
  2  Usage or configuration error; nothing was checked
  3  A host could not be checked (DNS, connection, handshake, invalid address)
  4  Internal error after the run started
  When both apply, 1 wins over 3.";

/// Check TLS certificates: expiry, revocation, hostname and chain.
///
/// Checks TLS certificates for multiple hosts, validates expiration dates, and
/// optionally checks revocation status.
///
/// On an interactive terminal it launches a live dashboard by default (j/k
/// move, Enter inspect a host, q quit). Pipe the output, pass `-o <format>`, or
/// use `--no-dashboard` for non-interactive JSON/text/summary output.
#[derive(Parser)]
#[command(author, version, about, long_about, after_long_help = EXIT_STATUS_HELP)]
struct Args {
    /// Hosts to check: host, host:port or a URL, e.g. example.com
    /// example.com:8443 https://example.com:9443. A written port is always
    /// used; without one, 443 is checked (also for http:// URLs). `-` reads
    /// the list from stdin (see --hosts-file).
    #[clap(value_parser)]
    addresses: Vec<String>,

    /// Read hosts from a file (`-` for stdin), in addition to any given as
    /// arguments: whitespace-separated, blank lines and `#` comments ignored.
    #[arg(long, value_name = "PATH")]
    hosts_file: Option<String>,

    /// Path to a TOML configuration file
    #[arg(short, long)]
    config: Option<String>,

    /// Print an example configuration file to stdout and exit
    #[arg(long)]
    generate_config: bool,

    /// Output format for certificate results
    #[arg(short, long, value_enum)]
    output: Option<OutFormat>,

    /// Summary table: also show the hours left, the cipher suite and the key exchange.
    #[arg(long)]
    wide: bool,

    /// Print a shell completion script to stdout and exit, e.g.
    /// `tlschecker --completions bash > /etc/bash_completion.d/tlschecker`.
    #[arg(long, value_name = "SHELL")]
    completions: Option<clap_complete::Shell>,

    /// Show more on stderr: -v adds info (e.g. the raw error behind a hint),
    /// -vv debug. RUST_LOG, when set, overrides it.
    #[arg(short, long, action = clap::ArgAction::Count, conflicts_with = "quiet")]
    verbose: u8,

    /// Show only errors on stderr (no warnings).
    #[arg(short, long)]
    quiet: bool,

    /// Disable the interactive dashboard and use the classic formatter.
    ///
    /// The dashboard is the default on an interactive terminal; this forces the
    /// non-interactive output (summary by default, or whatever `-o`/config
    /// selects) even when stdout is a TTY.
    #[arg(long)]
    no_dashboard: bool,

    /// Deprecated: use --fail-on.
    ///
    /// 0 maps to `--fail-on never`, 1 is the default and has no effect; any
    /// other value is an error. Removed in tlschecker 4.
    #[arg(long, hide = true, allow_negative_numbers = true)]
    exit_code: Option<i32>,

    /// Status level that fails the run with exit code 1 [default: critical].
    /// critical: expired, revoked, not valid for the checked name, or inside
    /// the critical expiry window (see --min-validity). warning: also
    /// self-signed, untrusted chain, any other security warning, or fewer than
    /// 30 days left. never: report only; hosts that could not be checked still
    /// exit 3.
    #[arg(long, value_enum, value_name = "LEVEL")]
    fail_on: Option<FailOn>,

    /// Accept a finding: it is still reported (marked "allowed") but no
    /// longer affects any host's status or the exit code. Comma-separated or
    /// repeated. One of: hostname-mismatch, self-signed, untrusted,
    /// invalid-chain-signature, incomplete-chain, invalid-chain-order,
    /// weak-signature, weak-key, expiring-intermediate, weak-protocol,
    /// weak-cipher, weak-key-exchange, misissuance, not-in-ct,
    /// classical-key-exchange.
    #[arg(
        long,
        value_name = "FINDING",
        value_delimiter = ',',
        value_parser = parse_allowed_finding
    )]
    allow: Vec<FindingCode>,

    /// With --check-revocation, query OCSP and CRL servers at internal
    /// addresses for any host. By default a certificate may lead to them only
    /// if its host was checked at a private address, such as 10.0.0.0/8; a
    /// global IPv6 address is not one. Loopback addresses are queried only for
    /// hosts checked at one. Link-local addresses and known cloud metadata
    /// services are never queried.
    #[arg(long)]
    allow_internal_urls: bool,

    /// Do not fail (exit 3) when a host cannot be reached (DNS, connection,
    /// handshake). The run still exits 3 if no host could be checked at all or
    /// a host address is invalid.
    #[arg(long)]
    allow_unreachable: bool,

    /// Push certificate metrics to a Prometheus Push Gateway
    #[arg(long)]
    prometheus: bool,

    /// Prometheus Push Gateway URL [default: http://localhost:9091]
    ///
    /// For a gateway behind basic authentication, set the environment variables
    /// TLSCHECKER_PROMETHEUS_USERNAME and TLSCHECKER_PROMETHEUS_PASSWORD rather
    /// than putting the credentials in this URL.
    #[arg(long)]
    prometheus_address: Option<String>,

    /// Check certificate revocation status via OCSP and CRL.
    ///
    /// Queries OCSP responders first, then falls back to CRL
    /// distribution points. Adds latency due to network requests.
    #[arg(long)]
    check_revocation: bool,

    /// Enable TLS configuration grading (A+ to F).
    ///
    /// Evaluates protocol version, cipher strength, key exchange,
    /// certificate key size, and trust chain to produce a composite
    /// letter grade for each host.
    #[arg(long)]
    grade: bool,

    /// Certificates with fewer than DAYS days left are Critical (status and
    /// exit code). Default: 15 days, or the last sixth of the certificate's
    /// lifetime when that is shorter. 0 makes only expired certificates
    /// Critical. Also drives the tlschecker_below_min_validity Prometheus gauge
    /// (0 when unset).
    #[arg(
        long,
        value_name = "DAYS",
        allow_negative_numbers = true,
        value_parser = clap::value_parser!(i32).range(0..)
    )]
    min_validity: Option<i32>,

    /// Enumerate all supported TLS protocol versions and cipher suites.
    ///
    /// Actively probes the server with many short handshakes (one per
    /// version/cipher), so it is slower than a normal check. Results appear in
    /// the dashboard's detail explorer and in text/JSON output. Implies --grade,
    /// so the grade (and thus the scan) is also surfaced in the summary table.
    #[arg(long)]
    scan: bool,

    /// Export the presented certificate chain as PEM and exit.
    ///
    /// Prints the leaf certificate followed by any intermediates the server
    /// sent, instead of the normal formatted report.
    #[arg(long)]
    export_pem: bool,

    /// Deprecated no-op: hosts that could not be checked now exit 3 by
    /// default (see --allow-unreachable). Removed in tlschecker 4.
    #[arg(long, hide = true)]
    fail_on_error: bool,

    /// Seconds to spend connecting to each host before giving up [default: 30].
    ///
    /// This is one budget for connecting to a host — shared across every
    /// address its hostname resolves to — and completing the TLS handshake.
    /// Lower it to keep a large host list moving when some hosts are
    /// unreachable; raise it for slow links.
    ///
    /// It does NOT bound the whole check: --check-revocation (OCSP/CRL) and
    /// --ct-check keep their own timeouts, and --scan gives each of its many
    /// connections at most 10s, and all of them together 5 minutes.
    #[arg(long, value_name = "SECONDS")]
    connect_timeout: Option<u64>,

    /// Hosts to check at the same time [default: 32, max: 128].
    ///
    /// Checks spend their time waiting on the network, not the CPU, so this
    /// does not depend on the machine's cores: a container limited to one CPU
    /// runs as many checks at once as a large server. Raise it for large host
    /// lists; lower it to go easy on a shared network or a single target.
    #[arg(long, value_name = "N")]
    concurrency: Option<usize>,

    /// Look the presented leaf certificate up in public Certificate
    /// Transparency logs (via crt.sh).
    ///
    /// Confirms whether the certificate has been logged in CT — a requirement
    /// modern browsers enforce for publicly-trusted certificates. Performs a
    /// network request to an external service, so it adds latency and is
    /// opt-in. Results appear in the dashboard's detail explorer and in
    /// text/JSON output. A certificate absent from CT is reported as an
    /// informational finding: it affects neither the status nor the grade.
    #[arg(long)]
    ct_check: bool,

    /// Report a key exchange that is not post-quantum.
    ///
    /// The negotiated key exchange (for example X25519MLKEM768, a hybrid with
    /// the post-quantum ML-KEM, or the classical x25519) is always shown. With
    /// this flag a classical one is also listed as an informational finding,
    /// `classical-key-exchange`: traffic recorded now could be decrypted by a
    /// future quantum computer. It does not affect the grade, nor the status
    /// unless --require-pq makes it a warning.
    #[arg(long)]
    pq_check: bool,

    /// Require a post-quantum key exchange (implies --pq-check).
    ///
    /// A classical key exchange becomes a warning instead of informational,
    /// so `--fail-on warning` fails the run on a host that is not
    /// post-quantum yet. A key exchange that could not be identified is not a
    /// finding; such hosts are counted in a note on stderr.
    #[arg(long)]
    require_pq: bool,

    /// Report quantum-vulnerable certificate keys, with NIST's dates.
    ///
    /// Lists the leaf's and the intermediates' keys a quantum computer could
    /// break as informational `quantum-vulnerable-key` findings, with the
    /// status NIST gives them (Cryptographic Algorithm Transitions, December
    /// 2026): P-224, P-256 and Ed25519 are deprecated now and disallowed for
    /// new signatures after 2027-12-31; RSA, P-384, P-521 and Ed448 are
    /// deprecated after 2028-12-31 and planned to be disallowed after
    /// 2032-12-31. A key already reported as weak is left to that finding. It
    /// does not affect the grade or the status.
    #[arg(long)]
    crypto_transition: bool,
}

/// Parses one `--allow` value, rejecting findings that cannot be accepted.
fn parse_allowed_finding(s: &str) -> Result<FindingCode, String> {
    let code: FindingCode = s.parse()?;
    if code.is_allowable() {
        Ok(code)
    } else if code == FindingCode::ExpiresSoon {
        Err("'expires-soon' cannot be allowed; use --min-validity".to_string())
    } else {
        Err(format!(
            "'{s}' cannot be allowed; use --fail-on never to report without failing"
        ))
    }
}

/// Output format for certificate information.
///
/// Selects the non-interactive output. On a TTY the interactive dashboard is
/// used by default instead; these formats apply when stdout is piped, when one
/// is chosen explicitly via `-o`/config, or with `--no-dashboard`.
///
/// - **Json**: Machine-readable JSON format for programmatic consumption
/// - **Text**: Human-readable detailed text format showing all certificate fields
/// - **Summary**: Colored table format with certificate health indicators
///   (default for non-interactive output)
///
/// # Summary Format Columns
///
/// The summary table includes Host, Days left, Issuer, Protocol, Revocation
/// and Status (Healthy/Warning/Critical), plus Grade / CT when they ran;
/// `--wide` adds Hours left, Cipher Suite and Key Exchange.
///
/// # Status
///
/// Status (Healthy/Warning/Critical) comes from `tlschecker::verdict::assess`,
/// the same rules the dashboard, JSON, Prometheus and the exit code use; see
/// README *Status & exit codes*.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum OutFormat {
    /// JSON format for programmatic parsing
    Json,
    /// Detailed text format showing all certificate fields
    Text,
    /// Summary table format with color-coded status (default for
    /// non-interactive/piped output)
    Summary,
}

impl std::fmt::Display for OutFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutFormat::Json => write!(f, "json"),
            OutFormat::Text => write!(f, "text"),
            OutFormat::Summary => write!(f, "summary"),
        }
    }
}

impl std::str::FromStr for OutFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "json" => Ok(OutFormat::Json),
            "text" => Ok(OutFormat::Text),
            "summary" => Ok(OutFormat::Summary),
            _ => Err(format!("Invalid output format: {}", s)),
        }
    }
}

/// One checked host as every non-interactive output sees it: the check
/// result plus its status under the run's [`VerdictPolicy`].
///
/// JSON output does not serialize this type directly: it goes through the
/// versioned schema in [`json`], so internal changes cannot reshape it.
pub(crate) struct HostReport {
    /// Position of the host in the input list.
    pub index: usize,
    /// The host exactly as the user supplied it.
    pub label: String,
    /// The port that was checked (443 when the input named none). `TLS` only
    /// carries the hostname, so without it two ports of one host are
    /// indistinguishable in every output.
    pub port: u16,
    pub tls: TLS,
    /// Assessed once, when the report is built (see [`collect`]).
    pub status: Assessment,
}

/// A host that could not be checked at all (DNS, connection, handshake,
/// invalid address, …). Text and summary report these on stderr; JSON lists
/// them as `"outcome": "error"` entries.
pub(crate) struct HostFailure {
    /// Position of the host in the input list.
    pub index: usize,
    /// The host exactly as the user supplied it.
    pub label: String,
    /// Failure class (see [`error_kind`]).
    pub kind: &'static str,
    /// Full error message.
    pub detail: String,
}

impl HostReport {
    /// How this host is named in every output: see [`display_target`].
    pub(crate) fn target(&self) -> String {
        display_target(&self.tls.certificate.hostname, self.port)
    }
}

/// The port checked when an address names none (same default as
/// [`TLS::from`]).
const DEFAULT_TLS_PORT: u16 = 443;

/// `host` on the default port, `host:port` otherwise (`[v6]:port` for IPv6
/// literals), so two ports of the same host never share a label. An IPv6 host
/// may arrive already bracketed (`parse_host_port` keeps the URL parser's
/// `[::1]`), so brackets are only added when missing.
pub(crate) fn display_target(host: &str, port: u16) -> String {
    if port == DEFAULT_TLS_PORT {
        host.to_string()
    } else if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Trait for formatting TLS certificate output.
///
/// Implementations of this trait define how certificate data is presented
/// to the user in different formats (Text, JSON, Summary).
trait Formatter {
    /// Formats the given host reports into a displayable string.
    ///
    /// # Arguments
    ///
    /// * `reports` - Checked hosts with their status, in input order
    ///
    /// # Returns
    ///
    /// A formatted string ready for display.
    fn format(&self, reports: &[HostReport]) -> String;

    /// Formats a whole run: the checked hosts plus the ones that could not be
    /// checked. Only JSON lists failures (text and summary leave them to
    /// stderr), so by default this is [`Formatter::format`].
    fn format_run(&self, reports: &[HostReport], _failures: &[HostFailure]) -> String {
        self.format(reports)
    }
}

/// Returns the display label and message for a security warning.
///
/// Single source of truth for all frontends (text, summary, dashboard): the
/// label is [`FindingCode::label`], so a new `SecurityWarning` variant only
/// needs classifying in `tlschecker::verdict::classify`.
pub(crate) fn warning_label(warning: &tlschecker::SecurityWarning) -> (&'static str, &str) {
    (warning.code().label(), warning.message())
}

/// The bracketed tag a finding is printed with: its severity (`critical`,
/// `warning`, `info`), prefixed with `allowed` when `--allow` accepted it.
pub(crate) fn finding_tag(finding: &Finding) -> String {
    if finding.allowed {
        format!("allowed {}", finding.severity.label())
    } else {
        finding.severity.label().to_string()
    }
}

/// The summary table's Status cell for a verdict.
fn verdict_cell(verdict: Verdict) -> Cell {
    let color = match verdict {
        Verdict::Healthy => Color::Green,
        Verdict::Warning => Color::Yellow,
        Verdict::Critical => Color::Red,
    };
    Cell::new(verdict.label())
        .add_attribute(Attribute::Bold)
        .fg(color)
        .set_alignment(CellAlignment::Center)
}

/// How a status reads, independent of any frontend's palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    /// The check passed.
    Good,
    /// The check found a problem.
    Bad,
    /// The check was requested but could not reach a verdict.
    Unverified,
    /// The check was not requested.
    Muted,
}

/// A status as displayed: short text, optional detail, and its tone.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StatusLabel<'a> {
    pub text: &'static str,
    pub detail: Option<&'a str>,
    pub tone: Tone,
}

/// Display label for a certificate's revocation status.
///
/// Single source of truth for all frontends (text, summary, dashboard), like
/// [`warning_label`]. `Good` reads "Not revoked" — it says nothing about the
/// certificate otherwise being valid. For `Revoked` the detail is the
/// library's reason with its leading "Revoked " dropped, since the text
/// already says so; for `Unknown` it is why the check failed.
pub(crate) fn revocation_label(cert: &tlschecker::CertificateInfo) -> StatusLabel<'_> {
    revocation_label_of(&cert.revocation_status, cert.revocation_detail.as_deref())
}

/// [`revocation_label`] for any certificate of the chain, given its status and
/// why it is unknown.
pub(crate) fn revocation_label_of<'a>(
    status: &'a RevocationStatus,
    detail: Option<&'a str>,
) -> StatusLabel<'a> {
    match status {
        RevocationStatus::Good => StatusLabel {
            text: "Not revoked",
            detail: None,
            tone: Tone::Good,
        },
        RevocationStatus::Revoked(reason) => StatusLabel {
            text: "Revoked",
            detail: Some(reason.strip_prefix("Revoked ").unwrap_or(reason)),
            tone: Tone::Bad,
        },
        RevocationStatus::Unknown => StatusLabel {
            text: "Unknown",
            detail,
            tone: Tone::Unverified,
        },
        RevocationStatus::NotChecked => StatusLabel {
            text: "Not checked",
            detail: None,
            tone: Tone::Muted,
        },
    }
}

/// Display label for the CT lookup, or `None` when `--ct-check` was not
/// requested. The detail is the crt.sh link for `Logged` and why the lookup
/// failed (plus any embedded-SCT evidence) for `Unknown`.
pub(crate) fn ct_label(tls: &TLS) -> Option<StatusLabel<'_>> {
    Some(match tls.ct.as_ref()? {
        tlschecker::ct::CtStatus::Logged { crtsh_url, .. } => StatusLabel {
            text: "Logged",
            detail: Some(crtsh_url),
            tone: Tone::Good,
        },
        tlschecker::ct::CtStatus::NotLogged => StatusLabel {
            text: "Not logged",
            detail: None,
            tone: Tone::Bad,
        },
        tlschecker::ct::CtStatus::Unknown => StatusLabel {
            text: "Unknown",
            detail: tls.ct_detail.as_deref(),
            tone: Tone::Unverified,
        },
    })
}

/// Text formatter - outputs detailed certificate information.
///
/// Displays all certificate fields in a human-readable text format,
/// including subject, issuer, validity dates, SANs, and certificate chain.
struct TextFormat;

/// JSON formatter - outputs certificate data as JSON.
///
/// Serializes certificate information to pretty-printed JSON format,
/// suitable for programmatic consumption and integration with other tools.
struct JsonFormat;

/// Summary formatter - outputs a colored table of certificate information.
///
/// One row per host — `Host | Days left | Issuer | Protocol | Revocation |
/// Status`, plus Grade / CT when they ran — then a "Findings" section. `wide`
/// (`--wide`) adds the hours left, the cipher suite and the key exchange;
/// everything else is in text and JSON output.
#[derive(Default)]
struct SummaryFormat {
    wide: bool,
}

/// The negotiated key exchange's display form, or `unknown`.
fn key_exchange_text(cipher: &tlschecker::Cipher) -> String {
    cipher
        .key_exchange
        .as_ref()
        .map_or_else(|| "unknown".to_string(), |k| k.label())
}

/// The issuer to show in one cell: its organization, else its common name
/// (many private and test CAs set only a CN), else `-`. Also the `issuer`
/// label of the Prometheus info metric, so the two never disagree.
pub(crate) fn issuer_name(issuer: &tlschecker::Issuer) -> &str {
    [&issuer.organization, &issuer.common_name]
        .into_iter()
        .find(|v| !v.is_empty() && v.as_str() != "None")
        .map_or("-", String::as_str)
}

impl Formatter for TextFormat {
    fn format(&self, reports: &[HostReport]) -> String {
        let mut output = Report::default();

        for report in reports {
            let rs = &report.tls;
            let cert = &rs.certificate;
            writeln!(output, "--------------------------------------").unwrap();
            writeln!(output, "Hostname: {}", cert.hostname).unwrap();
            writeln!(output, "Port: {}", report.port).unwrap();
            writeln!(output, "Status: {}", report.status.verdict.label()).unwrap();
            writeln!(output, "Issued domain: {}", cert.subject.common_name).unwrap();
            writeln!(output, "Subject Name:").unwrap();
            writeln!(
                output,
                "\tCountry or Region: {}",
                cert.subject.country_or_region
            )
            .unwrap();
            writeln!(
                output,
                "\tState or Province: {}",
                cert.subject.state_or_province
            )
            .unwrap();
            writeln!(output, "\tLocality: {}", cert.subject.locality).unwrap();
            writeln!(
                output,
                "\tOrganizational Unit: {}",
                cert.subject.organization_unit
            )
            .unwrap();
            writeln!(output, "\tOrganization: {}", cert.subject.organization).unwrap();
            writeln!(output, "\tCommon Name: {}", cert.subject.common_name).unwrap();
            writeln!(output, "Issuer Name:").unwrap();
            writeln!(
                output,
                "\tCountry or Region: {}",
                cert.issued.country_or_region
            )
            .unwrap();
            writeln!(output, "\tOrganization: {}", cert.issued.organization).unwrap();
            writeln!(output, "\tCommon Name: {}", cert.issued.common_name).unwrap();
            writeln!(output, "Valid from: {}", cert.valid_from).unwrap();
            writeln!(output, "Valid to: {}", cert.valid_to).unwrap();
            writeln!(output, "Days left: {}", cert.validity_days).unwrap();
            writeln!(output, "Hours left: {}", cert.validity_hours).unwrap();
            writeln!(output, "Self-signed: {}", cert.is_self_signed).unwrap();
            writeln!(output, "Expired: {}", cert.is_expired).unwrap();
            match cert.x509_version() {
                Some(version) => writeln!(output, "Certificate version: {version}"),
                None => writeln!(output, "Certificate version: unknown"),
            }
            .unwrap();
            writeln!(output, "Certificate algorithm: {}", cert.cert_alg).unwrap();
            writeln!(output, "Certificate S/N: {}", cert.cert_sn).unwrap();
            writeln!(output, "SHA-256 Fingerprint: {}", cert.cert_sha256).unwrap();
            writeln!(output, "SHA-1 Fingerprint: {}", cert.cert_sha1).unwrap();
            if let Some(skid) = &cert.subject_key_id {
                writeln!(output, "Subject Key ID: {}", skid).unwrap();
            }
            if let Some(akid) = &cert.authority_key_id {
                writeln!(output, "Authority Key ID: {}", akid).unwrap();
            }
            if let Some(level) = &cert.validation_level {
                writeln!(output, "Validation Level: {}", level).unwrap();
            }
            if !cert.key_usage.is_empty() {
                writeln!(output, "Key Usage: {}", cert.key_usage.join(", ")).unwrap();
            }
            if !cert.ext_key_usage.is_empty() {
                writeln!(
                    output,
                    "Extended Key Usage: {}",
                    cert.ext_key_usage.join(", ")
                )
                .unwrap();
            }
            writeln!(
                output,
                "Basic Constraints: CA:{}{}",
                if cert.is_ca { "TRUE" } else { "FALSE" },
                match cert.path_len {
                    Some(n) => format!(", pathlen:{}", n),
                    None => String::new(),
                }
            )
            .unwrap();
            writeln!(
                output,
                "Certificate key: {} {}-bit",
                cert.cert_key_algorithm, cert.cert_key_bits
            )
            .unwrap();
            if !cert.ocsp_urls.is_empty() {
                writeln!(output, "OCSP responders: {}", cert.ocsp_urls.join(", ")).unwrap();
            }
            if !cert.ca_issuer_urls.is_empty() {
                writeln!(output, "CA Issuers: {}", cert.ca_issuer_urls.join(", ")).unwrap();
            }
            if !cert.crl_urls.is_empty() {
                writeln!(
                    output,
                    "CRL distribution points: {}",
                    cert.crl_urls.join(", ")
                )
                .unwrap();
            }
            writeln!(
                output,
                "Cipher suite: {} ({}-bit)",
                rs.cipher.name, rs.cipher.bits
            )
            .unwrap();
            writeln!(output, "Protocol: {}", rs.cipher.version).unwrap();
            writeln!(output, "Key exchange: {}", key_exchange_text(&rs.cipher)).unwrap();
            if let Some(alpn) = &rs.cipher.alpn {
                writeln!(output, "ALPN: {}", alpn).unwrap();
            }

            let revocation = revocation_label(cert);
            match revocation.detail {
                Some(detail) => writeln!(
                    output,
                    "Revocation Status: {} ({})",
                    revocation.text, detail
                ),
                None => writeln!(output, "Revocation Status: {}", revocation.text),
            }
            .unwrap();

            writeln!(
                output,
                "Trust: {}",
                match &cert.trust {
                    TrustStatus::Trusted => "Trusted (chains to a system root)".to_string(),
                    TrustStatus::Untrusted { reason } => format!("Untrusted ({})", reason),
                    TrustStatus::Unknown => "Unknown (no system trust store)".to_string(),
                }
            )
            .unwrap();

            if !report.status.findings.is_empty() {
                writeln!(output).unwrap();
                writeln!(output, "Findings:").unwrap();
                for finding in &report.status.findings {
                    writeln!(
                        output,
                        "  [{}] {}: {}",
                        finding_tag(finding),
                        finding.code.label(),
                        finding.message
                    )
                    .unwrap();
                }
            }

            // Embedded SCTs are read offline from the leaf and always available;
            // shown only when present.
            if !cert.scts.is_empty() {
                writeln!(output).unwrap();
                writeln!(
                    output,
                    "Embedded SCTs (Certificate Transparency): {}",
                    cert.scts.len()
                )
                .unwrap();
                for sct in &cert.scts {
                    writeln!(output, "  - log {} at {}", sct.log_id, sct.timestamp).unwrap();
                }
            }

            if let Some(ref ct) = rs.ct {
                writeln!(output).unwrap();
                writeln!(output, "Certificate Transparency:").unwrap();
                match ct {
                    tlschecker::ct::CtStatus::Logged { crtsh_url, .. } => {
                        writeln!(output, "  Logged: yes").unwrap();
                        writeln!(output, "  crt.sh: {}", crtsh_url).unwrap();
                    }
                    tlschecker::ct::CtStatus::NotLogged => {
                        writeln!(output, "  Logged: no").unwrap();
                    }
                    tlschecker::ct::CtStatus::Unknown => {
                        // The detail carries the embedded-SCT evidence too.
                        writeln!(
                            output,
                            "  Logged: unknown ({})",
                            rs.ct_detail.as_deref().unwrap_or("could not query crt.sh")
                        )
                        .unwrap();
                    }
                }
            }

            if let Some(ref scan) = rs.scan {
                // What a scan cut short found still holds, but it may have
                // missed some, and versions it did not reach are untested.
                let (partial, untested) = if scan.timed_out {
                    (" (may be incomplete: the scan ran out of time)", "")
                } else {
                    ("", " (this build's OpenSSL cannot offer it)")
                };
                writeln!(output).unwrap();
                writeln!(output, "Supported Protocols & Ciphers:{partial}").unwrap();
                for proto in &scan.protocols {
                    if !proto.tested {
                        writeln!(output, "  {}: not tested{untested}", proto.version).unwrap();
                    } else if proto.supported {
                        // A probe got no answer: what is listed is accepted,
                        // but the list may be missing some.
                        let partial = if proto.ciphers_complete {
                            ""
                        } else {
                            " (the cipher list may be incomplete)"
                        };
                        writeln!(output, "  {}: supported{partial}", proto.version).unwrap();
                        for cipher in &proto.ciphers {
                            writeln!(output, "    - {}", cipher).unwrap();
                        }
                    } else {
                        writeln!(output, "  {}: not supported", proto.version).unwrap();
                    }
                }

                // Only TLS 1.2 and 1.3 are enumerated (see ProtocolSupport).
                let enumerated: Vec<_> = scan
                    .protocols
                    .iter()
                    .filter_map(|p| {
                        Some((
                            p.version,
                            p.key_exchanges_complete,
                            p.key_exchanges.as_ref()?,
                        ))
                    })
                    .collect();
                if !enumerated.is_empty() {
                    writeln!(output).unwrap();
                    writeln!(output, "Supported Key Exchanges:").unwrap();
                    for (version, complete, kexes) in enumerated {
                        // A probe got no answer: what is listed is accepted,
                        // but the list may be missing some.
                        let partial = if complete { "" } else { " (may be incomplete)" };
                        if kexes.is_empty() {
                            writeln!(output, "  {version}: none identified{partial}").unwrap();
                            continue;
                        }
                        writeln!(output, "  {version}:{partial}").unwrap();
                        for kex in kexes {
                            let weak = if kex.weakness().is_some() {
                                " (weak)"
                            } else {
                                ""
                            };
                            writeln!(output, "    - {}{weak}", kex.label()).unwrap();
                        }
                    }
                }
            }

            if let Some(ref grade) = rs.grade {
                writeln!(output).unwrap();
                writeln!(
                    output,
                    "TLS Configuration Grade: {} (Score: {}/100)",
                    grade.grade, grade.score
                )
                .unwrap();
                writeln!(output, "  Category Breakdown:").unwrap();
                for cat in &grade.categories {
                    writeln!(
                        output,
                        "    {}: {}/100 - {}",
                        cat.category, cat.score, cat.reason
                    )
                    .unwrap();
                }
            }

            writeln!(output, "Subject Alternative Names:").unwrap();
            for san in &cert.sans {
                writeln!(output, "\tDNS Name: {}", san).unwrap();
            }

            if let Some(chains) = &cert.chain {
                // Leaf first, then whatever else the server sent.
                writeln!(output, "Certificate chain (as presented):").unwrap();
                for (i, c) in chains.iter().enumerate() {
                    writeln!(output, "Chain #{}", i + 1).unwrap();
                    writeln!(output, "\tSubject: {}", c.subject).unwrap();
                    writeln!(output, "\tValid from: {}", c.valid_from).unwrap();
                    writeln!(output, "\tValid until: {}", c.valid_to).unwrap();
                    writeln!(output, "\tIssuer: {}", c.issuer).unwrap();
                    writeln!(output, "\tSignature algorithm: {}", c.signature_algorithm).unwrap();
                    writeln!(output, "\tKey: {}", c.key_label()).unwrap();
                    // Only intermediates have one: the leaf's is above.
                    if c.revocation_status != RevocationStatus::NotChecked {
                        let label = revocation_label_of(
                            &c.revocation_status,
                            c.revocation_detail.as_deref(),
                        );
                        match label.detail {
                            Some(detail) => {
                                writeln!(output, "\tRevocation: {} ({})", label.text, detail)
                            }
                            None => writeln!(output, "\tRevocation: {}", label.text),
                        }
                        .unwrap();
                    }
                }
            }
        }
        output.into_string()
    }
}

/// Implement Formatter trait for SummaryFormat
impl Formatter for SummaryFormat {
    fn format(&self, reports: &[HostReport]) -> String {
        if reports.is_empty() {
            return String::new();
        }

        // Only show the Grade column when grading was actually performed for at
        // least one host; otherwise it would just be a column full of "-".
        let show_grade = reports.iter().any(|r| r.tls.grade.is_some());

        // Likewise, only show the CT column when a CT lookup was requested
        // (`--ct-check`) for at least one host. `ct.is_some()` ⇔ requested.
        let show_ct = reports.iter().any(|r| r.tls.ct.is_some());

        let mut output = Report::default();
        let mut table = Table::new();
        // Expired / self-signed are not columns: the Status column and the
        // Findings section below say both, with the reason.
        let mut header = vec!["Host", "Days left"];
        if self.wide {
            header.push("Hours left");
        }
        header.extend(["Issuer", "Protocol"]);
        if self.wide {
            header.extend(["Cipher Suite", "Key Exchange"]);
        }
        header.extend(["Revocation", "Status"]);
        if show_grade {
            header.push("Grade");
        }
        if show_ct {
            header.push("CT");
        }
        table
            // `Disabled` (natural width, no wrapping) rather than `Dynamic`:
            // `Dynamic` queries the ambient terminal width and wraps cells to
            // fit, which makes the output non-deterministic (it differs between
            // a TTY and a pipe, breaking tests) and mangles values like
            // hostnames and fingerprints mid-word. A wide table simply scrolls.
            .set_content_arrangement(ContentArrangement::Disabled)
            .load_style(UTF8_FULL)
            .set_header(header);

        for report in reports {
            let rs = &report.tls;
            let status_cell = verdict_cell(report.status.verdict);

            // The table has no room for the detail; text/JSON carry it.
            let revocation = revocation_label(&rs.certificate);
            let revocation_cell = Cell::new(revocation.text)
                .add_attribute(Attribute::Bold)
                .fg(match revocation.tone {
                    Tone::Good => Color::Green,
                    Tone::Bad => Color::Red,
                    Tone::Unverified => Color::Yellow,
                    Tone::Muted => Color::DarkGrey,
                })
                .set_alignment(CellAlignment::Center);

            let mut row = vec![
                Cell::new(escape(&report.target()))
                    .add_attribute(Attribute::Bold)
                    .fg(Color::Green),
                Cell::new(rs.certificate.validity_days).set_alignment(CellAlignment::Center),
            ];
            if self.wide {
                row.push(
                    Cell::new(rs.certificate.validity_hours).set_alignment(CellAlignment::Center),
                );
            }
            row.push(
                Cell::new(escape_cell(issuer_name(&rs.certificate.issued)))
                    .add_attribute(Attribute::Bold)
                    .fg(Color::Blue),
            );
            row.push(
                Cell::new(escape(&rs.cipher.version))
                    .add_attribute(Attribute::Bold)
                    .fg(Color::Green),
            );
            if self.wide {
                row.push(
                    Cell::new(escape(&rs.cipher.name))
                        .add_attribute(Attribute::Bold)
                        .fg(Color::Green),
                );
                let kex_color = match &rs.cipher.key_exchange {
                    Some(k) if k.weakness().is_some() => Color::Red,
                    Some(k) if k.is_post_quantum() => Color::Green,
                    Some(_) => Color::Reset,
                    None => Color::DarkGrey,
                };
                row.push(Cell::new(escape(&key_exchange_text(&rs.cipher))).fg(kex_color));
            }
            row.push(revocation_cell);
            row.push(status_cell);

            if show_grade {
                let grade_cell = match &rs.grade {
                    Some(grade) => {
                        let color = match grade.grade.as_str() {
                            "A+" | "A" => Color::Green,
                            "B" => Color::Yellow,
                            "C" | "D" | "F" => Color::Red,
                            _ => Color::White,
                        };
                        Cell::new(&grade.grade)
                            .add_attribute(Attribute::Bold)
                            .fg(color)
                            .set_alignment(CellAlignment::Center)
                    }
                    None => Cell::new("-")
                        .fg(Color::DarkGrey)
                        .set_alignment(CellAlignment::Center),
                };
                row.push(grade_cell);
            }

            if show_ct {
                let ct_cell = match &rs.ct {
                    Some(tlschecker::ct::CtStatus::Logged { .. }) => Cell::new("✓")
                        .add_attribute(Attribute::Bold)
                        .fg(Color::Green)
                        .set_alignment(CellAlignment::Center),
                    Some(tlschecker::ct::CtStatus::NotLogged) => Cell::new("✗")
                        .add_attribute(Attribute::Bold)
                        .fg(Color::Red)
                        .set_alignment(CellAlignment::Center),
                    Some(tlschecker::ct::CtStatus::Unknown) => Cell::new("?")
                        .add_attribute(Attribute::Bold)
                        .fg(Color::Yellow)
                        .set_alignment(CellAlignment::Center),
                    // Lookup not requested for this host (mixed-input runs).
                    None => Cell::new("-")
                        .fg(Color::DarkGrey)
                        .set_alignment(CellAlignment::Center),
                };
                row.push(ct_cell);
            }

            table.add_row(row);
        }
        output.push_table(&table);

        // The findings behind each host's status (hosts that could not be
        // checked are reported on stderr, not here).
        let with_findings: Vec<&HostReport> = reports
            .iter()
            .filter(|r| !r.status.findings.is_empty())
            .collect();

        if !with_findings.is_empty() {
            writeln!(output).unwrap();
            writeln!(output, "Findings:").unwrap();
            for report in with_findings {
                writeln!(output).unwrap();
                writeln!(
                    output,
                    "  Host: {} ({})",
                    report.target(),
                    report.status.verdict.label()
                )
                .unwrap();
                for finding in &report.status.findings {
                    writeln!(
                        output,
                        "    [{}] {}: {}",
                        finding_tag(finding),
                        finding.code.label(),
                        finding.message
                    )
                    .unwrap();
                }
            }
        }
        output.into_string()
    }
}

/// Implement Formatter trait for JsonFormat
impl Formatter for JsonFormat {
    fn format(&self, reports: &[HostReport]) -> String {
        json::render(reports, &[])
    }

    fn format_run(&self, reports: &[HostReport], failures: &[HostFailure]) -> String {
        json::render(reports, failures)
    }
}
/// Factory for creating formatter instances.
///
/// Implements the Factory design pattern to create appropriate formatter
/// instances based on the requested output format.
struct FormatterFactory;

impl FormatterFactory {
    /// Creates a new formatter instance for the specified output format.
    ///
    /// # Arguments
    ///
    /// * `s` - The desired output format
    ///
    /// # Returns
    ///
    /// A boxed trait object implementing the `Formatter` trait.
    fn new_formatter(s: &OutFormat, wide: bool) -> Box<dyn Formatter> {
        match s {
            OutFormat::Json => Box::new(JsonFormat {}),
            OutFormat::Text => Box::new(TextFormat {}),
            OutFormat::Summary => Box::new(SummaryFormat { wide }),
        }
    }
}

/// Parsed hostname and port information.
///
/// Represents the result of parsing a host address specification,
/// which may include a port number or use the default port 443.
#[derive(Debug)]
struct HostPort {
    /// Hostname or IP address (IPv6 brackets are removed)
    host: String,
    /// Port number (None indicates default port 443 should be used)
    port: Option<u16>,
}

/// Final merged configuration used for execution.
///
/// This struct holds the complete configuration after merging:
/// 1. Default values
/// 2. Configuration file values
/// 3. Command-line argument values (highest priority)
struct FinalConfig {
    addresses: Vec<String>,
    output: OutFormat,
    /// Whether the output format was explicitly requested (CLI `-o` or config
    /// file `output` key) rather than defaulted — an explicit choice opts out
    /// of the TTY dashboard.
    output_explicit: bool,
    /// Status level that fails the run (exit 1).
    fail_on: FailOn,
    prometheus: bool,
    prometheus_address: String,
    check_revocation: bool,
    grade: bool,
    /// Explicit `--min-validity` / `min_validity`; `None` uses the default
    /// expiry windows.
    min_validity: Option<u32>,
    /// Deprecation warnings for `main` to log (legacy `exit_code`).
    deprecations: Vec<String>,
}

impl FinalConfig {
    fn from_merged_config(config: Config) -> Result<Self, ConfigError> {
        let addresses: Vec<String> = config
            .hosts
            .unwrap_or_default()
            .iter()
            .map(|address| without_credentials(address))
            .collect();

        if addresses.is_empty() {
            return Err(ConfigError::Validation(
                "No hosts specified: pass them as arguments (tlschecker example.com \
                 host:8443) or set `hosts` in the config file"
                    .to_string(),
            ));
        }

        let output_str = config.output.unwrap_or_else(|| "summary".to_string());
        let output = output_str
            .parse::<OutFormat>()
            .map_err(ConfigError::Validation)?;

        let min_validity = match config.min_validity {
            None => None,
            Some(n) if n < 0 => {
                return Err(ConfigError::Validation(format!(
                    "min_validity must be 0 or greater (got {n})"
                )))
            }
            Some(n) => Some(n as u32),
        };

        // The legacy key is validated even when `fail_on` overrides it: a value
        // that tlschecker 2 honored as a custom exit code must not be silently
        // dropped.
        if let Some(n) = config.exit_code {
            if n != 0 && n != 1 {
                return Err(ConfigError::Validation(format!(
                    "exit_code {n} is no longer supported: tlschecker 3 uses fixed exit codes \
                     (0 ok, 1 certificate problem, 2 usage, 3 host not checked, 4 internal); \
                     use fail_on / --fail-on"
                )));
            }
        }

        // The new key always beats the legacy one, whatever layer each came from.
        let mut deprecations = Vec::new();
        let fail_on = match (config.fail_on, config.exit_code) {
            (Some(fail_on), Some(_)) => {
                deprecations.push(
                    "exit_code / --exit-code is ignored because fail_on / --fail-on is set; \
                     remove it"
                        .to_string(),
                );
                fail_on
            }
            (Some(fail_on), None) => fail_on,
            (None, Some(0)) => {
                deprecations.push(
                    "exit_code = 0 / --exit-code 0 is deprecated: use fail_on = \"never\" / \
                     --fail-on never (hosts that cannot be checked still exit 3; add \
                     --allow-unreachable)"
                        .to_string(),
                );
                FailOn::Never
            }
            // Only 1 gets here: other values were rejected above.
            (None, Some(_)) => {
                deprecations.push(
                    "exit_code = 1 / --exit-code 1 is deprecated and now the default; remove it"
                        .to_string(),
                );
                FailOn::Critical
            }
            (None, None) => FailOn::Critical,
        };

        let prometheus_config = config
            .prometheus
            .unwrap_or_else(|| config::PrometheusConfig {
                enabled: Some(false),
                address: Some("http://localhost:9091".to_string()),
            });

        Ok(FinalConfig {
            addresses,
            output,
            // Explicitness cannot be derived from the merged config (the
            // defaults seed `output` with Some("summary")); `load_config`
            // overrides this from the file/CLI sources.
            output_explicit: false,
            fail_on,
            prometheus: prometheus_config.enabled.unwrap_or(false),
            prometheus_address: prometheus_config
                .address
                .unwrap_or_else(|| "http://localhost:9091".to_string()),
            check_revocation: config.check_revocation.unwrap_or(false),
            grade: config.grade.unwrap_or(false),
            min_validity,
            deprecations,
        })
    }
}

/// Host checks run at once when `--concurrency` is not given.
///
/// Deliberately independent of the CPU count: a check costs well under a
/// millisecond of CPU and otherwise waits on the network, so sizing the pool
/// by cores (as `available_parallelism` does) left a container limited to one
/// CPU checking hosts one at a time, each unreachable one stalling the whole
/// run for the full connect timeout.
const DEFAULT_CONCURRENCY: usize = 32;

/// Largest accepted `--concurrency`. Each worker holds up to about two sockets
/// at once (the TLS connection plus an OCSP/CRL request), and macOS's default
/// open-file limit is 256.
const MAX_CONCURRENCY: usize = 128;

/// Turns the optional `--concurrency` value into a worker count, falling back
/// to [`DEFAULT_CONCURRENCY`]. Like `--connect-timeout`, out-of-range values
/// are rejected rather than clamped: zero would check nothing and look like a
/// hang.
fn resolve_concurrency(n: Option<usize>) -> Result<usize, String> {
    match n {
        None => Ok(DEFAULT_CONCURRENCY),
        Some(0) => Err("--concurrency must be at least 1".to_string()),
        Some(n) if n > MAX_CONCURRENCY => Err(format!(
            "--concurrency must be at most {} (got {})",
            MAX_CONCURRENCY, n
        )),
        Some(n) => Ok(n),
    }
}

/// Largest accepted `--connect-timeout`. Anything beyond an hour is a typo
/// rather than an intent, and the value must stay small enough that adding it
/// to an `Instant` cannot overflow — `Instant + Duration` panics on overflow,
/// so an unbounded value would crash the worker instead of failing validation.
const MAX_CONNECT_TIMEOUT_SECS: u64 = 3600;

/// Turns the optional `--connect-timeout` value into a [`Duration`], falling
/// back to the library default when it was not given.
///
/// Both ends are rejected rather than clamped silently. Zero would make every
/// check fail instantly, which reads as a network outage rather than a
/// misconfiguration; an out-of-range upper value is a typo worth reporting
/// (and, left unchecked, would overflow the deadline arithmetic and panic).
fn resolve_connect_timeout(seconds: Option<u64>) -> Result<Duration, String> {
    match seconds {
        None => Ok(tlschecker::DEFAULT_TIMEOUT),
        Some(0) => Err("--connect-timeout must be at least 1 second".to_string()),
        Some(secs) if secs > MAX_CONNECT_TIMEOUT_SECS => Err(format!(
            "--connect-timeout must be at most {} seconds (got {})",
            MAX_CONNECT_TIMEOUT_SECS, secs
        )),
        Some(secs) => Ok(Duration::from_secs(secs)),
    }
}

/// Checks a single host: TLS connection plus the optional scan and CT lookup.
///
/// Returns the error unlogged so each frontend can present it its own way:
/// the CLI path logs to stderr, the dashboard renders it as a failed row.
fn check_host(host_port: &HostPort, opts: CheckOptions) -> Result<TLS, TLSError> {
    let mut cert = TLS::from_with_timeout(
        &host_port.host,
        host_port.port,
        // Below, once it is known how far it may reach.
        false,
        opts.calculate_grade,
        opts.connect_timeout,
    )?;
    if opts.allow_internal_urls {
        cert.revocation_reach = cert.revocation_reach.max(Reach::Internal);
    }
    if opts.check_revocation {
        cert.check_revocation();
    }

    if opts.do_scan {
        if let Ok(scan) = tlschecker::probe::scan_tls_with_timeout(
            &host_port.host,
            host_port.port,
            opts.connect_timeout,
        ) {
            // Fold scan-derived warnings into the result and
            // recompute the grade to reflect full posture.
            cert.apply_scan(scan);
        }
    }
    if opts.do_ct {
        // Look the leaf up in public CT logs (crt.sh, by
        // SHA-256 fingerprint). A failed/inconclusive lookup
        // is non-fatal: it is recorded as `Unknown` with its reason
        // (also logged to stderr) rather than dropped, so "could not
        // check" is never mistaken for "absent".
        cert.apply_ct_lookup(tlschecker::ct::check_ct_status(
            &cert.certificate.cert_sha256,
        ));
    }
    if opts.do_pq {
        cert.apply_pq_check();
    }
    if opts.do_transition {
        cert.apply_crypto_transition();
    }
    Ok(cert)
}

/// Options controlling what a single host check performs.
#[derive(Clone, Copy)]
struct CheckOptions {
    check_revocation: bool,
    /// See `--allow-internal-urls`.
    allow_internal_urls: bool,
    calculate_grade: bool,
    do_scan: bool,
    do_ct: bool,
    /// Report a classical key exchange as a finding (see `--pq-check`).
    do_pq: bool,
    /// Report quantum-vulnerable certificate keys (see `--crypto-transition`).
    do_transition: bool,
    /// Budget for connecting to a single host and completing the TLS handshake
    /// (see `--connect-timeout`).
    connect_timeout: Duration,
    /// Host checks run at once (see `--concurrency`).
    concurrency: usize,
}

/// The result of attempting to check one host.
enum HostOutcome {
    /// The check completed and produced certificate information.
    Checked(Box<TLS>),
    /// The host could not be checked at all.
    Failed {
        /// Short failure class for compact display (e.g. "DNS", "connection").
        kind: &'static str,
        /// Full error message for logs / detail views.
        detail: String,
    },
}

/// Failure class of a host whose address is unusable — a host-list typo
/// rather than a network problem, so `--allow-unreachable` never excuses it.
const KIND_INVALID: &str = "invalid";

/// Maps a check error onto a short failure class for compact display.
fn error_kind(err: &TLSError) -> &'static str {
    match err {
        TLSError::DNS(_) => "DNS",
        TLSError::Connection(_) => "connection",
        TLSError::Handshake(_) => "handshake",
        TLSError::Certificate(_) => "certificate",
        TLSError::Validation(_) => KIND_INVALID,
        _ => "error",
    }
}

/// A host check job: the host's input-order index paired with its parsed
/// address (or the address parse error).
type HostJob = (usize, Result<HostPort, String>);

/// Runs all host checks on a bounded worker pool, streaming each outcome over
/// a channel as soon as it completes.
///
/// `jobs` pairs each host's input-order index with either a parsed address or
/// the parse-failure message (which is reported as an immediate
/// [`HostOutcome::Failed`], so invalid addresses still occupy a row). Worker
/// threads are detached; the channel closes once every job has been sent.
fn spawn_checks(
    jobs: Vec<HostJob>,
    opts: CheckOptions,
) -> std::sync::mpsc::Receiver<(usize, HostOutcome)> {
    spawn_checks_with(jobs, opts, check_host)
}

/// A host check function; [`check_host`] outside of tests.
type CheckFn = fn(&HostPort, CheckOptions) -> Result<TLS, TLSError>;

/// [`spawn_checks`] with the per-host check injected, so the pool's handling
/// of a misbehaving check can be tested without a network.
fn spawn_checks_with(
    jobs: Vec<HostJob>,
    opts: CheckOptions,
    check: CheckFn,
) -> std::sync::mpsc::Receiver<(usize, HostOutcome)> {
    let (tx, rx) = std::sync::mpsc::channel();

    // Bounded pool: a large host list would otherwise spawn an unbounded
    // number of threads. Never more workers than hosts.
    let worker_count = opts.concurrency.min(jobs.len()).max(1);

    let queue: Arc<Mutex<VecDeque<HostJob>>> = Arc::new(Mutex::new(jobs.into_iter().collect()));

    for _ in 0..worker_count {
        let queue = Arc::clone(&queue);
        let tx = tx.clone();
        thread::Builder::new()
            .name(WORKER_THREAD_NAME.to_string())
            .spawn(move || loop {
                let job = queue.lock().unwrap().pop_front();
                let Some((index, job)) = job else { break };
                let outcome = match job {
                    // Certificates come from arbitrary servers, so a parsing
                    // bug must cost one failed row rather than the worker: an
                    // unwound worker never sends, leaving the slot `None`,
                    // which reads as "not finished" and escapes the
                    // not-checked exit status (3).
                    Ok(host_port) => match panic::catch_unwind(|| check(&host_port, opts)) {
                        Ok(Ok(tls)) => HostOutcome::Checked(Box::new(tls)),
                        Ok(Err(err)) => HostOutcome::Failed {
                            kind: error_kind(&err),
                            detail: err.to_string(),
                        },
                        Err(payload) => HostOutcome::Failed {
                            kind: "internal",
                            detail: format!(
                                "internal error while checking host: {}",
                                panic_message(payload.as_ref())
                            ),
                        },
                    },
                    Err(msg) => HostOutcome::Failed {
                        kind: KIND_INVALID,
                        detail: msg,
                    },
                };
                // A closed receiver means the frontend is gone; stop working.
                if tx.send((index, outcome)).is_err() {
                    break;
                }
            })
            .expect("failed to spawn check worker thread");
    }

    rx
}

/// Name given to every check worker thread, so the dashboard's panic hook can
/// tell a worker panic (caught and shown as a failed row) from a fatal one.
pub(crate) const WORKER_THREAD_NAME: &str = "check-worker";

/// Whether the calling thread is a check worker (see [`WORKER_THREAD_NAME`]).
pub(crate) fn is_worker_thread() -> bool {
    thread::current().name() == Some(WORKER_THREAD_NAME)
}

/// Extracts the message from a panic payload (`panic!` produces either a
/// `&'static str` or a `String`).
pub(crate) fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown panic")
}

/// True while the dashboard owns the terminal. Checked by the tracing writer
/// so diagnostics are discarded instead of corrupting the alternate screen.
static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Tracing writer: stderr normally, discarded while the dashboard is active.
fn tracing_writer() -> Box<dyn std::io::Write> {
    if TUI_ACTIVE.load(Ordering::Relaxed) {
        Box::new(std::io::sink())
    } else {
        Box::new(std::io::stderr())
    }
}

/// Whether to run the interactive dashboard instead of a text formatter.
///
/// The dashboard is the default on an interactive terminal, but never when the
/// user asked for a specific output format (CLI `-o` or config `output` key),
/// passed `--no-dashboard`, or requested a PEM export — those must keep
/// producing the classic stream, and any piped/redirected stdout does too.
fn use_dashboard(
    stdout_is_tty: bool,
    output_explicit: bool,
    export_pem: bool,
    no_dashboard: bool,
) -> bool {
    stdout_is_tty && !output_explicit && !export_pem && !no_dashboard
}

/// [`Args::parse`], except that a usage error does not quote a value that may
/// hold credentials, as in `--prometheus=http://user:password@gateway` (#272).
fn parse_args() -> Args {
    Args::try_parse().unwrap_or_else(|error| {
        // `--help` and `--version` come as errors too. The arguments are looked
        // at as well because `--allow` splits its value at commas, and the
        // error may quote a piece without the `@`.
        let quotes_value = error.get(ContextKind::InvalidValue).is_some();
        let credentials = std::env::args_os().any(|a| a.to_string_lossy().contains('@'));
        if !error.use_stderr() || !(error.to_string().contains('@') || quotes_value && credentials)
        {
            error.exit();
        }
        let argument = match error.get(ContextKind::InvalidArg) {
            Some(ContextValue::String(argument)) if !argument.contains('@') => argument,
            _ => "an argument",
        };
        let message = format!(
            "unexpected value for '{argument}' (not shown because it may hold credentials)"
        );
        Args::command().error(error.kind(), message).exit()
    })
}

fn main() -> std::process::ExitCode {
    // clap exits on its own: 2 for usage errors, 0 for --help / --version.
    let cli = parse_args();

    // Diagnostics (errors, warnings) go to stderr so stdout stays a clean
    // machine-readable stream — e.g. `-o json ... | jq` is not corrupted by
    // log lines. (While the dashboard runs, they are discarded — see
    // `tracing_writer`.) After parsing, so -v / -q choose the level.
    diagnostics::init(cli.verbose, cli.quiet);
    match run(cli) {
        Ok(status) => status.into(),
        Err(e) => {
            error!("{e:#}");
            RunStatus::Internal.into()
        }
    }
}

/// Runs the CLI and returns its exit status (see [`exit`]).
///
/// Usage and configuration errors return `Ok(RunStatus::Usage)` before any
/// check runs; an `Err` is a failure after the run started (e.g. a dashboard
/// terminal error), which `main` reports as [`RunStatus::Internal`].
fn run(cli: Args) -> Result<RunStatus> {
    if let Some(shell) = cli.completions {
        use clap::CommandFactory;
        clap_complete::generate(
            shell,
            &mut Args::command(),
            "tlschecker",
            &mut std::io::stdout(),
        );
        return Ok(RunStatus::Ok);
    }

    // Handle config generation
    if cli.generate_config {
        println!("# TLSChecker Configuration File");
        println!(
            "# Save this as tlschecker.toml and use with: tlschecker --config tlschecker.toml"
        );
        println!();
        println!("{}", Config::example_toml());
        return Ok(RunStatus::Ok);
    }

    // `tlschecker` on its own, with no `tlschecker.toml` to read hosts from:
    // show the help rather than an error about a missing argument. Decided
    // before loading the config so a broken tlschecker.toml still reports its
    // own error instead of being hidden behind the help.
    if std::env::args_os().len() <= 1 && !std::path::Path::new(DEFAULT_CONFIG_FILE).exists() {
        use clap::CommandFactory;
        eprint!("{}", Args::command().render_help());
        return Ok(RunStatus::Usage);
    }

    // Load configuration
    let final_config = match load_config(&cli) {
        Ok(config) => config,
        Err(e) => {
            // A validation message reads on its own; keep the I/O and parse
            // prefixes, which say what went wrong with the file. Only a parse
            // error has lines of its own (what it quotes is escaped already).
            let message = match &e {
                ConfigError::Validation(msg) => escape(msg).into_owned(),
                ConfigError::Io(_) => escape(&e.to_string()).into_owned(),
                ConfigError::Parse(_) => e.to_string(),
            };
            error!(
                target: diagnostics::MULTILINE,
                "{message}\n  run 'tlschecker --help' for usage, or 'tlschecker --generate-config' \
                 for a sample configuration file"
            );
            return Ok(RunStatus::Usage);
        }
    };
    for deprecation in &final_config.deprecations {
        warn!("{deprecation}");
    }
    if cli.fail_on_error {
        warn!(
            "--fail-on-error is now the default and has no effect; it will be removed in \
             tlschecker 4 (use --allow-unreachable to opt out)"
        );
    }

    let connect_timeout = match resolve_connect_timeout(cli.connect_timeout) {
        Ok(timeout) => timeout,
        Err(msg) => {
            error!("{}", msg);
            return Ok(RunStatus::Usage);
        }
    };

    let concurrency = match resolve_concurrency(cli.concurrency) {
        Ok(n) => n,
        Err(msg) => {
            error!("{}", msg);
            return Ok(RunStatus::Usage);
        }
    };

    // The dashboard is the default on a TTY; explicit output selection, PEM
    // export, or piped stdout keep the classic formatters.
    let dashboard = use_dashboard(
        std::io::stdout().is_terminal(),
        final_config.output_explicit,
        cli.export_pem,
        cli.no_dashboard,
    );

    // One policy for every frontend and the exit status.
    let policy = VerdictPolicy {
        min_validity_days: final_config.min_validity,
        allow: cli.allow.clone(),
        require_pq: cli.require_pq,
    };
    let gate = Gate {
        fail_on: final_config.fail_on,
        allow_unreachable: cli.allow_unreachable,
    };

    // Parse hosts and ports. Invalid addresses stay in the job list so they
    // surface as failed rows (dashboard) / logged errors (CLI) in input order.
    let labels: Vec<String> = final_config.addresses.clone();
    let jobs: Vec<HostJob> = final_config
        .addresses
        .iter()
        .map(|address| parse_host_port(address))
        .enumerate()
        .collect();
    let hosts_len = jobs.len();

    let opts = CheckOptions {
        connect_timeout,
        concurrency,
        check_revocation: final_config.check_revocation,
        allow_internal_urls: cli.allow_internal_urls,
        // `--scan` implies `--grade` (the scan is surfaced via the grade), and
        // the dashboard always grades: its detail pane shows the breakdown and
        // grading is offline and cheap.
        calculate_grade: should_grade(final_config.grade, cli.scan) || dashboard,
        do_scan: cli.scan,
        do_ct: cli.ct_check,
        // The finding `--require-pq` raises only exists with `--pq-check`.
        do_pq: cli.pq_check || cli.require_pq,
        do_transition: cli.crypto_transition,
    };

    let rx = spawn_checks(jobs, opts);

    // Collect into index-order slots so the output order matches the input
    // order regardless of which worker handled which host.
    let slots: Vec<Option<HostOutcome>> = if dashboard {
        TUI_ACTIVE.store(true, Ordering::Relaxed);
        let outcome = tui::run(&labels, rx, policy.clone());
        TUI_ACTIVE.store(false, Ordering::Relaxed);
        outcome?
    } else {
        let mut slots: Vec<Option<HostOutcome>> = (0..hosts_len).map(|_| None).collect();
        for (index, outcome) in rx.iter() {
            if let HostOutcome::Failed { detail, .. } = &outcome {
                let label = &labels[index];
                match diagnostics::failure_hint(detail) {
                    Some(hint) => {
                        error!("{label}: {hint}");
                        info!("{label}: {detail}");
                    }
                    None => error!("{label}: {detail}"),
                }
            }
            slots[index] = Some(outcome);
        }
        slots
    };

    let (reports, failures, tally) = collect(slots, &labels, &policy);

    if cli.export_pem {
        // Print the presented certificate chain(s) as PEM instead of a report.
        for r in &reports {
            print!("{}", r.tls.certificate.pem);
        }
    } else if !dashboard {
        // The dashboard already presented the results interactively.
        let formatter = FormatterFactory::new_formatter(&final_config.output, cli.wide);
        print!("{}", formatter.format_run(&reports, &failures));
    }

    if final_config.prometheus {
        // The gauge is explicit-only: 0 (off) when --min-validity is unset.
        let min_validity = final_config
            .min_validity
            .map_or(0, |n| i32::try_from(n).unwrap_or(i32::MAX));
        metrics::prom::prometheus_metrics(&reports, &final_config.prometheus_address, min_validity);
    }

    let status = exit::exit_status(&tally, gate);
    for line in exit::explain(&reports, &tally, gate, status) {
        error!("{line}");
    }
    for line in exit::notes(&tally, gate, status) {
        warn!("{line}");
    }
    Ok(status)
}

/// Turns the collected outcomes into reports (input order, assessed once
/// under `policy`) and the tally the exit status is computed from.
///
/// Hosts still pending when the dashboard was quit are counted as `pending`
/// and deliberately not as errors.
fn collect(
    slots: Vec<Option<HostOutcome>>,
    labels: &[String],
    policy: &VerdictPolicy,
) -> (Vec<HostReport>, Vec<HostFailure>, RunTally) {
    let mut reports = Vec::with_capacity(slots.len());
    let mut failures = Vec::new();
    let mut tally = RunTally::default();
    for (index, slot) in slots.into_iter().enumerate() {
        match slot {
            Some(HostOutcome::Checked(tls)) => {
                let status = tls.assess(policy);
                match status.verdict {
                    Verdict::Healthy => tally.healthy += 1,
                    Verdict::Warning => tally.warning += 1,
                    Verdict::Critical => tally.critical += 1,
                }
                if tls.certificate.trust == TrustStatus::Unknown {
                    tally.trust_unknown += 1;
                }
                if policy.require_pq && tls.cipher.key_exchange.is_none() {
                    tally.kex_unknown += 1;
                }
                let label = labels.get(index).cloned().unwrap_or_default();
                // A checked host's label already parsed once (an unparsable one
                // is a `Failed` slot), so this recovers the port it used.
                let port = parse_host_port(&label)
                    .ok()
                    .and_then(|hp| hp.port)
                    .unwrap_or(DEFAULT_TLS_PORT);
                reports.push(HostReport {
                    index,
                    label,
                    port,
                    tls: *tls,
                    status,
                });
            }
            // Errors were already reported by the frontend that observed them;
            // kept here for the JSON output.
            Some(HostOutcome::Failed { kind, detail }) => {
                if kind == KIND_INVALID {
                    tally.invalid += 1;
                } else {
                    tally.unreachable += 1;
                }
                failures.push(HostFailure {
                    index,
                    label: labels.get(index).cloned().unwrap_or_default(),
                    kind,
                    detail,
                });
            }
            None => tally.pending += 1,
        }
    }
    (reports, failures, tally)
}

/// Hosts named on the command line: the positional addresses, where `-` is
/// replaced by the list read from stdin, followed by those in `--hosts-file`
/// (`-` is stdin there too). Stdin is read at most once.
fn cli_hosts(addresses: &[String], hosts_file: Option<&str>) -> Result<Vec<String>, ConfigError> {
    let mut stdin_read = false;
    let mut read_stdin = || -> Result<Vec<String>, ConfigError> {
        if std::mem::replace(&mut stdin_read, true) {
            return Ok(Vec::new());
        }
        let text = std::io::read_to_string(std::io::stdin())
            .map_err(|e| ConfigError::Io(format!("cannot read hosts from stdin: {e}")))?;
        warn_of_ignored_hosts(&text, "the host list on stdin");
        Ok(parse_host_list(&text))
    };

    let mut hosts = Vec::new();
    for address in addresses {
        if address == "-" {
            hosts.extend(read_stdin()?);
        } else {
            hosts.push(address.clone());
        }
    }
    match hosts_file {
        Some("-") => hosts.extend(read_stdin()?),
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                // A URL with credentials, given to the wrong flag.
                let hide = path.contains("://") && path.contains('@');
                let path = if hide { HIDDEN_ADDRESS } else { path };
                ConfigError::Io(format!("cannot read hosts file '{path}': {e}"))
            })?;
            warn_of_ignored_hosts(&text, &format!("hosts file '{path}'"));
            hosts.extend(parse_host_list(&text));
        }
        None => {}
    }
    Ok(hosts)
}

/// Parses a host list: whitespace-separated hosts; blank lines and comments
/// (`#` at the start of a line or after whitespace) are ignored. A leading
/// UTF-8 byte-order mark (Windows editors, `Set-Content -Encoding UTF8`) is
/// skipped, or it would be glued to the first host.
fn parse_host_list(text: &str) -> Vec<String> {
    text.trim_start_matches('\u{feff}')
        .lines()
        .flat_map(|line| split_comment(line).0.split_whitespace())
        .map(str::to_string)
        .collect()
}

/// Splits a line of a host list before the `#` that starts its comment.
fn split_comment(line: &str) -> (&str, &str) {
    let end = line
        .char_indices()
        .find(|&(i, c)| c == '#' && (i == 0 || line[..i].ends_with(char::is_whitespace)))
        .map_or(line.len(), |(i, _)| i);
    line.split_at(end)
}

/// Warns when a comment may have taken hosts out of a list, which would
/// otherwise go unnoticed (#277).
fn warn_of_ignored_hosts(text: &str, source: &str) {
    if let Some((line, words)) = words_lost_to_comments(text) {
        warn!(
            "{words} word(s) in {source} that may be hosts were not read, because a '#' before \
             them starts a comment (first in line {line}); write one host per line"
        );
    }
}

/// The first line of a host list where a comment seems to hide hosts, and how
/// many words are hidden that way in the whole list. Commands may print many
/// hosts on a line, where one value starting with `#` hides all those after it.
///
/// It is a guess, since people name hosts in comments too
/// (`10.0.0.5 # db.example.com`). When the list is a single line, one word that
/// looks like a host is enough, not counting the one with the `#`. Otherwise it
/// takes two, after a host: a line that starts with `#` is how people disable
/// hosts, so those lost to a value like that at the start of a line are missed.
fn words_lost_to_comments(text: &str) -> Option<(usize, usize)> {
    let looks_like_host =
        |word: &&str| word.contains(['.', ':']) && !word.ends_with(['.', ':', ',', ';']);
    let lines: Vec<(usize, &str)> = (1..)
        .zip(text.trim_start_matches('\u{feff}').lines())
        .filter(|(_, line)| !line.trim().is_empty())
        .collect();
    let mut first = None;
    let mut words = 0;
    for &(number, line) in &lines {
        let (hosts, comment) = split_comment(line);
        let lost = || comment.split_whitespace().skip(1);
        let like_hosts = lost().filter(looks_like_host).count();
        let hides_hosts = if lines.len() == 1 {
            like_hosts >= 1
        } else {
            like_hosts >= 2 && !hosts.trim().is_empty()
        };
        if hides_hosts {
            first.get_or_insert(number);
            words += lost().count();
        }
    }
    first.map(|line| (line, words))
}

/// Loads and merges configuration from multiple sources.
///
/// Configuration is loaded and merged in priority order:
/// 1. Default values (lowest priority)
/// 2. Configuration file values (if specified or tlschecker.toml exists)
/// 3. Command-line arguments (highest priority)
///
/// # Arguments
///
/// * `cli` - Parsed command-line arguments
///
/// # Returns
///
/// * `Ok(FinalConfig)` - Successfully loaded and merged configuration
/// * `Err(ConfigError)` - Configuration file not found, invalid, or missing required fields
///
/// # Configuration Sources
///
/// - If `--config` is specified, loads from that file (fails if file doesn't exist)
/// - Otherwise, attempts to load from `tlschecker.toml` in current directory (optional)
/// - Command-line arguments always override file settings
fn load_config(cli: &Args) -> Result<FinalConfig, ConfigError> {
    // Start with default configuration
    let mut config = Config::default();

    // Whether the user chose an output format themselves (config file or CLI),
    // as opposed to inheriting the default. Must be captured before merging,
    // because the defaults seed `output` with Some("summary").
    let mut output_explicit = cli.output.is_some();

    // Load from config file if specified, otherwise try tlschecker.toml
    if let Some(config_path) = &cli.config {
        let file_config = Config::from_file(config_path)?;
        output_explicit |= file_config.output.is_some();
        config = config.merge_with(file_config);
    } else if std::path::Path::new(DEFAULT_CONFIG_FILE).exists() {
        // The default tlschecker.toml is optional, but once it exists its
        // errors are reported: silently ignoring a file that fails to parse
        // dropped the user's whole configuration without a word.
        let file_config = Config::from_file(DEFAULT_CONFIG_FILE)?;
        output_explicit |= file_config.output.is_some();
        config = config.merge_with(file_config);
    }

    // Merge with CLI arguments (CLI takes precedence)
    let hosts = cli_hosts(&cli.addresses, cli.hosts_file.as_deref())?;
    let cli_addresses = (!hosts.is_empty()).then_some(hosts);

    // Boolean flags are only forwarded when actually passed on the command
    // line: an absent flag must stay `None` so it does not override a value
    // set in the config file during the "last `Some` wins" merge.
    let cli_config = Config::from_cli_args(
        cli_addresses,
        cli.output.as_ref().map(|o| o.to_string()),
        cli.exit_code,
        cli.prometheus.then_some(true),
        cli.prometheus_address.clone(),
        cli.check_revocation.then_some(true),
        cli.grade.then_some(true),
        cli.min_validity,
        cli.fail_on,
    );

    config = config.merge_with(cli_config);

    // Convert to final configuration and validate
    let mut final_config = FinalConfig::from_merged_config(config)?;
    final_config.output_explicit = output_explicit;
    Ok(final_config)
}

/// Whether a TLS grade should be computed for this run.
///
/// Grading is enabled when explicitly requested (`--grade`/config) or whenever a
/// scan is performed (`--scan` implies `--grade`), since the scan's results are
/// surfaced through the grade.
fn should_grade(config_grade: bool, scan: bool) -> bool {
    config_grade || scan
}

/// The port of `address` when it was written out but equals the scheme's
/// default (`http://host:80`, `https://host:443`).
///
/// `Url::port()` returns `None` for a scheme-default port, and `None` means
/// "use 443" to the checker, so an explicit `http://host:80` was silently
/// checked on 443 (#221). A scheme without any port (`http://host`) still
/// returns `None`: tlschecker only speaks TLS, so 443 is the useful default
/// for a pasted URL.
fn written_default_port(address: &str, url: &Url) -> Option<u16> {
    let default = url.port_or_known_default()?;
    let (_, rest) = address.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    authority
        .ends_with(&format!(":{default}"))
        .then_some(default)
}

/// A host as given, without the credentials of a URL (`https://user:pw@host`).
/// A check never uses them, and the address is shown wherever the host is: a
/// Push Gateway's address lands here when it follows `--prometheus`, which
/// takes no value, instead of `--prometheus-address` (#272).
///
/// An address with an `@` also loses its path, which a check does not use
/// either: a password with a `/`, `?`, `#` or `\` ends the host there, and
/// the rest of it would be shown as the path. When what comes before that may
/// be the start of the credentials, because it has a `:` or an `@`, nothing
/// says which part is the host, and the result is [`HIDDEN_ADDRESS`].
fn without_credentials(address: &str) -> String {
    if !address.contains('@') {
        return address.to_string();
    }
    let is_scheme = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    };
    let start = match address.find("://") {
        Some(end) if is_scheme(&address[..end]) => end + 3,
        _ => 0,
    };
    let (scheme, rest) = address.split_at(start);
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if path.contains('@') && authority.contains([':', '@']) {
        return HIDDEN_ADDRESS.to_string();
    }
    let host = authority.rfind('@').map_or(0, |at| at + 1);
    format!("{scheme}{}", &authority[host..])
}

/// Stands for an address that cannot be shown; [`parse_host_port`] refuses it.
const HIDDEN_ADDRESS: &str = "***";

/// Parses a hostname/address specification that may include a port.
///
/// Supports multiple input formats:
/// - `example.com` → hostname, default port 443
/// - `example.com:8443` → hostname with explicit port
/// - `https://example.com:8443` → full URL (scheme ignored)
/// - `http://example.com:80` → port 80: a written port is always kept, even
///   the scheme's default ([`written_default_port`]); `http://example.com`
///   with no port is checked on 443
/// - `[::1]:443` → IPv6 address with port
/// - `192.168.1.1:8443` → IPv4 address with port
///
/// # Arguments
///
/// * `address` - The address string to parse
///
/// # Returns
///
/// `Ok(HostPort)` with the extracted hostname and optional port, or an error
/// message when the address carries a port specification that is not a valid
/// port number (e.g. `example.com:99999`).
///
/// # Note
///
/// - IPv6 brackets are automatically removed from the hostname
/// - If no port is specified, returns `None` for the port (defaults to 443)
/// - URL schemes (http://, https://) are stripped and ignored
fn parse_host_port(address: &str) -> Result<HostPort, String> {
    if address == HIDDEN_ADDRESS {
        return Err(
            "Invalid address: it has an '@' after its host, so it may hold credentials and is \
             not shown; give the host and port alone"
                .to_string(),
        );
    }

    // Try to fix common user mistakes by adding https:// if missing a scheme
    let address_with_scheme = if !address.contains("://") {
        format!("https://{}", address)
    } else {
        address.to_string()
    };

    // Check if this might be a URL
    if let Ok(url) = Url::parse(&address_with_scheme) {
        // If it's a valid URL, extract host and port
        if let Some(host_str) = url.host_str() {
            return Ok(HostPort {
                host: host_str.to_string(),
                port: url
                    .port()
                    .or_else(|| written_default_port(&address_with_scheme, &url)),
            });
        }
    }

    // Not a valid URL, check if it has a port specification (hostname:port)
    // This handles cases like "example.com:8443"
    if let Some((host, port_str)) = address.split_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            // Make sure we don't include IPv6 brackets in the hostname
            let clean_host = host.trim_start_matches('[').trim_end_matches(']');
            return Ok(HostPort {
                host: clean_host.to_string(),
                port: Some(port),
            });
        }
        // The segment after the colon was clearly meant as a port but is not a
        // valid one; report it instead of silently treating "host:99999" as a
        // hostname (which would only surface later as a confusing DNS error).
        if !port_str.is_empty() && port_str.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!(
                "Invalid port '{}' in address '{}' (ports must be 1-65535)",
                port_str, address
            ));
        }
    }

    // No port specified, just a hostname
    // For IPv6 addresses, clean up any brackets
    let clean_address = address.trim_start_matches('[').trim_end_matches(']');
    Ok(HostPort {
        host: clean_address.to_string(),
        port: None,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // ── spawn_checks tests ───────────────────────────────────────────

    fn test_check_options() -> CheckOptions {
        CheckOptions {
            check_revocation: false,
            allow_internal_urls: false,
            calculate_grade: false,
            do_scan: false,
            do_ct: false,
            do_pq: false,
            do_transition: false,
            connect_timeout: Duration::from_secs(1),
            concurrency: DEFAULT_CONCURRENCY,
        }
    }

    #[test]
    fn test_hosts_lose_their_credentials_and_nothing_else() {
        for (address, expected) in [
            ("https://user:s3cret@a.com:8443/x", "https://a.com:8443"),
            ("https://user:s3@cret@a.com", "https://a.com"),
            ("user@a.com:443", "a.com:443"),
            ("http://user:pw@[::1]:80", "http://[::1]:80"),
            // An '@' in the path leaves the host alone.
            ("https://a.com/path@b.com", "https://a.com"),
            ("https://a.com?q=x@b.com", "https://a.com"),
            // A password with one of the characters that end the host.
            ("http://bob:s3/cret@a.com:1/x", HIDDEN_ADDRESS),
            ("http://bob:12#cret@a.com:1", HIDDEN_ADDRESS),
            ("http://bob:s3?cret@a.com:1", HIDDEN_ADDRESS),
            ("http://bob:s3\\cret@a.com:1", HIDDEN_ADDRESS),
            ("http://bob:s@3/cret@a.com:1", HIDDEN_ADDRESS),
            ("bob:s3cret://x@a.com:1", HIDDEN_ADDRESS),
            ("https://a.com/path?q#f", "https://a.com/path?q#f"),
            ("a.com:8443", "a.com:8443"),
            ("[::1]:8443", "[::1]:8443"),
        ] {
            assert_eq!(without_credentials(address), expected);
        }
        assert!(parse_host_port(HIDDEN_ADDRESS).is_err());
    }

    #[test]
    fn test_resolve_concurrency() {
        assert_eq!(resolve_concurrency(None), Ok(DEFAULT_CONCURRENCY));
        assert_eq!(resolve_concurrency(Some(1)), Ok(1));
        assert_eq!(
            resolve_concurrency(Some(MAX_CONCURRENCY)),
            Ok(MAX_CONCURRENCY)
        );
        assert!(resolve_concurrency(Some(0)).is_err());
        assert!(resolve_concurrency(Some(MAX_CONCURRENCY + 1)).is_err());
    }

    /// Checks in flight right now / the most ever seen, for the pool tests.
    /// Each test uses its own pair, since tests run in parallel.
    macro_rules! counting_check {
        ($active:ident, $peak:ident) => {{
            use std::sync::atomic::AtomicUsize;
            static $active: AtomicUsize = AtomicUsize::new(0);
            static $peak: AtomicUsize = AtomicUsize::new(0);
            fn check(_: &HostPort, _: CheckOptions) -> Result<TLS, TLSError> {
                let now = $active.fetch_add(1, Ordering::SeqCst) + 1;
                $peak.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(50));
                $active.fetch_sub(1, Ordering::SeqCst);
                Err(TLSError::Validation("counted".to_string()))
            }
            (check as CheckFn, &$peak)
        }};
    }

    fn host_jobs(n: usize) -> Vec<HostJob> {
        (0..n)
            .map(|i| {
                (
                    i,
                    Ok(HostPort {
                        host: format!("h{i}.example"),
                        port: None,
                    }),
                )
            })
            .collect()
    }

    #[test]
    fn test_pool_runs_exactly_concurrency_checks_at_once() {
        let (check, peak) = counting_check!(ACTIVE_A, PEAK_A);
        let opts = CheckOptions {
            concurrency: 5,
            ..test_check_options()
        };
        let done = spawn_checks_with(host_jobs(20), opts, check).iter().count();
        assert_eq!(done, 20);
        assert_eq!(peak.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn test_pool_never_exceeds_host_count() {
        let (check, peak) = counting_check!(ACTIVE_B, PEAK_B);
        let done = spawn_checks_with(host_jobs(3), test_check_options(), check)
            .iter()
            .count();
        assert_eq!(done, 3);
        assert_eq!(peak.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn test_panicking_check_is_reported_as_failed() {
        fn panicking_check(_: &HostPort, _: CheckOptions) -> Result<TLS, TLSError> {
            panic!("malformed certificate");
        }
        let jobs: Vec<HostJob> = vec![
            (
                0,
                Ok(HostPort {
                    host: "a.example".to_string(),
                    port: None,
                }),
            ),
            (1, Err("bad address".to_string())),
        ];

        let outcomes: std::collections::HashMap<usize, HostOutcome> =
            spawn_checks_with(jobs, test_check_options(), panicking_check)
                .iter()
                .collect();

        // A panic must surface as a failed row, not vanish (a missing slot is
        // read as "not checked" and never counts toward --fail-on-error).
        assert!(
            matches!(
                outcomes.get(&0),
                Some(HostOutcome::Failed { kind: "internal", detail })
                    if detail.contains("malformed certificate")
            ),
            "panicking host was not reported as failed"
        );
        assert!(matches!(
            outcomes.get(&1),
            Some(HostOutcome::Failed {
                kind: "invalid",
                ..
            })
        ));
    }

    // ── parse_host_port tests ────────────────────────────────────────

    #[test]
    fn test_parse_host_port_hostname_only() {
        let hp = parse_host_port("example.com").unwrap();
        assert_eq!(hp.host, "example.com");
        assert_eq!(hp.port, None);
    }

    #[test]
    fn test_parse_host_port_with_port() {
        let hp = parse_host_port("example.com:8443").unwrap();
        assert_eq!(hp.host, "example.com");
        assert_eq!(hp.port, Some(8443));
    }

    #[test]
    fn test_resolve_connect_timeout_defaults_when_unset() {
        assert_eq!(
            resolve_connect_timeout(None).unwrap(),
            tlschecker::DEFAULT_TIMEOUT
        );
    }

    #[test]
    fn test_resolve_connect_timeout_uses_supplied_seconds() {
        assert_eq!(
            resolve_connect_timeout(Some(5)).unwrap(),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn test_resolve_connect_timeout_rejects_zero() {
        // Zero would make every check fail instantly and read as an outage.
        assert!(resolve_connect_timeout(Some(0)).is_err());
    }

    #[test]
    fn test_resolve_connect_timeout_accepts_upper_bound() {
        assert_eq!(
            resolve_connect_timeout(Some(MAX_CONNECT_TIMEOUT_SECS)).unwrap(),
            Duration::from_secs(MAX_CONNECT_TIMEOUT_SECS)
        );
    }

    #[test]
    fn test_resolve_connect_timeout_rejects_above_upper_bound() {
        assert!(resolve_connect_timeout(Some(MAX_CONNECT_TIMEOUT_SECS + 1)).is_err());
    }

    #[test]
    fn test_resolve_connect_timeout_rejects_overflowing_value() {
        // `Instant + Duration` panics on overflow, so an unbounded value would
        // crash a worker thread instead of failing validation.
        assert!(resolve_connect_timeout(Some(u64::MAX)).is_err());
    }

    #[test]
    fn test_parse_host_port_https_url() {
        let hp = parse_host_port("https://example.com:9443").unwrap();
        assert_eq!(hp.host, "example.com");
        assert_eq!(hp.port, Some(9443));
    }

    #[test]
    fn test_parse_host_port_https_url_no_port() {
        let hp = parse_host_port("https://example.com").unwrap();
        assert_eq!(hp.host, "example.com");
        assert_eq!(hp.port, None);
    }

    #[test]
    fn test_parse_host_port_http_url() {
        let hp = parse_host_port("http://example.com:8080").unwrap();
        assert_eq!(hp.host, "example.com");
        assert_eq!(hp.port, Some(8080));
    }

    // ── #221: an explicitly written port is honoured ──────────────────

    #[test]
    fn test_parse_host_port_http_url_explicit_port_80() {
        let hp = parse_host_port("http://example.com:80").unwrap();
        assert_eq!(hp.port, Some(80));
    }

    #[test]
    fn test_parse_host_port_explicit_443() {
        assert_eq!(
            parse_host_port("https://example.com:443").unwrap().port,
            Some(443)
        );
        assert_eq!(parse_host_port("example.com:443").unwrap().port, Some(443));
    }

    #[test]
    fn test_parse_host_port_scheme_without_port_defaults_to_443() {
        // No port written: None, which the checker turns into 443 — also for
        // http://, since tlschecker only speaks TLS.
        assert_eq!(parse_host_port("http://example.com").unwrap().port, None);
        assert_eq!(parse_host_port("http://example.com/").unwrap().port, None);
    }

    #[test]
    fn test_parse_host_port_default_port_lookalikes_in_path_or_userinfo() {
        // ":80" outside the authority's port position is not a port.
        assert_eq!(
            parse_host_port("http://example.com/x:80").unwrap().port,
            None
        );
        assert_eq!(
            parse_host_port("http://example.com?p=:80").unwrap().port,
            None
        );
        assert_eq!(
            parse_host_port("http://user:80@example.com").unwrap().port,
            None
        );
        assert_eq!(
            parse_host_port("http://user@example.com:80/").unwrap().port,
            Some(80)
        );
    }

    #[test]
    fn test_parse_host_port_ipv4_with_port() {
        let hp = parse_host_port("192.168.1.1:8443").unwrap();
        assert_eq!(hp.host, "192.168.1.1");
        assert_eq!(hp.port, Some(8443));
    }

    #[test]
    fn test_parse_host_port_ipv4_no_port() {
        let hp = parse_host_port("10.0.0.1").unwrap();
        assert_eq!(hp.host, "10.0.0.1");
        assert_eq!(hp.port, None);
    }

    #[test]
    fn test_parse_host_port_ipv6_with_port() {
        let hp = parse_host_port("[::1]:443").unwrap();
        // URL parser keeps brackets for IPv6 addresses
        assert_eq!(hp.host, "[::1]");
        // A written port is kept even when it is the scheme default.
        assert_eq!(hp.port, Some(443));
    }

    #[test]
    fn test_parse_host_port_ipv6_with_non_default_port() {
        let hp = parse_host_port("[::1]:8443").unwrap();
        assert_eq!(hp.host, "[::1]");
        assert_eq!(hp.port, Some(8443));
    }

    #[test]
    fn test_parse_host_port_ipv6_no_port() {
        let hp = parse_host_port("[::1]").unwrap();
        assert_eq!(hp.host, "[::1]");
        assert_eq!(hp.port, None);
    }

    #[test]
    fn test_parse_host_port_default_port_443() {
        let hp = parse_host_port("example.com").unwrap();
        assert_eq!(hp.port, None); // None means default 443
    }

    #[test]
    fn test_parse_host_port_subdomain() {
        let hp = parse_host_port("sub.domain.example.com:8443").unwrap();
        assert_eq!(hp.host, "sub.domain.example.com");
        assert_eq!(hp.port, Some(8443));
    }

    // ── CLI flag / config precedence tests ───────────────────────────

    #[test]
    fn test_absent_bool_flags_do_not_override_config() {
        use clap::Parser;
        // Absent flags parse as plain `false`...
        let cli = Args::try_parse_from(["tlschecker", "example.com"]).unwrap();
        assert!(!cli.check_revocation);
        assert!(!cli.grade);

        // ...and a config file enabling them must survive a CLI run where the
        // flags are absent (regression: Option<bool> + SetTrue used to yield
        // Some(false), silently overriding the config file).
        let mut config_file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut config_file,
            b"hosts = [\"example.com\"]\ncheck_revocation = true\ngrade = true\n",
        )
        .unwrap();
        let cli = Args::try_parse_from([
            "tlschecker",
            "--config",
            config_file.path().to_str().unwrap(),
        ])
        .unwrap();
        let final_config = load_config(&cli).unwrap();
        assert!(final_config.check_revocation);
        assert!(final_config.grade);
    }

    #[test]
    fn test_present_bool_flags_override_config() {
        use clap::Parser;
        let mut config_file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut config_file, b"hosts = [\"example.com\"]\n").unwrap();
        let cli = Args::try_parse_from([
            "tlschecker",
            "--config",
            config_file.path().to_str().unwrap(),
            "--check-revocation",
            "--grade",
        ])
        .unwrap();
        let final_config = load_config(&cli).unwrap();
        assert!(final_config.check_revocation);
        assert!(final_config.grade);
    }

    #[test]
    fn test_parse_host_port_invalid_port_is_error() {
        let result = parse_host_port("example.com:99999");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid port '99999'"));
    }

    #[test]
    fn test_parse_host_port_non_numeric_suffix_is_hostname() {
        // A colon followed by non-digits is not a port specification; the
        // address is treated as an (almost certainly unresolvable) hostname
        // rather than rejected here.
        let hp = parse_host_port("example.com:abc").unwrap();
        assert_eq!(hp.host, "example.com:abc");
        assert_eq!(hp.port, None);
    }

    // ── OutFormat Display tests ──────────────────────────────────────

    #[test]
    fn test_outformat_display() {
        assert_eq!(format!("{}", OutFormat::Json), "json");
        assert_eq!(format!("{}", OutFormat::Text), "text");
        assert_eq!(format!("{}", OutFormat::Summary), "summary");
    }

    // ── OutFormat FromStr tests ──────────────────────────────────────

    #[test]
    fn test_outformat_from_str_valid() {
        assert_eq!("json".parse::<OutFormat>().unwrap(), OutFormat::Json);
        assert_eq!("text".parse::<OutFormat>().unwrap(), OutFormat::Text);
        assert_eq!("summary".parse::<OutFormat>().unwrap(), OutFormat::Summary);
    }

    #[test]
    fn test_outformat_from_str_case_insensitive() {
        assert_eq!("JSON".parse::<OutFormat>().unwrap(), OutFormat::Json);
        assert_eq!("Text".parse::<OutFormat>().unwrap(), OutFormat::Text);
        assert_eq!("SUMMARY".parse::<OutFormat>().unwrap(), OutFormat::Summary);
    }

    #[test]
    fn test_outformat_from_str_invalid() {
        let result = "csv".parse::<OutFormat>();
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid output format"));
    }

    // ── FinalConfig tests ────────────────────────────────────────────

    #[test]
    fn test_final_config_no_hosts_returns_error() {
        let config = Config {
            hosts: None,
            output: Some("summary".to_string()),
            fail_on: None,
            exit_code: None,
            check_revocation: Some(false),
            prometheus: None,
            grade: Some(false),
            min_validity: None,
        };
        let result = FinalConfig::from_merged_config(config);
        assert!(result.is_err());
    }

    #[test]
    fn test_final_config_empty_hosts_returns_error() {
        let config = Config {
            hosts: Some(vec![]),
            output: Some("summary".to_string()),
            fail_on: None,
            exit_code: None,
            check_revocation: Some(false),
            prometheus: None,
            grade: Some(false),
            min_validity: None,
        };
        let result = FinalConfig::from_merged_config(config);
        assert!(result.is_err());
    }

    #[test]
    fn test_final_config_invalid_output_format() {
        let config = Config {
            hosts: Some(vec!["example.com".to_string()]),
            output: Some("xml".to_string()),
            fail_on: None,
            exit_code: None,
            check_revocation: Some(false),
            prometheus: None,
            grade: Some(false),
            min_validity: None,
        };
        let result = FinalConfig::from_merged_config(config);
        assert!(result.is_err());
    }

    /// A merged config with one host and nothing else set.
    fn host_only_config() -> Config {
        Config {
            hosts: Some(vec!["example.com".to_string()]),
            output: None,
            fail_on: None,
            exit_code: None,
            check_revocation: None,
            prometheus: None,
            grade: None,
            min_validity: None,
        }
    }

    #[test]
    fn test_final_config_defaults() {
        let final_config = FinalConfig::from_merged_config(host_only_config()).unwrap();
        assert_eq!(final_config.output, OutFormat::Summary);
        assert_eq!(final_config.fail_on, FailOn::Critical);
        assert!(!final_config.check_revocation);
        assert!(!final_config.prometheus);
        assert!(!final_config.grade);
        assert_eq!(final_config.prometheus_address, "http://localhost:9091");
        assert_eq!(final_config.min_validity, None);
        assert!(final_config.deprecations.is_empty());
    }

    #[test]
    fn test_final_config_defaults_through_config_default() {
        // `Config::default()` must not seed the legacy key or an explicit
        // min_validity, or every run would log a deprecation.
        let config = Config::default().merge_with(host_only_config());
        let final_config = FinalConfig::from_merged_config(config).unwrap();
        assert_eq!(final_config.fail_on, FailOn::Critical);
        assert_eq!(final_config.min_validity, None);
        assert!(final_config.deprecations.is_empty());
    }

    #[test]
    fn test_final_config_all_options() {
        let config = Config {
            hosts: Some(vec!["a.com".to_string(), "b.com".to_string()]),
            output: Some("json".to_string()),
            fail_on: Some(FailOn::Warning),
            exit_code: None,
            check_revocation: Some(true),
            prometheus: Some(config::PrometheusConfig {
                enabled: Some(true),
                address: Some("http://prom:9091".to_string()),
            }),
            grade: Some(true),
            min_validity: Some(30),
        };
        let final_config = FinalConfig::from_merged_config(config).unwrap();
        assert_eq!(final_config.addresses, vec!["a.com", "b.com"]);
        assert_eq!(final_config.output, OutFormat::Json);
        assert_eq!(final_config.fail_on, FailOn::Warning);
        assert!(final_config.check_revocation);
        assert!(final_config.prometheus);
        assert_eq!(final_config.prometheus_address, "http://prom:9091");
        assert!(final_config.grade);
        assert_eq!(final_config.min_validity, Some(30));
        assert!(final_config.deprecations.is_empty());
    }

    // ── fail_on / legacy exit_code resolution ───────────────────────

    fn resolve(
        fail_on: Option<FailOn>,
        exit_code: Option<i32>,
    ) -> Result<FinalConfig, ConfigError> {
        FinalConfig::from_merged_config(Config {
            fail_on,
            exit_code,
            ..host_only_config()
        })
    }

    #[test]
    fn test_final_config_legacy_exit_code_zero_means_never() {
        let final_config = resolve(None, Some(0)).unwrap();
        assert_eq!(final_config.fail_on, FailOn::Never);
        assert_eq!(final_config.deprecations.len(), 1);
        assert!(final_config.deprecations[0].contains("fail_on = \"never\""));
    }

    #[test]
    fn test_final_config_legacy_exit_code_one_is_the_default() {
        let final_config = resolve(None, Some(1)).unwrap();
        assert_eq!(final_config.fail_on, FailOn::Critical);
        assert_eq!(final_config.deprecations.len(), 1);
        assert!(final_config.deprecations[0].contains("now the default"));
    }

    #[test]
    fn test_final_config_rejects_other_legacy_exit_codes() {
        for code in [5, 256, -1] {
            match resolve(None, Some(code)) {
                Err(ConfigError::Validation(msg)) => {
                    assert!(msg.contains(&format!("exit_code {code} is no longer supported")))
                }
                other => panic!(
                    "exit_code {code}: expected a validation error, got {:?}",
                    other.err()
                ),
            }
            // Still rejected when fail_on would override it.
            assert!(resolve(Some(FailOn::Never), Some(code)).is_err());
        }
    }

    #[test]
    fn test_final_config_fail_on_beats_legacy_exit_code() {
        let final_config = resolve(Some(FailOn::Warning), Some(0)).unwrap();
        assert_eq!(final_config.fail_on, FailOn::Warning);
        assert_eq!(final_config.deprecations.len(), 1);
        assert!(final_config.deprecations[0].contains("is ignored"));
    }

    // ── min_validity FinalConfig tests ──────────────────────────────

    #[test]
    fn test_final_config_min_validity() {
        let with = |min_validity| {
            FinalConfig::from_merged_config(Config {
                min_validity,
                ..host_only_config()
            })
        };
        assert_eq!(with(None).unwrap().min_validity, None);
        // 0 is kept, distinct from unset: it disables the critical window.
        assert_eq!(with(Some(0)).unwrap().min_validity, Some(0));
        assert_eq!(with(Some(60)).unwrap().min_validity, Some(60));
        match with(Some(-1)) {
            Err(ConfigError::Validation(msg)) => {
                assert!(msg.contains("min_validity must be 0 or greater (got -1)"))
            }
            other => panic!("expected a validation error, got {:?}", other.err()),
        }
    }

    // ── FormatterFactory tests ───────────────────────────────────────

    #[test]
    fn test_formatter_factory_creates_all_types() {
        // Verify factory produces formatters without panicking
        let _json = FormatterFactory::new_formatter(&OutFormat::Json, false);
        let _text = FormatterFactory::new_formatter(&OutFormat::Text, false);
        let _summary = FormatterFactory::new_formatter(&OutFormat::Summary, true);
    }

    // ── Formatter output tests ───────────────────────────────────────

    pub(crate) fn make_test_tls() -> TLS {
        TLS {
            cipher: tlschecker::Cipher {
                name: "TLS_AES_256_GCM_SHA384".to_string(),
                version: "TLSv1.3".to_string(),
                bits: 256,
                alpn: Some("h2".to_string()),
                key_exchange: Some(tlschecker::kex::KeyExchange {
                    method: tlschecker::kex::KexMethod::MlKem,
                    group: Some("X25519MLKEM768".to_string()),
                    bits: None,
                    dh_prime: None,
                }),
            },
            certificate: tlschecker::CertificateInfo {
                hostname: "test.example.com".to_string(),
                subject: tlschecker::Subject {
                    country_or_region: "US".to_string(),
                    state_or_province: "California".to_string(),
                    locality: "San Francisco".to_string(),
                    organization_unit: "Engineering".to_string(),
                    organization: "Example Inc".to_string(),
                    common_name: "test.example.com".to_string(),
                },
                issued: tlschecker::Issuer {
                    country_or_region: "US".to_string(),
                    organization: "Test CA".to_string(),
                    common_name: "Test CA Root".to_string(),
                },
                valid_from: "Jan  1 00:00:00 2025 GMT".to_string(),
                valid_to: "Dec 31 23:59:59 2026 GMT".to_string(),
                valid_from_unix: 1_735_689_600,
                valid_to_unix: 1_798_761_599,
                validity_days: 365,
                validity_hours: 8760,
                is_expired: false,
                cert_sn: "1234567890".to_string(),
                cert_ver: "2".to_string(),
                cert_alg: "sha256WithRSAEncryption".to_string(),
                sans: vec![
                    "test.example.com".to_string(),
                    "www.example.com".to_string(),
                ],
                chain: Some(vec![tlschecker::Chain {
                    subject: "test.example.com".to_string(),
                    issuer: "Test CA Root".to_string(),
                    valid_from: "Jan  1 00:00:00 2025 GMT".to_string(),
                    valid_to: "Dec 31 23:59:59 2026 GMT".to_string(),
                    valid_from_unix: 1_735_689_600,
                    valid_to_unix: 1_798_761_599,
                    signature_algorithm: "sha256WithRSAEncryption".to_string(),
                    key_algorithm: "RSA".to_string(),
                    key_bits: 2048,
                    revocation_status: RevocationStatus::NotChecked,
                    revocation_detail: None,
                }]),
                revocation_status: RevocationStatus::NotChecked,
                revocation_detail: None,
                trust: TrustStatus::Unknown,
                is_self_signed: false,
                security_warnings: vec![],
                cert_key_bits: 2048,
                cert_key_algorithm: "RSA".to_string(),
                cert_sha256: "AB:CD:EF".to_string(),
                cert_sha1: "12:34:56".to_string(),
                subject_key_id: Some("AA:BB:CC".to_string()),
                authority_key_id: Some("DD:EE:FF".to_string()),
                validation_level: Some("OV".to_string()),
                key_usage: vec!["digitalSignature".to_string()],
                ext_key_usage: vec!["serverAuth".to_string()],
                is_ca: false,
                path_len: None,
                ocsp_urls: vec!["http://ocsp.example.com".to_string()],
                ca_issuer_urls: vec!["http://i.example.com/ca.crt".to_string()],
                crl_urls: vec!["http://c.example.com/ca.crl".to_string()],
                scts: Vec::new(),
                pem: "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n".to_string(),
            },
            grade: None,
            scan: None,
            ct: None,
            ct_detail: None,
            revocation_reach: Reach::default(),
        }
    }

    /// Reports for formatter tests, assessed under the default policy.
    pub(crate) fn reports(v: Vec<TLS>) -> Vec<HostReport> {
        reports_with(v, &VerdictPolicy::default())
    }

    /// Reports assessed under `policy`, labelled by hostname.
    pub(crate) fn reports_with(v: Vec<TLS>, policy: &VerdictPolicy) -> Vec<HostReport> {
        let labels: Vec<String> = v.iter().map(|t| t.certificate.hostname.clone()).collect();
        let slots = v
            .into_iter()
            .map(|t| Some(HostOutcome::Checked(Box::new(t))))
            .collect();
        collect(slots, &labels, policy).0
    }

    #[test]
    fn test_text_format_without_chain_does_not_panic() {
        // Regression: the `chain: None` arm used to be `todo!()`.
        let mut tls = make_test_tls();
        tls.certificate.chain = None;
        let output = TextFormat.format(&reports(vec![tls]));
        assert!(output.contains("Hostname: test.example.com"));
        assert!(!output.contains("Certificate chain (as presented)"));
    }

    #[test]
    fn test_json_format_output() {
        let tls = vec![make_test_tls()];
        let output = JsonFormat.format(&reports(tls));
        let v: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(v["schema_version"], json::SCHEMA_VERSION);
        let r = &v["results"][0];
        assert_eq!(r["outcome"], "checked");
        assert_eq!(r["host"], "test.example.com");
        assert_eq!(r["connection"]["cipher"], "TLS_AES_256_GCM_SHA384");
        assert_eq!(r["connection"]["cipher_bits"], 256);
        // Every key is present; what does not apply is null.
        assert!(r["grade"].is_null() && r.get("grade").is_some());
        assert!(r["error"].is_null());
    }

    #[test]
    fn test_chain_key_in_text_and_json() {
        let mut tls = make_test_tls();
        let mut weak = tls.certificate.chain.as_ref().unwrap()[0].clone();
        weak.subject = "Weak Intermediate".to_string();
        weak.key_bits = 1024;
        let mut unreadable = weak.clone();
        unreadable.subject = "Odd Intermediate".to_string();
        unreadable.key_algorithm = "Unknown".to_string();
        unreadable.key_bits = 0;
        tls.certificate
            .chain
            .as_mut()
            .unwrap()
            .extend([weak, unreadable]);

        // Text: each chain entry says which key it carries.
        let text = TextFormat.format(&reports(vec![tls.clone()]));
        let chain = &text[text.find("Certificate chain (as presented)").unwrap()..];
        assert!(chain.contains("Chain #2\n\tSubject: Weak Intermediate\n"));
        assert!(chain.contains("\tKey: RSA 2048-bit\n"));
        assert!(chain.contains("\tKey: RSA 1024-bit\n"));
        assert!(chain.contains("\tKey: unknown\n"));

        // JSON: a `key` object per chain entry, null when it could not be read.
        let v: serde_json::Value =
            serde_json::from_str(&JsonFormat.format(&reports(vec![tls]))).unwrap();
        let chain = &v["results"][0]["certificate"]["chain"];
        assert_eq!(
            chain[0]["key"],
            serde_json::json!({ "algorithm": "RSA", "bits": 2048 })
        );
        assert_eq!(chain[1]["key"]["bits"], 1024);
        assert!(chain[2]["key"].is_null() && chain[2].get("key").is_some());
    }

    /// Each intermediate's revocation, once checked, in the chain listing and
    /// the JSON; the leaf's entry repeats the certificate's.
    #[test]
    fn test_chain_revocation_in_text_and_json() {
        let mut tls = make_test_tls();
        let leaf = tls.certificate.chain.as_ref().unwrap()[0].clone();
        let mut middle = leaf.clone();
        middle.subject = "Test Intermediate".to_string();
        let mut root = leaf.clone();
        root.subject = "Test CA Root".to_string();
        tls.certificate.chain = Some(vec![leaf, middle, root]);
        tls.apply_chain_revocation(vec![
            (RevocationStatus::Good, None),
            (
                RevocationStatus::Revoked("Revoked at now".to_string()),
                None,
            ),
            (RevocationStatus::NotChecked, None),
        ]);

        let text = TextFormat.format(&reports(vec![tls.clone()]));
        let chain = &text[text.find("Certificate chain (as presented)").unwrap()..];
        assert_eq!(chain.matches("\tRevocation: ").count(), 1, "{chain}");
        assert!(chain.contains("\tKey: RSA 2048-bit\n\tRevocation: Revoked (at now)\n"));
        assert!(text.contains("INTERMEDIATE REVOKED"), "{text}");

        let v: serde_json::Value =
            serde_json::from_str(&JsonFormat.format(&reports(vec![tls]))).unwrap();
        let r = &v["results"][0];
        let chain = &r["certificate"]["chain"];
        assert_eq!(chain[0]["revocation"]["status"], "good");
        assert_eq!(chain[1]["revocation"]["status"], "revoked");
        assert_eq!(chain[1]["revocation"]["reason"], "Revoked at now");
        assert_eq!(chain[2]["revocation"]["status"], "not_checked");
        assert_eq!(r["status"]["verdict"], "critical");
        assert_eq!(r["status"]["findings"][0]["code"], "intermediate-revoked");
    }

    #[test]
    fn test_key_exchange_in_text_and_json() {
        let tls = make_test_tls(); // X25519MLKEM768
        let text = TextFormat.format(&reports(vec![tls.clone()]));
        assert!(
            text.contains("Protocol: TLSv1.3\nKey exchange: X25519MLKEM768 (post-quantum)\n"),
            "{text}"
        );

        let mut dhe = tls.clone();
        dhe.cipher.key_exchange = Some(tlschecker::kex::KeyExchange {
            method: tlschecker::kex::KexMethod::Dhe,
            group: None,
            bits: Some(1024),
            dh_prime: None,
        });
        let mut unknown = tls.clone();
        unknown.cipher.key_exchange = None;
        let text = TextFormat.format(&reports(vec![unknown.clone()]));
        assert!(text.contains("Key exchange: unknown\n"), "{text}");

        let v: serde_json::Value =
            serde_json::from_str(&JsonFormat.format(&reports(vec![tls, dhe, unknown]))).unwrap();
        let kex = |i: usize| v["results"][i]["connection"]["key_exchange"].clone();
        assert_eq!(
            kex(0),
            serde_json::json!({
                "method": "ml_kem",
                "group": "X25519MLKEM768",
                "bits": null,
                "post_quantum": true,
                "forward_secrecy": true
            })
        );
        assert_eq!(
            kex(1),
            serde_json::json!({
                "method": "dhe",
                "group": null,
                "bits": 1024,
                "post_quantum": false,
                "forward_secrecy": true
            })
        );
        let connection = &v["results"][2]["connection"];
        assert!(connection["key_exchange"].is_null() && connection.get("key_exchange").is_some());
    }

    #[test]
    fn test_json_format_includes_grade_when_present() {
        let mut tls_entry = make_test_tls();
        tls_entry.grade = Some(tlschecker::grading::TLSGrade {
            grade: "A+".to_string(),
            score: 97,
            categories: vec![],
        });
        let output = JsonFormat.format(&reports(vec![tls_entry]));
        let v: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(v["results"][0]["grade"]["grade"], "A+");
        assert_eq!(v["results"][0]["grade"]["score"], 97);
    }

    // ── #208: schema v1 details ───────────────────────────────────────

    #[test]
    fn test_json_lists_failed_hosts_in_input_order() {
        let labels = vec![
            "ok.example".to_string(),
            "down.example:8443".to_string(),
            "bad:99999".to_string(),
        ];
        let slots = vec![
            Some(HostOutcome::Checked(Box::new(make_test_tls()))),
            Some(HostOutcome::Failed {
                kind: "DNS",
                detail: "failed to lookup address information".to_string(),
            }),
            Some(HostOutcome::Failed {
                kind: KIND_INVALID,
                detail: "Invalid port '99999'".to_string(),
            }),
        ];
        let (reports, failures, _) = collect(slots, &labels, &VerdictPolicy::default());
        let output = JsonFormat.format_run(&reports, &failures);
        let r = &serde_json::from_str::<serde_json::Value>(&output).unwrap()["results"];

        assert_eq!(r.as_array().unwrap().len(), 3);
        assert_eq!(r[0]["outcome"], "checked");

        assert_eq!(r[1]["outcome"], "error");
        assert_eq!(r[1]["error"]["kind"], "dns");
        assert_eq!(r[1]["target"], "down.example:8443");
        assert_eq!(r[1]["port"], 8443);
        for key in ["status", "connection", "certificate"] {
            assert!(r[1][key].is_null(), "{key}");
        }

        // An invalid address has no host, port or target.
        assert_eq!(r[2]["error"]["kind"], "invalid");
        assert_eq!(r[2]["input"], "bad:99999");
        assert!(r[2]["host"].is_null() && r[2]["port"].is_null() && r[2]["target"].is_null());
    }

    #[test]
    fn test_json_host_is_bare_ipv6_address() {
        let mut tls = make_test_tls();
        tls.certificate.hostname = "[::1]".to_string();
        let labels = vec!["[::1]:8443".to_string(), "[::1]:9443".to_string()];
        let slots = vec![
            Some(HostOutcome::Checked(Box::new(tls))),
            Some(HostOutcome::Failed {
                kind: "connection",
                detail: "refused".to_string(),
            }),
        ];
        let (reports, failures, _) = collect(slots, &labels, &VerdictPolicy::default());
        let r =
            &serde_json::from_str::<serde_json::Value>(&JsonFormat.format_run(&reports, &failures))
                .unwrap()["results"];
        for (entry, port) in [(&r[0], 8443), (&r[1], 9443)] {
            assert_eq!(entry["host"], "::1");
            assert_eq!(entry["target"], format!("[::1]:{port}"));
        }
    }

    #[test]
    fn test_json_uses_null_not_none_strings() {
        // The library stores a missing name attribute as the literal "None".
        let mut tls = make_test_tls();
        tls.certificate.subject.locality = "None".to_string();
        tls.certificate.issued.organization = "None".to_string();
        let output = JsonFormat.format(&reports(vec![tls]));
        assert!(!output.contains("\"None\""), "{output}");
        let cert = &serde_json::from_str::<serde_json::Value>(&output).unwrap()["results"][0]
            ["certificate"];
        assert!(cert["subject"]["locality"].is_null());
        assert!(cert["issuer"]["organization"].is_null());
        assert_eq!(cert["subject"]["common_name"], "test.example.com");
    }

    #[test]
    fn test_json_timestamps_and_version() {
        let output = JsonFormat.format(&reports(vec![make_test_tls()]));
        let cert = &serde_json::from_str::<serde_json::Value>(&output).unwrap()["results"][0]
            ["certificate"];
        assert_eq!(cert["not_before"], "2025-01-01T00:00:00Z");
        assert_eq!(cert["not_before_unix"], 1_735_689_600);
        assert_eq!(cert["chain"][0]["not_after"], "2026-12-31T23:59:59Z");
        // cert_ver "2" is X.509 v3.
        assert_eq!(cert["version"], 3);
        assert_eq!(cert["days_remaining"], 365);
        assert_eq!(cert["revocation"]["status"], "not_checked");
        assert_eq!(cert["trust"]["status"], "unknown");
    }

    /// Text gives the X.509 version as JSON does, not OpenSSL's value from 0.
    #[test]
    fn test_text_version_matches_json() {
        let text = TextFormat.format(&reports(vec![make_test_tls()]));
        assert!(text.contains("\nCertificate version: 3\n"), "{text}");
        assert!(text.contains("\nSubject Name:\n"), "{text}");

        let mut tls = make_test_tls();
        tls.certificate.cert_ver = "x".to_string();
        let text = TextFormat.format(&reports(vec![tls]));
        assert!(text.contains("\nCertificate version: unknown\n"), "{text}");
    }

    // ── #207: two ports of one host must never share a label ──────────

    /// Two checks of `test.example.com` on different ports, labelled as the
    /// user would type them.
    fn two_port_reports() -> Vec<HostReport> {
        let mut critical = make_test_tls();
        critical.certificate.is_expired = true;
        let mut warning = make_test_tls();
        warning.certificate.is_self_signed = true;
        let labels = vec![
            "test.example.com:8443".to_string(),
            "https://test.example.com:9443".to_string(),
        ];
        let slots = vec![
            Some(HostOutcome::Checked(Box::new(critical))),
            Some(HostOutcome::Checked(Box::new(warning))),
        ];
        collect(slots, &labels, &VerdictPolicy::default()).0
    }

    #[test]
    fn test_display_target() {
        assert_eq!(display_target("example.com", 443), "example.com");
        assert_eq!(display_target("example.com", 8443), "example.com:8443");
        assert_eq!(display_target("::1", 8443), "[::1]:8443");
        assert_eq!(display_target("::1", 443), "::1");
        assert_eq!(display_target("[::1]", 8443), "[::1]:8443");
    }

    #[test]
    fn test_collect_recovers_port_from_label() {
        let reports = two_port_reports();
        assert_eq!(
            reports.iter().map(|r| r.port).collect::<Vec<_>>(),
            vec![8443, 9443]
        );
        // No port in the label: the default the check used.
        assert_eq!(
            reports_with(vec![make_test_tls()], &VerdictPolicy::default())[0].port,
            443
        );
    }

    #[test]
    fn test_summary_distinguishes_ports_of_one_host() {
        let output = SummaryFormat::default().format(&two_port_reports());
        assert!(output.contains("test.example.com:8443"), "{output}");
        assert!(output.contains("test.example.com:9443"), "{output}");
        // Findings headers too, each with its own verdict.
        assert!(
            output.contains("Host: test.example.com:8443 (Critical)"),
            "{output}"
        );
        assert!(
            output.contains("Host: test.example.com:9443 (Warning)"),
            "{output}"
        );
    }

    #[test]
    fn test_summary_omits_default_port() {
        let output = SummaryFormat::default().format(&reports(vec![make_test_tls()]));
        assert!(output.contains("test.example.com"));
        assert!(!output.contains("test.example.com:443"));
    }

    #[test]
    fn test_text_prints_port() {
        let output = TextFormat.format(&two_port_reports());
        assert!(output.contains("Port: 8443"));
        assert!(output.contains("Port: 9443"));
    }

    #[test]
    fn test_json_distinguishes_ports_of_one_host() {
        let output = JsonFormat.format(&two_port_reports());
        let v: serde_json::Value = serde_json::from_str(&output).unwrap();
        let r = &v["results"];
        assert_eq!((&r[0]["port"], &r[1]["port"]), (&8443.into(), &9443.into()));
        assert_eq!(r[0]["target"], "test.example.com:8443");
        assert_eq!(r[1]["target"], "test.example.com:9443");
        assert_eq!(r[1]["input"], "https://test.example.com:9443");
    }

    #[test]
    fn test_json_format_empty_input() {
        let v: serde_json::Value = serde_json::from_str(&JsonFormat.format(&[])).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"schema_version": json::SCHEMA_VERSION, "results": []})
        );
    }

    #[test]
    fn test_summary_format_empty_input_returns_empty() {
        let output = SummaryFormat::default().format(&[]);
        assert!(output.is_empty());
    }

    #[test]
    fn test_text_format_contains_all_fields() {
        let tls = vec![make_test_tls()];
        let output = TextFormat.format(&reports(tls));
        assert!(output.contains("Hostname: test.example.com"));
        assert!(output.contains("Issued domain: test.example.com"));
        assert!(output.contains("Organization: Example Inc"));
        assert!(output.contains("Common Name: Test CA Root"));
        assert!(output.contains("Days left: 365"));
        assert!(output.contains("Hours left: 8760"));
        assert!(output.contains("Self-signed: false"));
        assert!(output.contains("Expired: false"));
        assert!(output.contains("Certificate algorithm: sha256WithRSAEncryption"));
        assert!(output.contains("Certificate key: RSA 2048-bit"));
        assert!(output.contains("Cipher suite: TLS_AES_256_GCM_SHA384 (256-bit)"));
        assert!(output.contains("Protocol: TLSv1.3"));
        assert!(output.contains("Revocation Status: Not checked"));
        assert!(output.contains("DNS Name: test.example.com"));
        assert!(output.contains("DNS Name: www.example.com"));
    }

    #[test]
    fn test_summary_format_contains_host_data() {
        let tls = vec![make_test_tls()];
        let output = SummaryFormat::default().format(&reports(tls));
        assert!(output.contains("test.example.com"));
        assert!(output.contains("TLSv1.3"));
        assert!(output.contains("Test CA"));
        assert!(output.contains("Healthy"));
        // The cipher suite is a --wide column.
        assert!(!output.contains("TLS_AES_256_GCM_SHA384"));
    }

    // ── #214: slimmer summary, --wide, issuer fallback ───────────────

    /// The header row's cell texts, in order.
    fn summary_header(output: &str) -> Vec<String> {
        output
            .lines()
            .nth(1)
            .unwrap()
            .split(['│', '┆'])
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn test_summary_default_columns() {
        let output = SummaryFormat::default().format(&reports(vec![make_test_tls()]));
        assert_eq!(
            summary_header(&output),
            [
                "Host",
                "Days left",
                "Issuer",
                "Protocol",
                "Revocation",
                "Status"
            ]
        );
    }

    #[test]
    fn test_summary_issuer_cannot_fake_columns_or_stretch_the_table() {
        let row = |organization: &str| {
            let mut tls = make_test_tls();
            tls.certificate.issued.organization = organization.to_string();
            let output = SummaryFormat::default().format(&reports(vec![tls]));
            output.lines().nth(3).unwrap().to_string()
        };
        let columns = |row: &str| row.matches(['┆', '│']).count();

        let plain = row("Test CA");
        let faked = row("Good CA ┆ TLSv1.3 ┆ Not revoked │ Healthy");
        assert_eq!(columns(&faked), columns(&plain), "{faked}");
        assert!(faked.contains(r"Good CA \u{2506} TLSv1.3"), "{faked}");

        // The full name is in the text and JSON outputs.
        let long = row(&"é".repeat(60_000));
        assert!(long.contains(&format!("{}…", "é".repeat(64))), "{long}");
        assert!(long.chars().count() < plain.chars().count() + 65, "{long}");
    }

    #[test]
    fn test_summary_wide_adds_cipher_and_hours() {
        let output = SummaryFormat { wide: true }.format(&reports(vec![make_test_tls()]));
        assert_eq!(
            summary_header(&output),
            [
                "Host",
                "Days left",
                "Hours left",
                "Issuer",
                "Protocol",
                "Cipher Suite",
                "Key Exchange",
                "Revocation",
                "Status"
            ]
        );
        assert!(output.contains("TLS_AES_256_GCM_SHA384"));
        assert!(output.contains("X25519MLKEM768 (post-quantum)"));
        assert!(output.contains("8760"));

        // A key exchange that could not be determined says so.
        let mut tls = make_test_tls();
        tls.cipher.key_exchange = None;
        let output = SummaryFormat { wide: true }.format(&reports(vec![tls]));
        assert!(output.contains("unknown"), "{output}");
    }

    #[test]
    fn test_issuer_name_falls_back_to_common_name() {
        let issuer = |org: &str, cn: &str| tlschecker::Issuer {
            country_or_region: "None".to_string(),
            organization: org.to_string(),
            common_name: cn.to_string(),
        };
        assert_eq!(issuer_name(&issuer("Let's Encrypt", "R3")), "Let's Encrypt");
        assert_eq!(
            issuer_name(&issuer("None", "Private Root CA")),
            "Private Root CA"
        );
        assert_eq!(
            issuer_name(&issuer("", "Private Root CA")),
            "Private Root CA"
        );
        assert_eq!(issuer_name(&issuer("None", "None")), "-");
    }

    // ── #214: host lists ─────────────────────────────────────────────

    #[test]
    fn test_parse_host_list() {
        let text = "# production\nexample.com\n\n  api.example.com:8443   # API\n\
                    a.example b.example\n#disabled.example\nhttps://c.example/#frag\n";
        assert_eq!(
            parse_host_list(text),
            [
                "example.com",
                "api.example.com:8443",
                "a.example",
                "b.example",
                // `#` inside a word is not a comment.
                "https://c.example/#frag",
            ]
        );
        // CRLF line endings and a UTF-8 BOM, as Windows editors write them.
        assert_eq!(
            parse_host_list("\u{feff}a.example\r\nb.example # x\r\n"),
            ["a.example", "b.example"]
        );
    }

    /// #277: one value starting with `#` hides every host after it on its line.
    #[test]
    fn test_words_lost_to_comments_in_a_host_list() {
        for (text, lost) in [
            ("a.example #x b.example c.example", Some((1, 2))),
            ("\u{feff}\n a.example #x intranet:8443\r\n\n", Some((2, 1))),
            // The value may have spaces, and may come first.
            ("a.example # x y b.example", Some((1, 3))),
            ("#x a.example b.example\n", Some((1, 2))),
            // Several hosts per line, in a list of several lines.
            (
                "# made by x\na.example #x b.example c.example",
                Some((2, 2)),
            ),
            (
                "a.example #x b.example c.example\nd.example\ne.example #x f.example g.example",
                Some((1, 4)),
            ),
            (
                "# made by x\na.example #x y b.example c.example",
                Some((2, 3)),
            ),
            // Nothing that looks like a host is lost.
            ("a.example b.example", None),
            ("a.example b.example #x", None),
            ("a.example  # production, e.g. for: x", None),
            ("https://a.example/#x b.example", None),
            // Comments that name hosts, in a list someone wrote.
            ("10.0.0.5 # db.example\nb.example\n", None),
            ("a.example # was b.example\nd.example\n", None),
            ("a.example # b.example, c.example\nd.example\n", None),
            ("# a.example b.example\nc.example\n", None),
            ("", None),
        ] {
            assert_eq!(words_lost_to_comments(text), lost, "{text:?}");
        }
    }

    #[test]
    fn test_cli_hosts_appends_hosts_file() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, b"b.example\n# skip\nc.example:8443\n").unwrap();
        let path = file.path().to_str().unwrap();
        let hosts = cli_hosts(&["a.example".to_string()], Some(path)).unwrap();
        assert_eq!(hosts, ["a.example", "b.example", "c.example:8443"]);
    }

    #[test]
    fn test_cli_hosts_missing_file_is_an_io_error() {
        let err = cli_hosts(&[], Some("/nonexistent/hosts.txt")).unwrap_err();
        assert!(matches!(err, ConfigError::Io(ref m) if m.contains("/nonexistent/hosts.txt")));
    }

    #[test]
    fn test_text_format_with_warnings() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.security_warnings = vec![
            tlschecker::SecurityWarning::WeakSignatureAlgorithm("SHA1".to_string()),
            tlschecker::SecurityWarning::IncompleteChain("Missing intermediate".to_string()),
            tlschecker::SecurityWarning::InvalidChainOrder("Wrong order".to_string()),
        ];
        let output = TextFormat.format(&reports(vec![tls_entry]));
        assert!(output.contains("Findings:"));
        assert!(output.contains("[warning] WEAK ALGORITHM: SHA1"));
        assert!(output.contains("INCOMPLETE CHAIN: Missing intermediate"));
        assert!(output.contains("INVALID CHAIN ORDER: Wrong order"));
    }

    #[test]
    fn test_text_format_new_warning_variants() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.security_warnings = vec![
            tlschecker::SecurityWarning::HostnameMismatch("not valid for evil.com".to_string()),
            tlschecker::SecurityWarning::ExpiringIntermediate("Int CA expires soon".to_string()),
        ];
        let output = TextFormat.format(&reports(vec![tls_entry]));
        assert!(output.contains("HOSTNAME MISMATCH: not valid for evil.com"));
        assert!(output.contains("EXPIRING INTERMEDIATE: Int CA expires soon"));
    }

    #[test]
    fn test_text_format_includes_fingerprints() {
        let output = TextFormat.format(&reports(vec![make_test_tls()]));
        assert!(output.contains("SHA-256 Fingerprint: AB:CD:EF"));
        assert!(output.contains("SHA-1 Fingerprint: 12:34:56"));
    }

    #[test]
    fn test_text_format_includes_issuer_and_revocation_urls() {
        let output = TextFormat.format(&reports(vec![make_test_tls()]));
        assert!(output.contains("OCSP responders: http://ocsp.example.com"));
        assert!(output.contains("CA Issuers: http://i.example.com/ca.crt"));
        assert!(output.contains("CRL distribution points: http://c.example.com/ca.crl"));
    }

    #[test]
    fn test_text_format_omits_url_lines_when_absent() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.ocsp_urls.clear();
        tls_entry.certificate.ca_issuer_urls.clear();
        tls_entry.certificate.crl_urls.clear();
        let output = TextFormat.format(&reports(vec![tls_entry]));
        assert!(!output.contains("OCSP responders:"));
        assert!(!output.contains("CA Issuers:"));
        assert!(!output.contains("CRL distribution points:"));
    }

    #[test]
    fn test_text_format_renders_scan() {
        let mut tls_entry = make_test_tls();
        tls_entry.scan = Some(tlschecker::probe::TlsScan {
            timed_out: false,
            protocols: vec![
                tlschecker::probe::ProtocolSupport {
                    version: tlschecker::probe::ProtoVersion::Tls1_3,
                    tested: true,
                    supported: true,
                    ciphers: vec!["TLS_AES_256_GCM_SHA384".to_string()],
                    ciphers_complete: true,
                    key_exchanges: None,
                    key_exchanges_complete: false,
                },
                tlschecker::probe::ProtocolSupport {
                    version: tlschecker::probe::ProtoVersion::Tls1_0,
                    tested: true,
                    supported: false,
                    ciphers: vec![],
                    ciphers_complete: false,
                    key_exchanges: None,
                    key_exchanges_complete: false,
                },
                tlschecker::probe::ProtocolSupport {
                    version: tlschecker::probe::ProtoVersion::Ssl3,
                    tested: false,
                    supported: false,
                    ciphers: vec![],
                    ciphers_complete: false,
                    key_exchanges: None,
                    key_exchanges_complete: false,
                },
            ],
        });
        let output = TextFormat.format(&reports(vec![tls_entry]));
        assert!(output.contains("Supported Protocols & Ciphers:"));
        assert!(output.contains("TLSv1.3: supported"));
        assert!(output.contains("- TLS_AES_256_GCM_SHA384"));
        assert!(output.contains("TLSv1.0: not supported"));
        // An untestable version must not read as the server refusing it.
        assert!(output.contains("SSLv3: not tested"));
        assert!(!output.contains("SSLv3: not supported"));
    }

    #[test]
    fn test_a_scan_cut_short_says_so_in_text_and_json() {
        use tlschecker::probe::{ProtoVersion, ProtocolSupport, TlsScan};
        let mut tls_entry = make_test_tls();
        tls_entry.scan = Some(TlsScan {
            timed_out: true,
            protocols: vec![ProtocolSupport {
                version: ProtoVersion::Tls1_3,
                tested: false,
                supported: false,
                ciphers: vec![],
                ciphers_complete: false,
                key_exchanges: None,
                key_exchanges_complete: false,
            }],
        });
        let reports = reports(vec![tls_entry]);

        let text = TextFormat.format(&reports);
        assert!(
            text.contains(
                "Supported Protocols & Ciphers: (may be incomplete: the scan ran out of time)"
            ),
            "{text}"
        );
        // Not for lack of support in this build.
        assert!(text.contains("TLSv1.3: not tested\n"), "{text}");

        let json: serde_json::Value = serde_json::from_str(&JsonFormat.format(&reports)).unwrap();
        let scan = &json["results"][0]["scan"];
        assert_eq!(scan["timed_out"], true);
        assert_eq!(scan["protocols"][0]["tested"], false);
    }

    #[test]
    fn test_scanned_key_exchanges_in_text_and_json() {
        use tlschecker::kex::{KexMethod, KeyExchange};
        use tlschecker::probe::{ProtoVersion, ProtocolSupport, TlsScan};
        let proto = |version, key_exchanges| ProtocolSupport {
            version,
            tested: true,
            supported: true,
            ciphers: vec![],
            ciphers_complete: true,
            key_exchanges,
            key_exchanges_complete: true,
        };
        let mut tls_entry = make_test_tls();
        tls_entry.scan = Some(TlsScan {
            timed_out: false,
            protocols: vec![
                proto(ProtoVersion::Tls1_1, None),
                proto(
                    ProtoVersion::Tls1_2,
                    Some(vec![KeyExchange {
                        method: KexMethod::Dhe,
                        group: None,
                        bits: Some(1024),
                        dh_prime: None,
                    }]),
                ),
                proto(
                    ProtoVersion::Tls1_3,
                    Some(vec![KeyExchange {
                        method: KexMethod::MlKem,
                        group: Some("X25519MLKEM768".to_string()),
                        bits: None,
                        dh_prime: None,
                    }]),
                ),
            ],
        });
        let reports = reports(vec![tls_entry]);

        let text = TextFormat.format(&reports);
        assert!(
            text.contains(
                "Supported Key Exchanges:\n  TLSv1.2:\n    - DHE 1024-bit (weak)\n  TLSv1.3:\n    - X25519MLKEM768 (post-quantum)\n"
            ),
            "{text}"
        );
        // A version that was not enumerated is left out, not listed as empty.
        assert!(!text.contains("TLSv1.1:\n"), "{text}");
        // Every listing here is complete: no caveat.
        assert!(!text.contains("may be incomplete"), "{text}");

        let v: serde_json::Value = serde_json::from_str(&JsonFormat.format(&reports)).unwrap();
        let protocols = &v["results"][0]["scan"]["protocols"];
        assert!(protocols[0]["key_exchanges"].is_null());
        assert_eq!(
            protocols[1]["key_exchanges"][0],
            serde_json::json!({
                "method": "dhe",
                "group": null,
                "bits": 1024,
                "post_quantum": false,
                "forward_secrecy": true,
            })
        );
        assert_eq!(protocols[2]["key_exchanges"][0]["post_quantum"], true);
        assert!(protocols[0]["key_exchanges_complete"].is_null());
        assert_eq!(protocols[2]["key_exchanges_complete"], true);

        // A listing cut short says so, in text and JSON.
        let mut tls_entry = make_test_tls();
        let mut cut = proto(
            ProtoVersion::Tls1_3,
            Some(vec![KeyExchange {
                method: KexMethod::Ecdhe,
                group: Some("x25519".to_string()),
                bits: Some(253),
                dh_prime: None,
            }]),
        );
        cut.key_exchanges_complete = false;
        tls_entry.scan = Some(TlsScan {
            timed_out: false,
            protocols: vec![cut],
        });
        // `reports` is shadowed above; this is the module's helper.
        let cut_short = self::reports(vec![tls_entry]);
        let text = TextFormat.format(&cut_short);
        assert!(
            text.contains("  TLSv1.3: (may be incomplete)\n    - ECDHE x25519\n"),
            "{text}"
        );
        let v: serde_json::Value = serde_json::from_str(&JsonFormat.format(&cut_short)).unwrap();
        assert_eq!(
            v["results"][0]["scan"]["protocols"][0]["key_exchanges_complete"],
            false
        );
    }

    /// A cipher list that may be missing suites says so, in text and JSON;
    /// JSON has `null` for a version that is not supported.
    #[test]
    fn test_an_incomplete_cipher_list_says_so() {
        use tlschecker::probe::{ProtoVersion, ProtocolSupport, TlsScan};
        let protocol = |version, supported, ciphers_complete| ProtocolSupport {
            version,
            tested: true,
            supported,
            ciphers: if supported {
                vec!["DES-CBC3-SHA".to_string()]
            } else {
                vec![]
            },
            ciphers_complete,
            key_exchanges: None,
            key_exchanges_complete: false,
        };
        let mut tls_entry = make_test_tls();
        tls_entry.scan = Some(TlsScan {
            timed_out: false,
            protocols: vec![
                protocol(ProtoVersion::Tls1_0, false, false),
                protocol(ProtoVersion::Tls1_1, true, true),
                protocol(ProtoVersion::Tls1_2, true, false),
            ],
        });
        let reports = reports(vec![tls_entry]);
        let text = TextFormat.format(&reports);
        assert!(
            text.contains("  TLSv1.2: supported (the cipher list may be incomplete)\n"),
            "{text}"
        );
        assert!(text.contains("  TLSv1.1: supported\n"), "{text}");
        let v: serde_json::Value = serde_json::from_str(&JsonFormat.format(&reports)).unwrap();
        let protocols = &v["results"][0]["scan"]["protocols"];
        assert!(protocols[0]["ciphers_complete"].is_null());
        assert_eq!(protocols[1]["ciphers_complete"], true);
        assert_eq!(protocols[2]["ciphers_complete"], false);
    }

    #[test]
    fn test_json_format_includes_scan_when_present() {
        let mut tls_entry = make_test_tls();
        tls_entry.scan = Some(tlschecker::probe::TlsScan {
            timed_out: false,
            protocols: vec![tlschecker::probe::ProtocolSupport {
                version: tlschecker::probe::ProtoVersion::Tls1_2,
                tested: true,
                supported: true,
                ciphers: vec!["ECDHE-RSA-AES256-GCM-SHA384".to_string()],
                ciphers_complete: true,
                key_exchanges: None,
                key_exchanges_complete: false,
            }],
        });
        let output = JsonFormat.format(&reports(vec![tls_entry]));
        let v: serde_json::Value = serde_json::from_str(&output).unwrap();
        let protocol = &v["results"][0]["scan"]["protocols"][0];
        assert_eq!(protocol["version"], "TLSv1.2");
        assert_eq!(protocol["ciphers"][0], "ECDHE-RSA-AES256-GCM-SHA384");
        // fingerprints serialize; pem is never part of the JSON.
        assert!(v["results"][0]["certificate"]["fingerprints"]["sha256"].is_string());
        assert!(!output.contains("\"pem\""));
    }

    #[test]
    fn test_json_format_scan_is_null_when_absent() {
        let output = JsonFormat.format(&reports(vec![make_test_tls()]));
        let v: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert!(v["results"][0]["scan"].is_null());
    }

    #[test]
    fn test_text_format_with_grade() {
        let mut tls_entry = make_test_tls();
        tls_entry.grade = Some(tlschecker::grading::TLSGrade {
            grade: "B".to_string(),
            score: 75,
            categories: vec![tlschecker::grading::CategoryScore {
                category: "Protocol".to_string(),
                score: 80,
                reason: "TLS 1.2".to_string(),
            }],
        });
        let output = TextFormat.format(&reports(vec![tls_entry]));
        assert!(output.contains("TLS Configuration Grade: B (Score: 75/100)"));
        assert!(output.contains("Category Breakdown:"));
        assert!(output.contains("Protocol: 80/100 - TLS 1.2"));
    }

    #[test]
    fn test_summary_format_expired_cert() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.is_expired = true;
        tls_entry.certificate.validity_days = -10;
        let output = SummaryFormat::default().format(&reports(vec![tls_entry]));
        assert!(output.contains("Critical"));
    }

    #[test]
    fn test_summary_format_warning_threshold() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.validity_days = 20;
        let output = SummaryFormat::default().format(&reports(vec![tls_entry]));
        assert!(output.contains("Warning"));
    }

    #[test]
    fn test_summary_format_critical_threshold() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.validity_days = 10;
        let output = SummaryFormat::default().format(&reports(vec![tls_entry]));
        assert!(output.contains("Critical"));
    }

    #[test]
    fn test_summary_format_revoked_cert() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.revocation_status =
            RevocationStatus::Revoked("Key compromise".to_string());
        let output = SummaryFormat::default().format(&reports(vec![tls_entry]));
        assert!(output.contains("Revoked"));
        // 365 days left, but revoked: the status must not read Healthy.
        assert!(output.contains("Critical"));
        assert!(!output.contains("Healthy"));
        assert!(output.contains("[critical] REVOKED: Certificate is revoked: Key compromise"));
    }

    #[test]
    fn test_summary_format_self_signed() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.is_self_signed = true;
        let output = SummaryFormat::default().format(&reports(vec![tls_entry]));
        // No Self-Signed column: the status and the findings say it.
        assert!(output.contains("Warning"));
        assert!(output.contains("[warning] SELF-SIGNED"));
    }

    #[test]
    fn test_summary_format_with_grade() {
        let mut tls_entry = make_test_tls();
        tls_entry.grade = Some(tlschecker::grading::TLSGrade {
            grade: "F".to_string(),
            score: 0,
            categories: vec![],
        });
        let output = SummaryFormat::default().format(&reports(vec![tls_entry]));
        assert!(output.contains("F"));
        // When a grade is present, the Grade column header is shown.
        assert!(output.contains("Grade"));
    }

    #[test]
    fn test_summary_format_hides_grade_column_when_no_grade() {
        // Default (ungraded) run: the Grade column should be omitted entirely
        // rather than rendered as a column of "-".
        let output = SummaryFormat::default().format(&reports(vec![make_test_tls()])); // grade: None
        assert!(
            !output.contains("Grade"),
            "Grade column should be hidden when no result has a grade"
        );
    }

    #[test]
    fn test_summary_format_shows_grade_column_when_any_graded() {
        // Mixed input: if any host has a grade, the column is shown.
        let ungraded = make_test_tls();
        let mut graded = make_test_tls();
        graded.certificate.hostname = "graded.example.com".to_string();
        graded.grade = Some(tlschecker::grading::TLSGrade {
            grade: "A+".to_string(),
            score: 98,
            categories: vec![],
        });
        let output = SummaryFormat::default().format(&reports(vec![ungraded, graded]));
        assert!(output.contains("Grade"));
        assert!(output.contains("A+"));
    }

    #[test]
    fn test_summary_format_with_security_warnings() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.security_warnings =
            vec![tlschecker::SecurityWarning::WeakSignatureAlgorithm(
                "SHA1 detected".to_string(),
            )];
        let output = SummaryFormat::default().format(&reports(vec![tls_entry]));
        assert!(output.contains("Findings:"));
        assert!(output.contains("Host: test.example.com (Warning)"));
        assert!(output.contains("[warning] WEAK ALGORITHM: SHA1 detected"));
    }

    // ── Certificate Transparency (--ct-check) rendering ────────────
    #[test]
    fn test_text_format_shows_ct_block_when_logged() {
        let mut tls_entry = make_test_tls();
        tls_entry.apply_ct(tlschecker::ct::CtStatus::Logged {
            crtsh_id: 12345,
            crtsh_url: "https://crt.sh/?id=12345".to_string(),
        });
        let output = TextFormat.format(&reports(vec![tls_entry]));
        assert!(output.contains("Certificate Transparency:"));
        assert!(output.contains("Logged: yes"));
        assert!(output.contains("crt.sh: https://crt.sh/?id=12345"));
    }

    #[test]
    fn test_text_format_ct_unknown_has_no_warning() {
        // "Could not check" must render as unknown and produce NO warning.
        let mut tls_entry = make_test_tls();
        tls_entry.apply_ct(tlschecker::ct::CtStatus::Unknown);
        let output = TextFormat.format(&reports(vec![tls_entry]));
        assert!(output.contains("Logged: unknown"));
        assert!(!output.contains("NOT IN CT LOG"));
    }

    #[test]
    fn test_text_format_explains_unknown_revocation_and_ct() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.revocation_status = RevocationStatus::Unknown;
        tls_entry.certificate.revocation_detail =
            Some("OCSP: certificate lists no OCSP responder; CRL: HTTP 404".to_string());
        tls_entry.apply_ct_lookup(Err(TLSError::Unknown(
            "CT lookup returned HTTP 502 Bad Gateway".to_string(),
        )));
        let output = TextFormat.format(&reports(vec![tls_entry]));
        assert!(output.contains(
            "Revocation Status: Unknown (OCSP: certificate lists no OCSP responder; CRL: HTTP 404)"
        ));
        assert!(output.contains("Logged: unknown (CT lookup returned HTTP 502 Bad Gateway)"));
    }

    #[test]
    fn test_revocation_reads_the_same_in_text_and_summary() {
        let mut revoked = make_test_tls();
        revoked.certificate.revocation_status =
            RevocationStatus::Revoked("Revoked at Sep  1 12:00:00 2026 GMT".to_string());
        let text = TextFormat.format(&reports(vec![revoked.clone()]));
        // One "Revoked", not "Revoked (Revoked at …)".
        assert!(text.contains("Revocation Status: Revoked (at Sep  1 12:00:00 2026 GMT)"));

        let mut good = make_test_tls();
        good.certificate.revocation_status = RevocationStatus::Good;
        assert!(TextFormat
            .format(&reports(vec![good.clone()]))
            .contains("Revocation Status: Not revoked"));
        let summary = SummaryFormat::default().format(&reports(vec![good]));
        // "Valid" read as "the certificate is valid"; Good only means "not revoked".
        assert!(summary.contains("Not revoked"));
        assert!(!summary.contains("Valid"));
    }

    #[test]
    fn test_not_logged_surfaces_warning_in_both_formatters() {
        let mut tls_entry = make_test_tls();
        // A certificate absent from CT logs is reported as a warning.
        tls_entry.apply_ct(tlschecker::ct::CtStatus::NotLogged);
        let text = TextFormat.format(&reports(vec![tls_entry.clone()]));
        assert!(text.contains("NOT IN CT LOG"));
        assert!(text.contains("Logged: no"));
        let summary = SummaryFormat::default().format(&reports(vec![tls_entry]));
        assert!(summary.contains("NOT IN CT LOG"));
        // Informational: it does not change the status.
        assert!(summary.contains("Healthy"));
        assert!(summary.contains("[info] NOT IN CT LOG"));
        assert!(text.contains("Status: Healthy"));
    }

    // ── Embedded SCTs (offline, always-on) ────────────────────────
    fn sample_sct() -> tlschecker::sct::Sct {
        tlschecker::sct::Sct {
            version: 0,
            log_id: "ab".repeat(32),
            timestamp_ms: 1_234_567_890_000,
            timestamp: "2009-02-13T23:31:30Z".to_string(),
        }
    }

    #[test]
    fn test_text_format_shows_embedded_scts() {
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.scts = vec![sample_sct()];
        let output = TextFormat.format(&reports(vec![tls_entry]));
        assert!(output.contains("Embedded SCTs (Certificate Transparency): 1"));
        assert!(output.contains(&"ab".repeat(32)));
        assert!(output.contains("2009-02-13T23:31:30Z"));
    }

    #[test]
    fn test_text_format_omits_sct_block_when_none() {
        let output = TextFormat.format(&reports(vec![make_test_tls()])); // scts empty
        assert!(!output.contains("Embedded SCTs"));
    }

    #[test]
    fn test_ct_unknown_notes_embedded_scts() {
        // Offline SCT evidence is surfaced even when crt.sh could not be queried.
        let mut tls_entry = make_test_tls();
        tls_entry.certificate.scts = vec![sample_sct()];
        tls_entry.apply_ct(tlschecker::ct::CtStatus::Unknown);
        let output = TextFormat.format(&reports(vec![tls_entry]));
        assert!(output.contains(
            "Logged: unknown (the certificate carries 1 embedded SCT(s), so it was submitted to CT logs)"
        ));
    }

    // ── Conditional CT column in the summary table ─────────────────
    #[test]
    fn test_summary_shows_ct_column_when_checked() {
        let mut logged = make_test_tls();
        logged.apply_ct(tlschecker::ct::CtStatus::Logged {
            crtsh_id: 1,
            crtsh_url: "https://crt.sh/?id=1".to_string(),
        });
        let output = SummaryFormat::default().format(&reports(vec![logged]));
        // Column header present, and the logged ✓ marker rendered for a cert
        // that produces no warning (the summary-positive-case gap, now fixed).
        assert!(output.contains("CT"));
        assert!(output.contains("✓"));
    }

    #[test]
    fn test_summary_hides_ct_column_when_not_checked() {
        // Without --ct-check, ct is None and the column is omitted.
        let output = SummaryFormat::default().format(&reports(vec![make_test_tls()]));
        assert!(
            !output.contains(" CT "),
            "CT column should be hidden when no host was CT-checked"
        );
    }

    // ── should_grade (scan implies grade) ──────────────────────────

    #[test]
    fn test_should_grade_scan_implies_grade() {
        // --scan alone enables grading.
        assert!(should_grade(false, true));
        // --grade alone enables grading.
        assert!(should_grade(true, false));
        // both.
        assert!(should_grade(true, true));
        // neither: no grade.
        assert!(!should_grade(false, false));
    }

    #[test]
    fn test_use_dashboard() {
        // Default on an interactive terminal with no overrides.
        assert!(use_dashboard(true, false, false, false));
        // Non-TTY (piped/redirected) never uses the dashboard.
        assert!(!use_dashboard(false, false, false, false));
        // An explicit `-o`/config output opts out.
        assert!(!use_dashboard(true, true, false, false));
        // `--export-pem` opts out.
        assert!(!use_dashboard(true, false, true, false));
        // `--no-dashboard` opts out even on a bare TTY.
        assert!(!use_dashboard(true, false, false, true));
    }

    // ── Status & exit codes (#205 / #206) ──────────────────────────

    fn mismatch_tls() -> TLS {
        let mut tls = make_test_tls();
        tls.certificate
            .security_warnings
            .push(tlschecker::SecurityWarning::HostnameMismatch(
                "Certificate is not valid for 'test.example.com'".to_string(),
            ));
        tls
    }

    fn try_parse(args: &[&str]) -> Result<Args, clap::Error> {
        Args::try_parse_from(std::iter::once("tlschecker").chain(args.iter().copied()))
    }

    // 24
    #[test]
    fn test_cli_fail_on_and_allow() {
        let err = try_parse(&["--fail-on", "bogus", "x"]).err().unwrap();
        assert_eq!(err.exit_code(), 2);
        assert_eq!(
            try_parse(&["--fail-on", "warning", "x"]).unwrap().fail_on,
            Some(FailOn::Warning)
        );
        assert_eq!(try_parse(&["x"]).unwrap().fail_on, None);

        let cli = try_parse(&["--allow", "untrusted,hostname-mismatch", "x"]).unwrap();
        assert_eq!(
            cli.allow,
            vec![FindingCode::Untrusted, FindingCode::HostnameMismatch]
        );
        let cli = try_parse(&["--allow", "untrusted", "--allow", "self-signed", "x"]).unwrap();
        assert_eq!(
            cli.allow,
            vec![FindingCode::Untrusted, FindingCode::SelfSigned]
        );

        for (value, hint) in [
            ("expired", "--fail-on never"),
            ("revoked", "--fail-on never"),
            ("expires-soon", "--min-validity"),
            ("bogus", "valid findings"),
        ] {
            let err = try_parse(&["--allow", value, "x"]).err().unwrap();
            assert_eq!(err.exit_code(), 2);
            assert!(err.to_string().contains(hint), "{value}: {err}");
        }

        assert!(
            try_parse(&["--allow-unreachable", "x"])
                .unwrap()
                .allow_unreachable
        );
    }

    #[test]
    fn test_cli_min_validity_range() {
        assert!(try_parse(&["--min-validity", "-1", "x"]).is_err());
        assert_eq!(
            try_parse(&["--min-validity", "0", "x"])
                .unwrap()
                .min_validity,
            Some(0)
        );
        assert_eq!(
            try_parse(&["--min-validity", "30", "x"])
                .unwrap()
                .min_validity,
            Some(30)
        );
    }

    #[test]
    fn test_cli_deprecated_flags_still_parse() {
        let cli = try_parse(&["--fail-on-error", "--exit-code", "1", "x"]).unwrap();
        assert!(cli.fail_on_error);
        assert_eq!(cli.exit_code, Some(1));
        // Rejected later (exit 2), not by clap, so the message can explain why.
        assert_eq!(
            try_parse(&["--exit-code", "-1", "x"]).unwrap().exit_code,
            Some(-1)
        );
    }

    #[test]
    fn test_long_help_documents_exit_status_but_not_deprecated_flags() {
        use clap::CommandFactory;
        let help = Args::command().render_long_help().to_string();
        assert!(help.contains("Exit status:"));
        assert!(help.contains("--fail-on"));
        assert!(help.contains("--allow-unreachable"));
        assert!(!help.contains("--exit-code"), "{help}");
        assert!(!help.contains("--fail-on-error"), "{help}");
    }

    #[test]
    fn test_load_config_passes_cli_fail_on() {
        let cli = try_parse(&["--fail-on", "never", "--exit-code", "1", "x"]).unwrap();
        let final_config = load_config(&cli).unwrap();
        assert_eq!(final_config.fail_on, FailOn::Never);
        assert_eq!(final_config.deprecations.len(), 1);
    }

    // 25
    #[test]
    fn test_collect_tallies_every_outcome() {
        let labels: Vec<String> = [
            "ok.example",
            "dns.example",
            "bad:99999",
            "pending",
            "mismatch",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let slots = vec![
            Some(HostOutcome::Checked(Box::new(make_test_tls()))),
            Some(HostOutcome::Failed {
                kind: "DNS",
                detail: "no such host".to_string(),
            }),
            Some(HostOutcome::Failed {
                kind: KIND_INVALID,
                detail: "Invalid port".to_string(),
            }),
            None,
            Some(HostOutcome::Checked(Box::new(mismatch_tls()))),
        ];
        let (reports, _, tally) = collect(slots, &labels, &VerdictPolicy::default());
        assert_eq!(
            tally,
            RunTally {
                healthy: 1,
                critical: 1,
                unreachable: 1,
                invalid: 1,
                pending: 1,
                // make_test_tls has TrustStatus::Unknown.
                trust_unknown: 2,
                ..RunTally::default()
            }
        );
        let report_labels: Vec<&str> = reports.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(report_labels, vec!["ok.example", "mismatch"]);
        assert_eq!(reports[0].status.verdict, Verdict::Healthy);
        assert_eq!(reports[1].status.verdict, Verdict::Critical);
    }

    #[test]
    fn test_collect_counts_unidentified_key_exchanges_under_require_pq() {
        let mut unknown = make_test_tls();
        unknown.cipher.key_exchange = None;
        let slots = || {
            vec![
                Some(HostOutcome::Checked(Box::new(make_test_tls()))),
                Some(HostOutcome::Checked(Box::new(unknown.clone()))),
            ]
        };
        let labels = ["a".to_string(), "b".to_string()];
        let (_, _, tally) = collect(slots(), &labels, &VerdictPolicy::default());
        assert_eq!(tally.kex_unknown, 0);
        let require_pq = VerdictPolicy {
            require_pq: true,
            ..VerdictPolicy::default()
        };
        let (_, _, tally) = collect(slots(), &labels, &require_pq);
        assert_eq!(tally.kex_unknown, 1);
        // Unknown is never a finding: both hosts stay Healthy.
        assert_eq!(tally.healthy, 2);
    }

    #[test]
    fn test_collect_counts_internal_failures_as_unreachable() {
        let slots = vec![Some(HostOutcome::Failed {
            kind: "internal",
            detail: "panic".to_string(),
        })];
        let (_, _, tally) = collect(slots, &["a".to_string()], &VerdictPolicy::default());
        assert_eq!((tally.unreachable, tally.invalid), (1, 0));
    }

    /// Runs the pool with an injected check and returns the exit status the
    /// CLI would report.
    fn run_status(hosts: usize, check: CheckFn, gate: Gate) -> RunStatus {
        let labels: Vec<String> = (0..hosts).map(|i| format!("h{i}.example")).collect();
        let mut slots: Vec<Option<HostOutcome>> = (0..hosts).map(|_| None).collect();
        for (index, outcome) in spawn_checks_with(host_jobs(hosts), test_check_options(), check) {
            slots[index] = Some(outcome);
        }
        let (_, _, tally) = collect(slots, &labels, &VerdictPolicy::default());
        exit::exit_status(&tally, gate)
    }

    // 26
    #[test]
    fn test_all_unreachable_exits_3() {
        // #206: every host failing DNS used to exit 0.
        fn dns_failure(_: &HostPort, _: CheckOptions) -> Result<TLS, TLSError> {
            Err(TLSError::DNS("no such host".to_string()))
        }
        let default = Gate {
            fail_on: FailOn::Critical,
            allow_unreachable: false,
        };
        assert_eq!(run_status(3, dns_failure, default), RunStatus::Unchecked);
        // Nothing checked: --allow-unreachable cannot turn this into success.
        let allow = Gate {
            allow_unreachable: true,
            ..default
        };
        assert_eq!(run_status(3, dns_failure, allow), RunStatus::Unchecked);
    }

    #[test]
    fn test_hostname_mismatch_exits_1() {
        fn mismatch_check(_: &HostPort, _: CheckOptions) -> Result<TLS, TLSError> {
            Ok(mismatch_tls())
        }
        let default = Gate {
            fail_on: FailOn::Critical,
            allow_unreachable: false,
        };
        assert_eq!(
            run_status(2, mismatch_check, default),
            RunStatus::CertificateProblem
        );
        let never = Gate {
            fail_on: FailOn::Never,
            ..default
        };
        assert_eq!(run_status(2, mismatch_check, never), RunStatus::Ok);
    }

    // 27
    #[test]
    fn test_summary_status_uses_the_verdict() {
        // #205: a mismatch with a year left used to read Healthy.
        let output = SummaryFormat::default().format(&reports(vec![mismatch_tls()]));
        assert!(output.contains("Critical"));
        assert!(!output.contains("Healthy"));
        assert!(output.contains("Host: test.example.com (Critical)"));
        assert!(output.contains("[critical] HOSTNAME MISMATCH:"));

        let mut self_signed = make_test_tls();
        self_signed.certificate.is_self_signed = true;
        let output = SummaryFormat::default().format(&reports(vec![self_signed]));
        assert!(output.contains("Warning"));
        assert!(!output.contains("Healthy"));
        assert!(output.contains("[warning] SELF-SIGNED: Certificate is self-signed"));

        let mut untrusted = make_test_tls();
        untrusted.certificate.trust = TrustStatus::Untrusted {
            reason: "self-signed certificate".to_string(),
        };
        untrusted
            .certificate
            .security_warnings
            .push(tlschecker::SecurityWarning::Untrusted(
                "Certificate chain is not trusted: self-signed certificate".to_string(),
            ));
        let output = SummaryFormat::default().format(&reports(vec![untrusted.clone()]));
        assert!(output.contains("Warning"));
        assert!(!output.contains("Healthy"));

        // An allowed finding is listed but no longer counts.
        let policy = VerdictPolicy {
            allow: vec![FindingCode::Untrusted],
            ..VerdictPolicy::default()
        };
        let output = SummaryFormat::default().format(&reports_with(vec![untrusted], &policy));
        assert!(output.contains("Healthy"));
        assert!(output.contains("[allowed warning] UNTRUSTED"));
    }

    #[test]
    fn test_summary_lists_expiry_findings() {
        let mut tls = make_test_tls();
        tls.certificate.validity_days = 10;
        let output = SummaryFormat::default().format(&reports(vec![tls]));
        assert!(output.contains("[critical] EXPIRES SOON: 10 days left (below 15 days)"));
    }

    // 28
    #[test]
    fn test_text_format_shows_status_and_findings() {
        let output = TextFormat.format(&reports(vec![mismatch_tls()]));
        assert!(output.contains("Hostname: test.example.com\nPort: 443\nStatus: Critical\n"));
        assert!(output.contains("\nFindings:\n"));
        assert!(output.contains("[critical] HOSTNAME MISMATCH:"));

        let healthy = TextFormat.format(&reports(vec![make_test_tls()]));
        assert!(healthy.contains("Status: Healthy"));
        assert!(!healthy.contains("Findings:"));
    }

    // 29
    #[test]
    fn test_json_format_includes_status() {
        let output = JsonFormat.format(&reports(vec![mismatch_tls()]));
        let value: serde_json::Value = serde_json::from_str(&output).unwrap();
        let status = &value["results"][0]["status"];
        assert_eq!(status["verdict"], "critical");
        assert_eq!(status["findings"][0]["code"], "hostname-mismatch");
        assert_eq!(status["findings"][0]["severity"], "critical");
        assert_eq!(status["findings"][0]["allowed"], false);
    }

    // ── Integration test (network-dependent) ─────────────────────────

    #[test]
    #[ignore] // requires network: connects to badssl.com and google.com
    fn test_self_signed_certificate() {
        let host = "self-signed.badssl.com";
        match TLS::from(host, None, false, false) {
            Ok(tls_result) => {
                assert!(
                    tls_result.certificate.is_self_signed,
                    "Expected self-signed.badssl.com certificate to be self-signed"
                );
            }
            Err(err) => {
                assert!(
                    matches!(err, TLSError::Certificate(_)),
                    "Expected certificate error, got: {:?}",
                    err
                );
            }
        }

        let host = "google.com";
        if let Ok(tls_result) = TLS::from(host, None, false, false) {
            assert!(
                !tls_result.certificate.is_self_signed,
                "google.com certificate should not be self-signed"
            );
        }
    }
}
