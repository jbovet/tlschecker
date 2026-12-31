//! Core TLS/SSL certificate validation library.
//!
//! This module provides functionality for:
//! - Establishing TLS connections to remote hosts
//! - Extracting and parsing X.509 certificates
//! - Validating certificate expiration dates
//! - Checking certificate revocation status via OCSP and CRL
//! - Detecting self-signed certificates
//! - Extracting certificate chain information
//! - Assessing one overall status per host ([`verdict::assess`])
//!
//! # Example
//!
//! ```no_run
//! use tlschecker::TLS;
//!
//! // Check a certificate without revocation checking
//! let result = TLS::from("example.com", None, false, false)?;
//! println!("Certificate expires in {} days", result.certificate.validity_days);
//!
//! // Check with revocation checking and grading enabled
//! let result = TLS::from("example.com", Some(443), true, true)?;
//! if let Some(grade) = &result.grade {
//!     println!("TLS Grade: {} (Score: {}/100)", grade.grade, grade.score);
//! }
//! # Ok::<(), tlschecker::TLSError>(())
//! ```

pub mod certext;
mod crlscope;
pub mod ct;
mod deadline;
mod der;
mod fetch;
pub mod grading;
mod hello;
pub mod kex;
mod memory;
pub mod probe;
mod reach;
pub mod sct;
pub mod verdict;

pub use deadline::DeadlineStream;
pub use reach::Reach;

/// Formats a Unix timestamp (seconds) as an RFC 3339 UTC string, e.g.
/// `2026-10-25T19:19:58Z`, without a date/time dependency. Pairs with the
/// `*_unix` fields of [`CertificateInfo`] and [`Chain`].
///
/// # Example
///
/// ```
/// assert_eq!(tlschecker::rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
/// assert_eq!(tlschecker::rfc3339_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
/// ```
pub fn rfc3339_from_unix(secs: i64) -> String {
    sct::format_unix_secs(secs)
}

use std::collections::HashMap;
use std::fmt::Debug;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::ocsp::OcspCertStatus;
use openssl::ssl::HandshakeError;
use openssl::x509::{CrlStatus, ReasonCode, X509Crl, X509NameEntries, X509Ref, X509};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, instrument, warn};

use crlscope::CrlScope;
use foreign_types::ForeignTypeRef;
use memory::{Allowance, Share};

/// Default timeout for TLS connection attempts (30 seconds).
///
/// Used by [`TLS::from`]; callers that need a different budget go through
/// [`TLS::from_with_timeout`].
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Revocation Status
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub enum RevocationStatus {
    /// Certificate is valid and not revoked
    Good,
    /// Certificate has been revoked, with the reason for revocation if available
    Revoked(String),
    /// OCSP responder is unavailable or status cannot be determined
    Unknown,
    /// Revocation status checking was not performed
    NotChecked,
}

impl Default for RevocationStatus {
    /// Returns `NotChecked` as the default revocation status.
    fn default() -> Self {
        RevocationStatus::NotChecked
    }
}

/// Whether the presented certificate chain builds to a trusted system root.
///
/// This is the authoritative trust verdict computed *after* inspection (the
/// handshake itself runs with verification disabled so broken certs can still
/// be examined), mirroring the tri-state shape of [`RevocationStatus`].
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub enum TrustStatus {
    /// The chain verified against the system trust store.
    Trusted,
    /// The chain did not verify; `reason` is OpenSSL's verification error
    /// (e.g. "unable to get local issuer certificate", "certificate has expired").
    Untrusted { reason: String },
    /// Trust could not be determined — no trust store could be built, or
    /// verification failed internally. Never treated as a problem (no warning,
    /// no grade cap), consistent with the degrade-rather-than-panic ethos.
    Unknown,
}

impl Default for TrustStatus {
    /// Returns `Unknown` as the default trust status.
    fn default() -> Self {
        TrustStatus::Unknown
    }
}

/// Security warnings identified during certificate analysis.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub enum SecurityWarning {
    /// Certificate uses a weak signature algorithm (e.g., SHA1, MD5)
    WeakSignatureAlgorithm(String),
    /// Certificate chain is incomplete or has missing intermediates
    IncompleteChain(String),
    /// Certificate chain ordering is incorrect
    InvalidChainOrder(String),
    /// The certificate is not valid for the hostname that was checked
    /// (none of the Subject Alternative Names or the Common Name match)
    HostnameMismatch(String),
    /// An intermediate certificate in the chain has expired or is expiring soon
    ExpiringIntermediate(String),
    /// An obsolete or deprecated TLS protocol version: negotiated on the
    /// connection, or (with `--scan`) supported by the server
    WeakProtocol(String),
    /// A weak cipher suite: negotiated on the connection, or (with `--scan`)
    /// accepted by the server
    WeakCipher(String),
    /// The presented certificate was not found in any public Certificate
    /// Transparency log (discovered via `--ct-check`)
    NotInCertificateTransparency(String),
    /// The certificate chain did not build to a trusted system root
    Untrusted(String),
    /// The certificate deviates from issuance best practice (e.g. CA:TRUE on a
    /// leaf, missing serverAuth EKU, over-long validity). Does not affect the
    /// grade.
    CertificateMisissuance(String),
    /// A link in the presented chain is not cryptographically signed by the
    /// certificate that follows it. Caps the grade at C.
    InvalidChainSignature(String),
    /// The leaf or an intermediate certificate has a public key too small to
    /// be safe (RSA below [`MIN_RSA_KEY_BITS`], EC below
    /// [`MIN_EC_KEY_BITS`]), or is a DSA key, of any size. Caps the grade at C.
    WeakKey(String),
    /// The negotiated key exchange is too small to be safe: a DHE group below
    /// [`kex::MIN_DHE_BITS`] or an ECDHE curve below [`MIN_EC_KEY_BITS`]
    /// ([`kex::KeyExchange::weakness`]). Caps the grade at C.
    WeakKeyExchange(String),
    /// The negotiated key exchange is classical, not post-quantum (only with
    /// `--pq-check`, via [`TLS::apply_pq_check`]). Informational: does not
    /// affect the grade.
    ClassicalKeyExchange(String),
    /// The leaf or an intermediate has a key a quantum computer could break,
    /// with the status NIST gives it (only with `--crypto-transition`, via
    /// [`TLS::apply_crypto_transition`]). Informational: does not affect the
    /// grade.
    QuantumVulnerableKey(String),
    /// The connection negotiated, or with `--scan` the server accepts, RSA
    /// key exchange: no forward secrecy, and RSAES-PKCS1-v1_5 key transport,
    /// which NIST disallows (#313). Negotiated, it caps the grade at C.
    RsaKeyExchange(String),
}

impl SecurityWarning {
    /// The human-readable detail every variant carries.
    ///
    /// It can quote names from the certificate exactly as the server sent
    /// them, control characters included: escape it (e.g. with `{:?}`) before
    /// printing it to a terminal or a log.
    ///
    /// The variant's display label and severity come from
    /// [`verdict::classify`] / [`verdict::FindingCode::label`].
    pub fn message(&self) -> &str {
        match self {
            SecurityWarning::WeakSignatureAlgorithm(msg)
            | SecurityWarning::IncompleteChain(msg)
            | SecurityWarning::InvalidChainOrder(msg)
            | SecurityWarning::HostnameMismatch(msg)
            | SecurityWarning::ExpiringIntermediate(msg)
            | SecurityWarning::WeakProtocol(msg)
            | SecurityWarning::WeakCipher(msg)
            | SecurityWarning::NotInCertificateTransparency(msg)
            | SecurityWarning::Untrusted(msg)
            | SecurityWarning::CertificateMisissuance(msg)
            | SecurityWarning::InvalidChainSignature(msg)
            | SecurityWarning::WeakKey(msg)
            | SecurityWarning::WeakKeyExchange(msg)
            | SecurityWarning::ClassicalKeyExchange(msg)
            | SecurityWarning::QuantumVulnerableKey(msg)
            | SecurityWarning::RsaKeyExchange(msg) => msg,
        }
    }
}

/// Represents a certificate in the certificate chain.
///
/// Contains basic information about an intermediate or root certificate
/// in the TLS certificate chain.
#[derive(Serialize, Deserialize, Clone)]
pub struct Chain {
    /// Subject common name of the certificate
    pub subject: String,
    /// Issuer common name of the certificate
    pub issuer: String,
    /// Certificate validity start date
    pub valid_from: String,
    /// Certificate expiration date
    pub valid_to: String,
    /// Validity start as a Unix timestamp (seconds; 0 if it could not be
    /// computed)
    #[serde(default)]
    pub valid_from_unix: i64,
    /// Expiration as a Unix timestamp (seconds; 0 if it could not be computed)
    #[serde(default)]
    pub valid_to_unix: i64,
    /// Signature algorithm used by the certificate
    pub signature_algorithm: String,
    /// Public key algorithm, named as [`CertificateInfo::cert_key_algorithm`]
    /// names the leaf's (e.g. `"RSA"`, `"EC"`); `"Unknown"` when the key
    /// could not be read.
    #[serde(default)]
    pub key_algorithm: String,
    /// Public key size in bits; 0 when the key could not be read.
    #[serde(default)]
    pub key_bits: u32,
    /// Revocation status of an intermediate, once checked (#270). It stays
    /// `NotChecked` for the leaf, whose status is
    /// [`CertificateInfo::revocation_status`], and for a self-signed root,
    /// which is not checked: clients use their own copy of a trust anchor.
    #[serde(default)]
    pub revocation_status: RevocationStatus,
    /// Why [`revocation_status`](Self::revocation_status) is `Unknown`, as
    /// [`CertificateInfo::revocation_detail`] says it for the leaf.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_detail: Option<String>,
}

impl Chain {
    /// The public key for display, e.g. `"RSA 1024-bit"`; `"unknown"` when
    /// the key could not be read.
    pub fn key_label(&self) -> String {
        if self.key_bits == 0 {
            "unknown".to_string()
        } else {
            format!("{} {}-bit", self.key_algorithm, self.key_bits)
        }
    }
}

/// Complete TLS connection information including cipher and certificate details.
///
/// This is the main result type returned when checking a TLS certificate.
#[derive(Serialize, Deserialize, Clone)]
pub struct TLS {
    /// TLS cipher suite information
    pub cipher: Cipher,
    /// Detailed certificate information
    pub certificate: CertificateInfo,
    /// TLS configuration grade (populated when --grade is enabled)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grade: Option<grading::TLSGrade>,
    /// Protocol/cipher enumeration results (populated when --scan is enabled)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan: Option<probe::TlsScan>,
    /// Certificate Transparency lookup result (populated when --ct-check is enabled)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ct: Option<ct::CtStatus>,
    /// Why `ct` is `Unknown`: crt.sh could not be queried, answered with
    /// something unrecognized, or has no record of a certificate that carries
    /// embedded SCTs. `None` for a definitive status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_detail: Option<String>,
    /// Which addresses the OCSP and CRL URLs in the certificate may lead to:
    /// as far as the host that presented it ([`Reach::of_host`]).
    #[serde(skip)]
    pub revocation_reach: Reach,
}

/// TLS cipher suite information.
///
/// Contains details about the negotiated cipher and protocol version
/// used for the TLS connection.
#[derive(Serialize, Deserialize, Clone)]
pub struct Cipher {
    /// Name of the cipher suite (e.g., "ECDHE-RSA-AES128-GCM-SHA256")
    pub name: String,
    /// Negotiated TLS protocol version, as OpenSSL names it: "TLSv1.3",
    /// "TLSv1.2", "TLSv1.1", "TLSv1" (TLS 1.0) or "SSLv3".
    ///
    /// This is the connection's version, not the cipher suite's: a suite such
    /// as `ECDHE-RSA-AES128-SHA` dates from TLS 1.0 but is routinely
    /// negotiated over TLS 1.2.
    pub version: String,
    /// Cipher suite key length in bits
    pub bits: i32,
    /// Application-layer protocol negotiated via ALPN (e.g. "h2", "http/1.1"),
    /// or `None` if the server did not select one.
    #[serde(default)]
    pub alpn: Option<String>,
    /// The negotiated key exchange (group, method, size), or `None` when it
    /// could not be determined. See [`kex`].
    #[serde(default)]
    pub key_exchange: Option<kex::KeyExchange>,
}

/// Comprehensive X.509 certificate information.
///
/// Contains all extracted metadata from a TLS certificate including
/// validity dates, subject/issuer information, revocation status,
/// and the certificate chain.
///
/// Names, SANs and URLs are kept exactly as the server sent them. They are
/// untrusted and can hold line breaks and terminal escape sequences: escape
/// them (e.g. with `{:?}`) before printing them to a terminal or a log.
#[derive(Serialize, Deserialize, Clone)]
pub struct CertificateInfo {
    /// The hostname that was checked
    pub hostname: String,
    /// Certificate subject (owner) information
    pub subject: Subject,
    /// Certificate issuer (CA) information
    pub issued: Issuer,
    /// Certificate validity start date (ISO 8601 format)
    pub valid_from: String,
    /// Certificate expiration date (ISO 8601 format)
    pub valid_to: String,
    /// Certificate validity start as a Unix timestamp (seconds; 0 if it could
    /// not be computed)
    #[serde(default)]
    pub valid_from_unix: i64,
    /// Certificate expiration as a Unix timestamp (seconds; 0 if it could not
    /// be computed)
    #[serde(default)]
    pub valid_to_unix: i64,
    /// Number of days until certificate expires (negative if expired)
    pub validity_days: i32,
    /// Number of hours until certificate expires (negative if expired)
    pub validity_hours: i32,
    /// Whether the certificate has expired
    pub is_expired: bool,
    /// Certificate serial number as colon-separated uppercase hex (the form
    /// CAs, browsers, and `openssl x509 -text` all use)
    pub cert_sn: String,
    /// Certificate version as OpenSSL encodes it, from 0: "2" for an X.509 v3
    /// certificate. For display use [`CertificateInfo::x509_version`].
    pub cert_ver: String,
    /// Certificate signature algorithm
    pub cert_alg: String,
    /// Subject Alternative Names (SANs) - DNS names the certificate is valid for
    pub sans: Vec<String>,
    /// Complete certificate chain (intermediate and root certificates)
    pub chain: Option<Vec<Chain>>,
    /// Certificate revocation status (if checked)
    pub revocation_status: RevocationStatus,
    /// Why `revocation_status` is `Unknown` when a check was attempted — each
    /// OCSP responder's and CRL distribution point's failure — or `None` when
    /// the status is definitive or revocation was not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_detail: Option<String>,
    /// Whether the chain builds to a trusted root (always computed; `Unknown`
    /// when no trust store could be built)
    #[serde(default)]
    pub trust: TrustStatus,
    /// Whether this is a self-signed certificate
    pub is_self_signed: bool,
    /// Security warnings identified during analysis
    pub security_warnings: Vec<SecurityWarning>,
    /// Public key size in bits
    pub cert_key_bits: u32,
    /// Public key algorithm (e.g., "RSA", "EC")
    pub cert_key_algorithm: String,
    /// SHA-256 fingerprint of the DER-encoded certificate (colon-separated hex)
    pub cert_sha256: String,
    /// SHA-1 fingerprint of the DER-encoded certificate (colon-separated hex)
    pub cert_sha1: String,
    /// Subject Key Identifier (colon-hex), if the extension is present
    #[serde(default)]
    pub subject_key_id: Option<String>,
    /// Authority Key Identifier (colon-hex), if the extension is present
    #[serde(default)]
    pub authority_key_id: Option<String>,
    /// CA/Browser-Forum validation level ("EV"/"OV"/"DV"/"IV") from the
    /// Certificate Policies extension, or `None` if no CABF policy OID is present
    #[serde(default)]
    pub validation_level: Option<String>,
    /// Key Usage flag names present (e.g. `digitalSignature`)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_usage: Vec<String>,
    /// Extended Key Usage purpose names / OIDs (e.g. `serverAuth`)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ext_key_usage: Vec<String>,
    /// Whether Basic Constraints asserts `CA:TRUE`
    #[serde(default)]
    pub is_ca: bool,
    /// Basic Constraints path-length constraint, if present
    #[serde(default)]
    pub path_len: Option<u32>,
    /// OCSP responder URLs from the Authority Information Access extension
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ocsp_urls: Vec<String>,
    /// CA Issuers URLs (where the issuer certificate can be fetched) from the
    /// Authority Information Access extension
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_issuer_urls: Vec<String>,
    /// CRL distribution point URLs from the CRL Distribution Points extension
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crl_urls: Vec<String>,
    /// Signed Certificate Timestamps embedded in the leaf (offline proof the
    /// certificate was submitted to CT logs). Empty when none are present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scts: Vec<sct::Sct>,
    /// PEM encoding of the presented certificate chain (leaf first).
    ///
    /// Populated for `--export-pem`. Not serialized: it is bulky and only
    /// meaningful when explicitly exported, so it is skipped in JSON output.
    #[serde(skip)]
    pub pem: String,
}

impl CertificateInfo {
    /// The X.509 version number, as certificates are spoken of: 3 for the
    /// encoded value 2 in [`cert_ver`](Self::cert_ver). `None` when that value
    /// cannot be read.
    pub fn x509_version(&self) -> Option<u8> {
        self.cert_ver.parse::<u8>().ok()?.checked_add(1)
    }
}

/// Certificate issuer (Certificate Authority) information.
///
/// Identifies the organization that issued and signed the certificate.
#[derive(Serialize, Deserialize, Clone)]
pub struct Issuer {
    /// Country or region code (e.g., "US", "UK")
    pub country_or_region: String,
    /// Organization name (e.g., "Let's Encrypt")
    pub organization: String,
    /// Common name of the issuer
    pub common_name: String,
}

/// Certificate subject (owner) information.
///
/// Identifies the entity to whom the certificate was issued.
#[derive(Serialize, Deserialize, Clone)]
pub struct Subject {
    /// Country or region code
    pub country_or_region: String,
    /// State or province name
    pub state_or_province: String,
    /// City or locality name
    pub locality: String,
    /// Organizational unit (department, division)
    pub organization_unit: String,
    /// Organization name
    pub organization: String,
    /// Common name (typically the primary domain name)
    pub common_name: String,
}

/// Finds the issuer certificate in a certificate chain.
///
/// Given a certificate and a chain of certificates, this function searches for the
/// certificate that issued (signed) the given certificate by comparing the certificate's
/// issuer name with each chain certificate's subject name.
///
/// # Arguments
///
/// * `cert` - The certificate whose issuer to find
/// * `chain` - The certificate chain to search within
///
/// # Returns
///
/// * `Some(&X509)` - Reference to the issuer certificate if found
/// * `None` - If no matching issuer is found in the chain
///
/// # Example
///
/// ```no_run
/// # use openssl::x509::X509;
/// # use tlschecker::find_issuer_cert;
/// # fn example(cert: &X509, chain: &[X509]) {
/// if let Some(issuer) = find_issuer_cert(cert, chain) {
///     println!("Found issuer: {:?}", issuer.subject_name());
/// }
/// # }
/// ```
pub fn find_issuer_cert<'a>(cert: &X509Ref, chain: &'a [X509]) -> Option<&'a X509> {
    // Prefer the RFC 5280 key-identifier match: the cert's Authority Key
    // Identifier should equal the issuer's Subject Key Identifier. This is
    // unambiguous even when multiple certs share a subject name (e.g. a CA
    // cross-signed by two roots). Only when AKI/SKI are absent or don't match
    // do we fall back to the DN comparison below, so this can only add matches,
    // never remove the ones the name check already found.
    if let Some(akid) = cert.authority_key_id() {
        let by_key_id = chain.iter().find(|c| {
            c.subject_key_id()
                .is_some_and(|skid| skid.as_slice() == akid.as_slice())
        });
        if by_key_id.is_some() {
            return by_key_id;
        }
    }

    // Fall back to matching the certificate's issuer DN against a candidate's
    // subject DN.
    let cert_issuer = cert.issuer_name();
    chain.iter().find(|c| {
        cert_issuer
            .try_cmp(c.subject_name())
            .is_ok_and(|ordering| ordering == std::cmp::Ordering::Equal)
    })
}

/// Analyzes a certificate chain for security issues.
///
/// Checks for:
/// - Weak signature algorithms (SHA1, MD5, DSA)
/// - Weak public keys in the leaf and intermediates (see [`MIN_RSA_KEY_BITS`]
///   and [`MIN_EC_KEY_BITS`])
/// - Chain completeness
/// - Chain ordering
///
/// # Arguments
///
/// * `cert` - The end-entity certificate
/// * `chain` - The complete certificate chain
///
/// # Returns
///
/// A vector of `SecurityWarning` items describing any issues found.
pub fn analyze_certificate_chain(cert: &X509, chain: &[X509]) -> Vec<SecurityWarning> {
    let mut warnings = Vec::new();

    // Check for weak signature algorithms in the end-entity certificate
    let sig_alg = cert.signature_algorithm().object().to_string();
    if is_weak_algorithm(&sig_alg) {
        warnings.push(SecurityWarning::WeakSignatureAlgorithm(format!(
            "Certificate uses weak signature algorithm: {}",
            sig_alg
        )));
    }

    // The leaf has checks of its own; the per-certificate checks below look
    // at the intermediates only (no leaf, no self-signed root, each once).
    let intermediates = presented_intermediates(cert, chain);

    // Check for weak algorithms in the chain
    for chain_cert in &intermediates {
        let chain_sig_alg = chain_cert.signature_algorithm().object().to_string();
        if is_weak_algorithm(&chain_sig_alg) {
            warnings.push(SecurityWarning::WeakSignatureAlgorithm(format!(
                "Chain certificate '{}' uses weak signature algorithm: {}",
                subject_display_name(chain_cert),
                chain_sig_alg
            )));
        }
    }

    // Check for public keys too small to be safe: the leaf (self-signed or
    // not), then every presented intermediate.
    if let Some(reason) = weak_key_reason(cert) {
        warnings.push(SecurityWarning::WeakKey(format!(
            "Certificate uses a weak {reason}"
        )));
    }
    for chain_cert in &intermediates {
        if let Some(reason) = weak_key_reason(chain_cert) {
            warnings.push(SecurityWarning::WeakKey(format!(
                "Intermediate certificate '{}' uses a weak {reason}",
                subject_display_name(chain_cert)
            )));
        }
    }

    // Check chain completeness - verify each cert's issuer is in the chain
    if !chain.is_empty() {
        let issuer = find_issuer_cert(cert, chain);
        if issuer.is_none() && !is_self_signed_certificate(cert) {
            warnings.push(SecurityWarning::IncompleteChain(
                "Certificate issuer not found in chain".to_string(),
            ));
        }
    }

    // Check chain ordering - each cert (except the last) should be directly
    // followed by its issuer, as required when a server presents a chain.
    if !is_chain_well_ordered(chain) {
        warnings.push(SecurityWarning::InvalidChainOrder(
            "Certificate chain is not in issuer order (each certificate should be \
             followed by the certificate that issued it)"
                .to_string(),
        ));
    }

    // Check for intermediate certificates that have expired or are expiring soon.
    // The leaf's expiry is reported separately via `is_expired`.
    for chain_cert in &intermediates {
        let subject = subject_display_name(chain_cert);

        if has_expired(chain_cert.not_after()) {
            warnings.push(SecurityWarning::ExpiringIntermediate(format!(
                "Intermediate certificate '{}' has expired ({})",
                subject,
                chain_cert.not_after()
            )));
        } else {
            let days_left = get_validity_days(chain_cert.not_after());
            if days_left < CHAIN_EXPIRY_WARNING_DAYS {
                warnings.push(SecurityWarning::ExpiringIntermediate(format!(
                    "Intermediate certificate '{}' expires in {} days ({})",
                    subject,
                    days_left,
                    chain_cert.not_after()
                )));
            }
        }
    }

    // Cryptographically verify that each certificate is actually signed by its
    // issuer. The issuer is located by *identity* (`find_issuer_cert`), not by
    // chain position, so a merely mis-ordered chain — already reported above —
    // does not produce spurious signature failures. Self-signed roots are
    // skipped (nothing to prove), and a certificate whose issuer isn't present
    // is left to the incomplete-chain check rather than flagged here. The
    // named issuer being present but its key not validating the signature
    // warns, and so does a signature that cannot be checked against that key
    // at all, such as one made with another kind of key (#273): no client can
    // verify it either, and without trust validation nothing else would say so.
    // What this build cannot check is left alone.
    let common_name = |cert: &X509| {
        cert.subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .and_then(|e| e.data().to_string().ok())
            .unwrap_or_else(|| "Unknown".to_string())
    };
    for chain_cert in chain.iter() {
        if is_self_signed_certificate(chain_cert) {
            continue;
        }
        let Some(issuer) = find_issuer_cert(chain_cert, chain) else {
            continue;
        };
        // A key this build cannot read says nothing about the signature.
        let Ok(key) = issuer.public_key() else {
            continue;
        };
        let (subject, issuer_name) = (common_name(chain_cert), common_name(issuer));
        let message = match chain_cert.verify(&key) {
            Ok(true) => continue,
            // Nor does an algorithm it does not know or a digest it lacks,
            // which other clients may have; and a certificate found as its own
            // issuer, such as a root sent with an old algorithm, is a trust
            // anchor, whose own signature clients do not check.
            Err(_)
                if !can_check_signature(chain_cert)
                    || chain_cert.to_der().ok() == issuer.to_der().ok() =>
            {
                continue
            }
            Ok(false) => {
                format!(
                    "Certificate '{subject}' is not validly signed by its issuer '{issuer_name}'"
                )
            }
            Err(e) => format!(
                "Signature of certificate '{subject}' by its issuer '{issuer_name}' could not be \
                 verified: {}",
                openssl_reason(&e)
            ),
        };
        warnings.push(SecurityWarning::InvalidChainSignature(message));
    }

    warnings
}

/// Whether this build knows `cert`'s signature algorithm and has its digest,
/// so that failing to check the signature says something about it.
fn can_check_signature(cert: &X509Ref) -> bool {
    let algorithm = cert.signature_algorithm().object().nid();
    algorithm.signature_algorithms().is_some_and(|algorithms| {
        algorithms.digest == Nid::UNDEF
            || openssl::hash::MessageDigest::from_nid(algorithms.digest).is_some()
    })
}

/// The reason OpenSSL gives first in `e`, such as "wrong public key type",
/// or all of it when none is named.
fn openssl_reason(e: &openssl::error::ErrorStack) -> String {
    e.errors()
        .first()
        .and_then(|e| e.reason())
        .map_or_else(|| e.to_string(), str::to_string)
}

/// Number of days before an intermediate certificate's expiry at which a
/// warning is raised.
const CHAIN_EXPIRY_WARNING_DAYS: i32 = 30;

/// Checks whether a presented certificate chain is in correct issuer order.
///
/// A well-ordered chain has each certificate directly followed by the
/// certificate that issued it (i.e. `chain[i].issuer == chain[i+1].subject`).
/// A chain with fewer than two certificates is trivially considered ordered.
///
/// This only validates ordering of the certificates that are present; a missing
/// issuer is reported separately as an incomplete chain.
fn is_chain_well_ordered(chain: &[X509]) -> bool {
    for pair in chain.windows(2) {
        let issuer_name = pair[0].issuer_name();
        let next_subject = pair[1].subject_name();
        let in_order = issuer_name
            .try_cmp(next_subject)
            .is_ok_and(|ordering| ordering == std::cmp::Ordering::Equal);
        if !in_order {
            return false;
        }
    }
    true
}

/// Validates that `leaf` builds to a trusted root using the OS trust store.
///
/// This is the authoritative trust check a browser performs, computed *after*
/// the inspecting handshake (which runs with verification disabled). `chain`
/// supplies the presented intermediates used to build the path; the trust
/// anchors come solely from the system store.
///
/// The trust anchors are the system's CA bundle and directories of hashed
/// certificates (`SSL_CERT_DIR`) or, when there are none, the roots of
/// Mozilla's root program built into the binary and, on Windows, those of the
/// Windows root store. An intermediate or leaf whose extended key usage allows
/// neither TLS servers nor any use, such as one limited to e-mail, makes the
/// chain untrusted. Returns [`TrustStatus::Unknown`] — never an error — when no trust
/// store could be built.
pub fn validate_trust(leaf: &X509, chain: &[X509]) -> TrustStatus {
    match system_trust_store() {
        Some(store) => validate_trust_with_store(store, leaf, chain),
        // No trust store could be built: can't judge trust, so degrade to
        // `Unknown` rather than mislabelling every host `Untrusted`.
        None => TrustStatus::Unknown,
    }
}

/// Lazily builds (once) the trust store ([`build_trust_store`]), shared across
/// all checks (`X509Store` is `Send + Sync`; concurrent read-only verification
/// is the intended OpenSSL usage). Returns `None` only when no store could be
/// built.
fn system_trust_store() -> Option<&'static openssl::x509::store::X509Store> {
    static STORE: std::sync::OnceLock<Option<openssl::x509::store::X509Store>> =
        std::sync::OnceLock::new();
    STORE
        .get_or_init(|| {
            // What the user set, before openssl-probe fills in its guesses.
            let set = |name| std::env::var_os(name).filter(|value| !value.is_empty());
            let file = set("SSL_CERT_FILE").map(std::path::PathBuf::from);
            let dirs = set("SSL_CERT_DIR");
            // Configure SSL_CERT_FILE/DIR too, so reqwest's OpenSSL (used for
            // OCSP/CRL/CT fetches) also finds the system roots.
            // SAFETY: runs exactly once via `OnceLock`, at first trust check,
            // before the store is built; it only sets the vars if unset.
            unsafe {
                openssl_probe::try_init_openssl_env_vars();
            }
            for problem in trust_configuration_problems(file.as_deref(), dirs.as_deref()) {
                warn!("{problem}");
            }
            build_trust_store(&trust_bundle_candidates(), &trust_dir_candidates())
        })
        .as_ref()
}

/// Builds the trust store from the first CA bundle among `files` holding a
/// certificate and every directory of hashed certificates among `dirs`, as
/// the system, `SSL_CERT_FILE` or `SSL_CERT_DIR` give them, alone; or, when
/// there are none, from the roots of Mozilla's root program built into the
/// binary and, on Windows, the roots of the Windows certificate store (#269).
///
/// The Windows store holds only the roots Windows has downloaded so far, as it
/// fetches the others when its own validation needs them, so on its own it
/// would make public hosts read untrusted; Mozilla's list covers those, and the
/// store adds the private CAs installed in it. Before, a machine without a CA
/// bundle read every chain `Unknown`, which is never a finding.
///
/// We load a bundle **file** explicitly rather than relying on
/// `X509StoreBuilder::set_default_paths()`: `openssl` is vendored (its
/// compiled-in defaults don't exist on macOS) and `openssl-probe` 0.2 has no
/// macOS-specific paths — it points `SSL_CERT_DIR` at an empty `/etc/ssl/certs`,
/// which `set_default_paths` accepts as a valid-but-empty store, turning every
/// host into a false `Untrusted`. Loading a real bundle makes the store's
/// emptiness observable (we only proceed if ≥1 cert parsed) and fixes macOS;
/// a directory counts only if it holds a file named as OpenSSL looks them up.
fn build_trust_store(
    files: &[std::path::PathBuf],
    dirs: &[std::path::PathBuf],
) -> Option<openssl::x509::store::X509Store> {
    use openssl::x509::store::{X509Lookup, X509StoreBuilder};
    let mut builder = X509StoreBuilder::new().ok()?;
    let bundle = files.iter().find_map(|path| bundle_certificates(path));
    let has_bundle = bundle.is_some();
    for cert in bundle.into_iter().flatten() {
        let _ = builder.add_cert(cert);
    }
    let dirs: Vec<&str> = dirs
        .iter()
        .filter(|dir| has_hashed_certificates(dir))
        .filter_map(|dir| dir.to_str())
        .collect();
    let mut has_dirs = false;
    if let (false, Ok(lookup)) = (dirs.is_empty(), builder.add_lookup(X509Lookup::hash_dir())) {
        for dir in &dirs {
            has_dirs |= lookup.add_dir(dir, openssl::ssl::SslFiletype::PEM).is_ok();
        }
    }
    if has_bundle || has_dirs {
        return Some(builder.build());
    }
    let bundled = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|der| der.as_ref());
    #[cfg(windows)]
    let (windows, disallowed) = (windows_roots(), windows_store("Disallowed"));
    #[cfg(windows)]
    let bundled = bundled
        .filter(|der| !disallowed.iter().any(|(distrusted, _)| distrusted == der))
        .chain(windows.iter().map(Vec::as_slice));
    store_of_roots(bundled)
}

/// The certificates of the CA bundle at `path`, if it has any.
fn bundle_certificates(path: &std::path::Path) -> Option<Vec<X509>> {
    let pem = std::fs::read(path).ok()?;
    X509::stack_from_pem(&pem)
        .ok()
        .filter(|certs| !certs.is_empty())
}

/// Whether `dir` holds a file named as OpenSSL looks certificates up in a
/// directory: the hash of the subject name in hex, a dot and a number.
fn has_hashed_certificates(dir: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        name.split_once('.').is_some_and(|(hash, number)| {
            hash.len() == 8
                && hash.bytes().all(|b| b.is_ascii_hexdigit())
                && !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit())
        })
    })
}

/// A store whose trust anchors are the certificates in `ders`, each of them
/// whether self-signed or not, as Windows trusts whatever is in its root
/// store; Mozilla's are all self-signed.
fn store_of_roots<'a>(
    ders: impl Iterator<Item = &'a [u8]>,
) -> Option<openssl::x509::store::X509Store> {
    use openssl::x509::store::X509StoreBuilder;
    use openssl::x509::verify::X509VerifyFlags;
    let mut builder = X509StoreBuilder::new().ok()?;
    builder.set_flags(X509VerifyFlags::PARTIAL_CHAIN).ok()?;
    let added = ders
        .filter_map(|der| X509::from_der(der).ok())
        .map(|cert| builder.add_cert(cert));
    (added.filter(Result::is_ok).count() > 0).then(|| builder.build())
}

/// What is wrong with the CA bundle (`SSL_CERT_FILE`) or directories
/// (`SSL_CERT_DIR`) the user set, which are then not used, so that trust is
/// not judged against other roots without a word.
fn trust_configuration_problems(
    file: Option<&std::path::Path>,
    dirs: Option<&std::ffi::OsStr>,
) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(file) = file.filter(|file| bundle_certificates(file).is_none()) {
        problems.push(format!(
            "SSL_CERT_FILE is set to {}, which has no certificate that could be read: \
             it is not used to judge trust",
            file.display()
        ));
    }
    if let Some(dirs) = dirs {
        if !std::env::split_paths(dirs).any(|dir| has_hashed_certificates(&dir)) {
            problems.push(format!(
                "SSL_CERT_DIR is set to {}, which has no certificate named as OpenSSL looks \
                 them up (see `openssl rehash`): it is not used to judge trust",
                dirs.to_string_lossy()
            ));
        }
    }
    problems
}

/// The roots of the Windows certificate store that it allows for TLS servers
/// (the current user's `ROOT`, which includes the machine's), less those it
/// trusts only until a date, as Microsoft does with roots it phases out,
/// which OpenSSL could not apply, and those in its `Disallowed` store.
#[cfg(windows)]
fn windows_roots() -> Vec<Vec<u8>> {
    let disallowed = windows_store("Disallowed");
    windows_store("ROOT")
        .into_iter()
        .filter(|(der, for_servers)| {
            *for_servers && !disallowed.iter().any(|(distrusted, _)| distrusted == der)
        })
        .map(|(der, _)| der)
        .collect()
}

/// The certificates of the current user's Windows store `name`, each with
/// whether Windows allows it for TLS servers with no date limit.
#[cfg(windows)]
fn windows_store(name: &str) -> Vec<(Vec<u8>, bool)> {
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertOpenSystemStoreW, CERT_CONTEXT,
    };
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut certs = Vec::new();
    // SAFETY: the store is opened, read and closed here. Each context that
    // `CertEnumCertificatesInStore` returns is valid until the next call,
    // which frees it, and its encoding is copied before then.
    unsafe {
        let store = CertOpenSystemStoreW(0, name.as_ptr());
        if store.is_null() {
            return certs;
        }
        let mut cert: *mut CERT_CONTEXT = std::ptr::null_mut();
        loop {
            cert = CertEnumCertificatesInStore(store, cert);
            if cert.is_null() {
                break;
            }
            let encoded = (*cert).pbCertEncoded;
            let encoded = std::slice::from_raw_parts(encoded, (*cert).cbCertEncoded as usize);
            certs.push((encoded.to_vec(), windows_allows_for_servers(cert)));
        }
        CertCloseStore(store, 0);
    }
    certs
}

/// Whether Windows allows `cert`, a valid certificate context, for TLS
/// servers with no date limit.
#[cfg(windows)]
fn windows_allows_for_servers(
    cert: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT,
) -> bool {
    use windows_sys::Win32::Foundation::CRYPT_E_NOT_FOUND;
    use windows_sys::Win32::Security::Cryptography::{
        CertGetCertificateContextProperty, CertGetEnhancedKeyUsage,
        CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID, CERT_DISALLOWED_FILETIME_PROP_ID,
        CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID, CERT_NOT_BEFORE_FILETIME_PROP_ID, CTL_USAGE,
    };
    const SERVER_AUTH: &[u8] = b"1.3.6.1.5.5.7.3.1";
    let dated = [
        CERT_NOT_BEFORE_FILETIME_PROP_ID,
        CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID,
        CERT_DISALLOWED_FILETIME_PROP_ID,
        CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID,
    ];
    // SAFETY: `cert` is a valid context; each call is given a buffer of the
    // size the call before reported, aligned for `CTL_USAGE`.
    unsafe {
        let has = |property: u32| {
            let mut len = 0;
            CertGetCertificateContextProperty(cert, property, std::ptr::null_mut(), &mut len) != 0
        };
        if dated.into_iter().any(has) {
            return false;
        }
        let mut len = 0;
        if CertGetEnhancedKeyUsage(cert, 0, std::ptr::null_mut(), &mut len) == 0 {
            return false;
        }
        let mut buffer = vec![0u64; (len as usize).div_ceil(8)];
        let usage = buffer.as_mut_ptr().cast::<CTL_USAGE>();
        if CertGetEnhancedKeyUsage(cert, 0, usage, &mut len) == 0 {
            return false;
        }
        let count = (*usage).cUsageIdentifier as usize;
        if count == 0 {
            // No use listed: every use when none is set, otherwise none.
            let error = std::io::Error::last_os_error().raw_os_error();
            return error == Some(CRYPT_E_NOT_FOUND);
        }
        (0..count).any(|i| {
            let oid = *(*usage).rgpszUsageIdentifier.add(i);
            std::ffi::CStr::from_ptr(oid.cast()).to_bytes() == SERVER_AUTH
        })
    }
}

/// Candidate CA-bundle file paths, most-specific first: an explicit
/// `SSL_CERT_FILE`, whatever `openssl-probe` located, then the well-known
/// bundles for macOS and the common Linux distros.
fn trust_bundle_candidates() -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    if let Some(f) = std::env::var_os("SSL_CERT_FILE") {
        paths.push(std::path::PathBuf::from(f));
    }
    if let Some(f) = openssl_probe::probe().cert_file {
        paths.push(f);
    }
    for p in [
        "/etc/ssl/cert.pem",                  // macOS, Alpine, OpenBSD
        "/etc/ssl/certs/ca-certificates.crt", // Debian/Ubuntu
        "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL/Fedora
        "/etc/pki/tls/cert.pem",              // RHEL variant
    ] {
        paths.push(std::path::PathBuf::from(p));
    }
    paths
}

/// Candidate directories of hashed certificates: those in `SSL_CERT_DIR`,
/// which openssl-probe sets to what it located when the user did not.
fn trust_dir_candidates() -> Vec<std::path::PathBuf> {
    std::env::var_os("SSL_CERT_DIR")
        .map(|dirs| std::env::split_paths(&dirs).collect())
        .unwrap_or_default()
}

/// Verifies `leaf` against an explicit trust `store`, using `chain` as the
/// untrusted intermediates for path building.
///
/// Split out from [`validate_trust`] so it can be unit-tested with a synthetic
/// root instead of the OS trust store. A build/verify error that is *not* a
/// certificate rejection degrades to [`TrustStatus::Unknown`].
fn validate_trust_with_store(
    store: &openssl::x509::store::X509Store,
    leaf: &X509,
    chain: &[X509],
) -> TrustStatus {
    match verify_path(store, leaf, chain) {
        (TrustStatus::Trusted, path) => match not_for_tls_servers(&path) {
            Some(reason) => TrustStatus::Untrusted { reason },
            None => TrustStatus::Trusted,
        },
        (status, _) => status,
    }
}

/// Why a trusted `path` (leaf first, anchor last) does not make a TLS server
/// trusted, if it does not: a certificate in it, other than the anchor, whose
/// extended key usage allows neither TLS servers nor any use (#271).
///
/// OpenSSL checks this only for a purpose, and its TLS server purpose also
/// applies end-entity rules to whichever certificate is verified, a CA's when
/// its own issuer is looked for, and refuses `anyExtendedKeyUsage`, which
/// Chrome and the leaf's misissuance check accept. Clients use their own copy
/// of the anchor.
fn not_for_tls_servers(path: &[X509]) -> Option<String> {
    let anchor = path.len().saturating_sub(1);
    path[..anchor].iter().find_map(|cert| {
        let uses = certext::usage(cert).ext_key_usage;
        let allowed = uses.is_empty()
            || uses
                .iter()
                .any(|use_| use_ == "serverAuth" || use_ == "anyExtendedKeyUsage");
        (!allowed).then(|| {
            format!(
                "unsuitable certificate purpose: '{}' is not for TLS servers",
                subject_display_name(cert)
            )
        })
    })
}

/// [`validate_trust_with_store`], with the path it found when the leaf is
/// trusted: the leaf first, the trust anchor last.
fn verify_path(
    store: &openssl::x509::store::X509Store,
    leaf: &X509,
    chain: &[X509],
) -> (TrustStatus, Vec<X509>) {
    use openssl::x509::X509StoreContext;

    // Untrusted intermediates: everything the server presented except the leaf.
    // Passing the leaf again is harmless, but skip it to keep the stack minimal.
    // It is skipped wherever it is, as a library caller may give only the
    // intermediates.
    let mut intermediates = match openssl::stack::Stack::<X509>::new() {
        Ok(s) => s,
        Err(_) => return (TrustStatus::Unknown, Vec::new()),
    };
    let leaf_der = leaf.to_der().ok();
    for cert in chain.iter().filter(|cert| cert.to_der().ok() != leaf_der) {
        let _ = intermediates.push(cert.to_owned());
    }

    let mut ctx = match X509StoreContext::new() {
        Ok(c) => c,
        Err(_) => return (TrustStatus::Unknown, Vec::new()),
    };

    // Read the verdict — and, on failure, the reason — inside the closure while
    // the store context is live (`error()` reflects the last `verify_cert`).
    let result = ctx.init(store, leaf, &intermediates, trust_verdict);

    // An internal error (not a verdict) degrades to Unknown — never Untrusted.
    result.unwrap_or((TrustStatus::Unknown, Vec::new()))
}

/// Runs `verify_cert` on an initialized context and reads its verdict: the
/// path when trusted, the reason otherwise.
fn trust_verdict(
    c: &mut openssl::x509::X509StoreContextRef,
) -> Result<(TrustStatus, Vec<X509>), openssl::error::ErrorStack> {
    match c.verify_cert() {
        Ok(true) => {
            let path = c.chain().into_iter().flatten().map(ToOwned::to_owned);
            Ok((TrustStatus::Trusted, path.collect()))
        }
        Ok(false) => Ok((
            TrustStatus::Untrusted {
                reason: c.error().error_string().to_string(),
            },
            Vec::new(),
        )),
        Err(e) => Err(e),
    }
}

/// Determines whether `cert` is valid for `hostname`.
///
/// Matching follows the usual TLS rules: the Subject Alternative Name (SAN)
/// DNS entries are checked first, and only if the certificate has no DNS SANs
/// does it fall back to the Subject Common Name. Wildcard names such as
/// `*.example.com` match exactly one label (`a.example.com` but not
/// `a.b.example.com` or the bare `example.com`). Matching is case-insensitive.
///
/// # Arguments
///
/// * `hostname` - The hostname that was connected to
/// * `cert` - The end-entity certificate presented by the server
///
/// # Returns
///
/// `true` if the certificate is valid for the hostname, `false` otherwise.
pub fn cert_matches_hostname(hostname: &str, cert: &X509) -> bool {
    // Certificates carry DNS names in ASCII A-label form; convert an IDN
    // input (e.g. "bücher.example") before comparing.
    let hostname = to_ascii_hostname(hostname.trim_end_matches('.')).to_ascii_lowercase();
    if hostname.is_empty() {
        return false;
    }

    // An IP-address target must be matched against iPAddress SANs (RFC 6125),
    // not DNS names. Compare the raw address bytes so that different textual
    // forms (e.g. compressed vs. expanded IPv6) still match.
    if let Ok(ip) = hostname.parse::<std::net::IpAddr>() {
        let want: Vec<u8> = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        let mut had_ip_san = false;
        if let Some(general_names) = cert.subject_alt_names() {
            for general_name in general_names {
                if let Some(actual) = general_name.ipaddress() {
                    had_ip_san = true;
                    if actual == want.as_slice() {
                        return true;
                    }
                }
            }
        }
        // Fall back to a textual Common Name match only when the certificate
        // carries no iPAddress SANs (common for self-signed/internal certs).
        if !had_ip_san {
            let cn = from_entries(cert.subject_name().entries_by_nid(Nid::COMMONNAME));
            if cn != "None" && cn.trim_end_matches('.').to_ascii_lowercase() == hostname {
                return true;
            }
        }
        return false;
    }

    // DNS-name target: prefer SAN DNS entries.
    let mut had_dns_san = false;
    if let Some(general_names) = cert.subject_alt_names() {
        for general_name in general_names {
            if let Some(dns) = general_name.dnsname() {
                had_dns_san = true;
                if matches_dns_name(dns, &hostname) {
                    return true;
                }
            }
        }
    }

    // Fall back to the Common Name only when there are no DNS SANs, mirroring
    // modern client behaviour (SANs, when present, are authoritative).
    if !had_dns_san {
        let cn = from_entries(cert.subject_name().entries_by_nid(Nid::COMMONNAME));
        if cn != "None" && matches_dns_name(&cn, &hostname) {
            return true;
        }
    }

    false
}

/// Strips the brackets that wrap an IPv6 literal host (`"[::1]"` -> `"::1"`).
///
/// Hostnames and IPv4 literals are returned unchanged. Brackets are only
/// removed when both the leading `[` and trailing `]` are present.
pub(crate) fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Converts an internationalized (IDN) hostname to its ASCII A-label
/// (punycode) form, e.g. `bücher.example` -> `xn--bcher-kva.example`.
///
/// Certificates carry SAN entries in A-label form, and DNS resolution likewise
/// expects ASCII, so user-supplied unicode hostnames are converted before
/// matching or resolving. Already-ASCII input is returned unchanged, and a
/// failed conversion falls back to the original string (which will then fail
/// resolution/matching with the user's own spelling in the message).
pub(crate) fn to_ascii_hostname(host: &str) -> String {
    if host.is_ascii() {
        return host.to_string();
    }
    idna::domain_to_ascii(host).unwrap_or_else(|_| host.to_string())
}

/// Matches a single certificate DNS name (which may be a wildcard) against a
/// lower-cased hostname.
fn matches_dns_name(pattern: &str, hostname: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();

    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Wildcard matches exactly one left-most label.
        if suffix.is_empty() {
            return false;
        }
        match hostname.split_once('.') {
            Some((label, rest)) => !label.is_empty() && rest == suffix,
            None => false,
        }
    } else {
        pattern == hostname
    }
}

/// Smallest RSA key, in bits, that is not reported as
/// [`SecurityWarning::WeakKey`]. A DSA key is reported whatever its size.
///
/// 2048 bits is the CA/Browser Forum Baseline Requirements minimum and NIST's
/// floor for keys in use (SP 800-131A); 1024-bit keys were disallowed in 2013.
pub const MIN_RSA_KEY_BITS: u32 = 2048;

/// Smallest elliptic-curve key, in bits, that is not reported as
/// [`SecurityWarning::WeakKey`].
///
/// 224 bits matches the 112-bit security floor of [`MIN_RSA_KEY_BITS`]; it
/// rules out the 160/192-bit curves, which no browser accepts.
pub const MIN_EC_KEY_BITS: u32 = 224;

/// Describes a certificate's public key when it is too small to be safe, e.g.
/// `"RSA 1024-bit key (minimum 2048)"`, or is DSA; `None` when it is fine.
///
/// A DSA key is weak whatever its size (#306): FIPS 186-5 no longer approves
/// DSA for signatures, and the USG's 2026 statement on post-quantum
/// cryptography lists it among the algorithms to replace first. Only RSA,
/// RSA-PSS and EC keys have a size to judge. Ed25519/Ed448 are fixed-strength
/// curves and anything else (including post-quantum signature keys) is not
/// assessed, so neither is ever reported as weak.
fn weak_key_reason(cert: &X509Ref) -> Option<String> {
    use openssl::pkey::Id;

    let key = cert.public_key().ok()?;
    let bits = key.bits();
    let (name, min) = match key.id() {
        Id::RSA | Id::RSA_PSS => ("RSA", MIN_RSA_KEY_BITS),
        Id::DSA => {
            return Some(format!(
                "DSA {bits}-bit key (DSA is no longer approved for signatures, FIPS 186-5)"
            ))
        }
        Id::EC => ("EC", MIN_EC_KEY_BITS),
        _ => return None,
    };
    (bits < min).then(|| format!("{name} {bits}-bit key (minimum {min})"))
}

/// NIST's status for a certificate's quantum-vulnerable public key (#307),
/// e.g. `"P-256 key, which NIST deprecates now and disallows for new
/// signatures after 2027-12-31"`; `None` for a key that is not
/// quantum-vulnerable, or not known to be (ML-DSA, SLH-DSA, an unreadable
/// key), and for one [`weak_key_reason`] reports, which NIST already
/// disallows.
///
/// The dates are those of NIST's Cryptographic Algorithm Transitions page
/// (updated 2026-12-30, superseding SP 800-131A and NIST IR 8547): elliptic
/// curves below 384 bits (P-224, P-256, Ed25519) are deprecated and disallowed
/// for new signatures after 2027-12-31; RSA of 2048 bits or more and the
/// larger curves (P-384, P-521, Ed448) are acceptable through 2028, then
/// deprecated, and planned to be disallowed after 2032-12-31. Verifying what
/// is already signed stays allowed as legacy use.
fn quantum_transition(cert: &X509Ref) -> Option<String> {
    use openssl::nid::Nid;
    use openssl::pkey::Id;

    if weak_key_reason(cert).is_some() {
        return None;
    }
    let key = cert.public_key().ok()?;
    let bits = key.bits();
    let name = match key.id() {
        Id::RSA | Id::RSA_PSS => format!("RSA {bits}-bit"),
        Id::EC => match key.ec_key().ok().and_then(|ec| ec.group().curve_name()) {
            Some(Nid::SECP224R1) => "P-224".to_string(),
            Some(Nid::X9_62_PRIME256V1) => "P-256".to_string(),
            Some(Nid::SECP384R1) => "P-384".to_string(),
            Some(Nid::SECP521R1) => "P-521".to_string(),
            _ => format!("EC {bits}-bit"),
        },
        Id::ED25519 => "Ed25519".to_string(),
        Id::ED448 => "Ed448".to_string(),
        _ => return None,
    };
    let small_curve = matches!(key.id(), Id::EC | Id::ED25519) && bits < 384;
    Some(if small_curve {
        format!(
            "{name} key, which NIST deprecates now and disallows for new signatures after \
             2027-12-31"
        )
    } else {
        format!(
            "{name} key, which NIST accepts through 2028-12-31, then deprecates, and plans to \
             disallow after 2032-12-31"
        )
    })
}

/// Names a public key algorithm for display, as
/// [`CertificateInfo::cert_key_algorithm`] and [`Chain::key_algorithm`]
/// report it: `"RSA"`, `"RSA-PSS"`, `"EC"`, `"DSA"`, `"DH"`, `"ED25519"`,
/// `"ED448"`, or `"Unknown"` for anything else.
fn key_algorithm_name(id: openssl::pkey::Id) -> String {
    use openssl::pkey::Id;

    match id {
        Id::RSA => "RSA",
        Id::RSA_PSS => "RSA-PSS",
        Id::EC => "EC",
        Id::DSA => "DSA",
        Id::DH => "DH",
        Id::ED25519 => "ED25519",
        Id::ED448 => "ED448",
        _ => "Unknown",
    }
    .to_string()
}

/// Describes one presented certificate for [`CertificateInfo::chain`],
/// including its public key, so a weak link can be found in the listing.
fn chain_entry(cert: &X509Ref) -> Chain {
    let (key_algorithm, key_bits) = match cert.public_key() {
        Ok(key) => (key_algorithm_name(key.id()), key.bits()),
        Err(_) => ("Unknown".to_string(), 0),
    };
    Chain {
        subject: from_entries(cert.subject_name().entries_by_nid(Nid::COMMONNAME)),
        valid_to: cert.not_after().to_string(),
        valid_from: cert.not_before().to_string(),
        valid_from_unix: asn1_time_to_unix(cert.not_before()),
        valid_to_unix: asn1_time_to_unix(cert.not_after()),
        issuer: from_entries(cert.issuer_name().entries_by_nid(Nid::COMMONNAME)),
        signature_algorithm: cert.signature_algorithm().object().to_string(),
        key_algorithm,
        key_bits,
        revocation_status: RevocationStatus::NotChecked,
        revocation_detail: None,
    }
}

/// Names a certificate in warning messages: its subject Common Name or, for
/// one without a CN (common among older CAs, named by O/OU only), its whole
/// subject DN in DER order, e.g. `C=US, O=VeriSign, Inc., OU=Class 3 Public
/// Primary Certification Authority`. `"Unknown"` when the subject is empty.
fn subject_display_name(cert: &X509Ref) -> String {
    let name = cert.subject_name();
    if let Some(cn) = name
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .and_then(|e| e.data().to_string().ok())
    {
        return cn;
    }
    let dn: Vec<String> = name
        .entries()
        .filter_map(|e| {
            let key = e.object().nid().short_name().ok()?;
            let value = e.data().to_string().ok()?;
            Some(format!("{key}={value}"))
        })
        .collect();
    if dn.is_empty() {
        "Unknown".to_string()
    } else {
        dn.join(", ")
    }
}

/// The presented intermediates: every certificate in `chain` except the leaf
/// `cert` and self-signed roots, each once, in the order presented.
///
/// These are what a client validates through. The leaf has checks of its
/// own, and a self-signed root the server sends is not what clients rely on:
/// they use their own copy of the trust anchor, so its signature, key and
/// expiry are not actionable. A certificate sent twice, a common
/// misconfiguration, is returned once so it is not reported twice.
fn presented_intermediates<'a>(cert: &X509Ref, chain: &'a [X509]) -> Vec<&'a X509> {
    // Compare DER as `Option`s so that if serialization fails, the matching
    // `None == None` still skips the leaf rather than analysing it again.
    let leaf_der = cert.to_der().ok();
    let mut seen: Vec<Vec<u8>> = Vec::new();
    chain
        .iter()
        .filter(|chain_cert| {
            let der = chain_cert.to_der().ok();
            if der == leaf_der || is_self_signed_certificate(chain_cert) {
                return false;
            }
            match der {
                Some(der) if seen.contains(&der) => false,
                Some(der) => {
                    seen.push(der);
                    true
                }
                None => true,
            }
        })
        .collect()
}

/// Checks if a signature algorithm is considered weak.
///
/// # Arguments
///
/// * `algorithm` - The signature algorithm OID string
///
/// # Returns
///
/// `true` if the algorithm is weak, `false` otherwise.
fn is_weak_algorithm(algorithm: &str) -> bool {
    // DSA with SHA-2 and SHA-3, by OID (OpenSSL names an algorithm by its OID
    // when it has no name for it). Compared whole: the arc goes on with
    // ECDSA and RSA with SHA-3 (…3.4.3.9 to …3.4.3.16).
    const DSA_OIDS: [&str; 8] = [
        "2.16.840.1.101.3.4.3.1", // dsa_with_SHA224
        "2.16.840.1.101.3.4.3.2", // dsa_with_SHA256
        "2.16.840.1.101.3.4.3.3", // dsa_with_SHA384
        "2.16.840.1.101.3.4.3.4", // dsa_with_SHA512
        "2.16.840.1.101.3.4.3.5", // dsa_with_SHA3-224
        "2.16.840.1.101.3.4.3.6", // dsa_with_SHA3-256
        "2.16.840.1.101.3.4.3.7", // dsa_with_SHA3-384
        "2.16.840.1.101.3.4.3.8", // dsa_with_SHA3-512
    ];
    // Check for SHA1 and MD5 based algorithms
    algorithm.contains("sha1") || algorithm.contains("SHA1") ||
    algorithm.contains("md5") || algorithm.contains("MD5") ||
    algorithm.contains("1.2.840.113549.1.1.5") ||  // sha1WithRSAEncryption
    algorithm.contains("1.2.840.113549.1.1.4") ||  // md5WithRSAEncryption
    algorithm.contains("1.2.840.10040.4.3") || // dsaWithSHA1
    // DSA with any digest (#306): FIPS 186-5 no longer approves DSA for
    // signatures. OpenSSL's names start with it (`dsa_with_SHA256`,
    // `dsaWithSHA1`), unlike `ecdsa-with-SHA256`.
    algorithm.to_ascii_lowercase().starts_with("dsa") ||
    DSA_OIDS.contains(&algorithm)
}

/// Checks whether a cipher suite name denotes a weak cipher.
///
/// Flags RC4, (3)DES, NULL, EXPORT, MD5, and anonymous (ADH/AECDH) suites.
fn is_weak_cipher(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    n.contains("RC4")
        || n.contains("DES") // matches both DES and 3DES ("DES-CBC3-...")
        || n.contains("NULL")
        || n.contains("MD5")
        || n.contains("EXP") // EXPORT-grade
        || n.contains("ADH")
        || n.contains("AECDH")
        || n.contains("ANON")
}

/// Returns true if the scan shows support for an obsolete protocol that should
/// cap the grade (SSLv3 or TLS 1.0).
fn scan_supports_obsolete_protocol(scan: &probe::TlsScan) -> bool {
    use probe::ProtoVersion;
    scan.protocols
        .iter()
        .any(|p| p.supported && matches!(p.version, ProtoVersion::Ssl3 | ProtoVersion::Tls1_0))
}

/// Returns true if the scan shows the server accepting any weak cipher.
fn scan_accepts_weak_cipher(scan: &probe::TlsScan) -> bool {
    scan.protocols
        .iter()
        .any(|p| p.supported && p.ciphers.iter().any(|c| is_weak_cipher(c)))
}

/// Returns true if the scan shows the server accepting any weak key exchange.
fn scan_accepts_weak_key_exchange(scan: &probe::TlsScan) -> bool {
    scan.accepted_key_exchanges()
        .any(|k| k.weakness().is_some())
}

/// What a scan says about a classical connection's way to post-quantum key
/// exchange: [`kex::BROWSER_PQ_GROUP`] accepted but not chosen (a preference
/// to change), or only groups browsers do not offer (a group to enable).
/// `None` when the scan found no post-quantum group.
fn scanned_pq_hint(scan: &probe::TlsScan) -> Option<String> {
    if scan.browser_pq_group_supported() == Some(true) {
        return Some(format!(
            "the server also accepts {} but prefers the classical group",
            kex::BROWSER_PQ_GROUP
        ));
    }
    let mut accepted_pq: Vec<&str> = Vec::new();
    for group in scan
        .accepted_key_exchanges()
        .filter(|k| k.is_post_quantum())
        .filter_map(|k| k.group.as_deref())
    {
        if !accepted_pq.contains(&group) {
            accepted_pq.push(group);
        }
    }
    // An unnamed post-quantum group cannot be named in the hint.
    (!accepted_pq.is_empty()).then(|| {
        format!(
            "the server also accepts {}, which browsers do not offer",
            accepted_pq.join(", ")
        )
    })
}

/// Derives security warnings from the connection that was actually
/// negotiated: an obsolete (SSLv2/SSLv3) or deprecated (TLS 1.0/1.1) protocol
/// version, a weak cipher suite ([`is_weak_cipher`]), or a weak key exchange
/// ([`kex::KeyExchange::weakness`]).
///
/// Runs on every check, unlike [`analyze_scan`], which reports what the server
/// *supports* and needs `--scan`. Without it, a host reachable only through
/// the legacy-protocol retry was graded D but had no finding, so its status
/// read Healthy (#217). The grade is unaffected: `build_grading_input` already
/// caps on the negotiated protocol and cipher and does not read these
/// warnings.
fn analyze_negotiated(cipher: &Cipher) -> Vec<SecurityWarning> {
    let mut warnings = Vec::new();
    match cipher.version.as_str() {
        "SSLv2" | "SSLv3" => warnings.push(SecurityWarning::WeakProtocol(format!(
            "Connection negotiated obsolete protocol {} (known to be insecure)",
            cipher.version
        ))),
        "TLSv1" | "TLSv1.1" => warnings.push(SecurityWarning::WeakProtocol(format!(
            "Connection negotiated deprecated protocol {}",
            cipher.version
        ))),
        _ => {}
    }
    if is_weak_cipher(&cipher.name) {
        warnings.push(SecurityWarning::WeakCipher(format!(
            "Connection negotiated weak cipher {}",
            cipher.name
        )));
    }
    if let Some(reason) = cipher.key_exchange.as_ref().and_then(|k| k.weakness()) {
        warnings.push(SecurityWarning::WeakKeyExchange(format!(
            "Connection negotiated a weak key exchange: {reason}"
        )));
    }
    if cipher
        .key_exchange
        .as_ref()
        .is_some_and(|k| k.method == kex::KexMethod::Rsa)
    {
        warnings.push(SecurityWarning::RsaKeyExchange(
            "Connection negotiated RSA key exchange: no forward secrecy, and \
             RSAES-PKCS1-v1_5 key transport, which NIST disallows"
                .to_string(),
        ));
    }
    warnings
}

/// Derives security warnings from protocol/cipher enumeration results.
///
/// Produces a [`SecurityWarning::WeakProtocol`] for each supported obsolete
/// (SSLv3) or deprecated (TLS 1.0 / TLS 1.1) protocol version, a single
/// [`SecurityWarning::WeakCipher`] per distinct weak cipher the server accepts,
/// and a single [`SecurityWarning::WeakKeyExchange`] per distinct weak key
/// exchange it accepts ([`kex::KeyExchange::weakness`]).
///
/// # Arguments
///
/// * `scan` - The protocol/cipher enumeration result
///
/// # Returns
///
/// A vector of `SecurityWarning` items describing weaknesses found.
pub fn analyze_scan(scan: &probe::TlsScan) -> Vec<SecurityWarning> {
    let mut warnings = Vec::new();

    for proto in scan.protocols.iter().filter(|p| p.supported) {
        match proto.version {
            probe::ProtoVersion::Ssl3 => warnings.push(SecurityWarning::WeakProtocol(format!(
                "Server supports obsolete protocol {} (known to be insecure)",
                proto.version
            ))),
            probe::ProtoVersion::Tls1_0 | probe::ProtoVersion::Tls1_1 => {
                warnings.push(SecurityWarning::WeakProtocol(format!(
                    "Server supports deprecated protocol {}",
                    proto.version
                )))
            }
            _ => {}
        }
    }

    // Collect distinct weak ciphers across all supported versions to avoid
    // emitting the same cipher once per protocol.
    let mut weak_ciphers: Vec<String> = Vec::new();
    for proto in scan.protocols.iter().filter(|p| p.supported) {
        for cipher in &proto.ciphers {
            if is_weak_cipher(cipher) && !weak_ciphers.contains(cipher) {
                weak_ciphers.push(cipher.clone());
            }
        }
    }
    for cipher in weak_ciphers {
        warnings.push(SecurityWarning::WeakCipher(format!(
            "Server accepts weak cipher {}",
            cipher
        )));
    }

    // The same weak group can be accepted at TLS 1.2 and 1.3: report it once.
    let mut weak_kex: Vec<String> = Vec::new();
    for kex in scan.accepted_key_exchanges() {
        let Some(reason) = kex.weakness() else {
            continue;
        };
        let message = match &kex.group {
            Some(group) => format!("Server accepts weak key exchange group {group}: {reason}"),
            None => format!("Server accepts a weak key exchange: {reason}"),
        };
        if !weak_kex.contains(&message) {
            weak_kex.push(message);
        }
    }
    warnings.extend(weak_kex.into_iter().map(SecurityWarning::WeakKeyExchange));

    // Once, whatever the versions: what to change is the same.
    if scan.accepts_rsa_key_exchange() {
        warnings.push(SecurityWarning::RsaKeyExchange(
            "Server accepts RSA key exchange: no forward secrecy for the clients that use \
             it, and RSAES-PKCS1-v1_5 key transport, which NIST disallows"
                .to_string(),
        ));
    }

    warnings
}

/// Builds the grading input from a connection's cipher and certificate info,
/// plus optional protocol/cipher scan results.
///
/// Trust-related flags are derived from the certificate's accumulated security
/// warnings; scan-derived flags (obsolete protocol / weak cipher) are taken
/// from `scan` when present. Centralising this lets both the initial grade in
/// [`TLS::from`] and the recomputed grade in [`TLS::apply_scan`] stay in sync.
fn build_grading_input(
    cipher: &Cipher,
    certificate: &CertificateInfo,
    scan: Option<&probe::TlsScan>,
) -> grading::GradingInput {
    let has = |pred: fn(&SecurityWarning) -> bool| certificate.security_warnings.iter().any(pred);
    grading::GradingInput {
        protocol_version: cipher.version.clone(),
        cipher_name: cipher.name.clone(),
        cipher_bits: cipher.bits,
        key_exchange: cipher.key_exchange.clone(),
        cert_key_bits: certificate.cert_key_bits,
        cert_key_algorithm: certificate.cert_key_algorithm.clone(),
        is_expired: certificate.is_expired,
        is_self_signed: certificate.is_self_signed,
        has_incomplete_chain: has(|w| matches!(w, SecurityWarning::IncompleteChain(_))),
        has_weak_signature: has(|w| matches!(w, SecurityWarning::WeakSignatureAlgorithm(_))),
        has_weak_key: has(|w| matches!(w, SecurityWarning::WeakKey(_))),
        has_hostname_mismatch: has(|w| matches!(w, SecurityWarning::HostnameMismatch(_))),
        has_invalid_chain_signature: has(|w| {
            matches!(w, SecurityWarning::InvalidChainSignature(_))
        }),
        supports_obsolete_protocol: scan.map(scan_supports_obsolete_protocol).unwrap_or(false),
        // Penalise a weak cipher even without `--scan`: the negotiated cipher
        // name alone (e.g. RC4/3DES/NULL) is enough to cap the grade. The scan,
        // when present, additionally surfaces weak ciphers the server merely
        // *accepts* beyond the one negotiated here.
        accepts_weak_cipher: is_weak_cipher(&cipher.name)
            || scan.map(scan_accepts_weak_cipher).unwrap_or(false),
        // A weak *negotiated* key exchange caps the grade through
        // `key_exchange`; this adds the ones the server merely accepts.
        accepts_weak_key_exchange: scan.map(scan_accepts_weak_key_exchange).unwrap_or(false),
        is_revoked: std::iter::once(&certificate.revocation_status)
            .chain(
                certificate
                    .chain
                    .iter()
                    .flatten()
                    .map(|c| &c.revocation_status),
            )
            .any(|status| matches!(status, RevocationStatus::Revoked(_))),
        is_untrusted: matches!(certificate.trust, TrustStatus::Untrusted { .. }),
        trust_unknown: matches!(certificate.trust, TrustStatus::Unknown),
    }
}

/// Check OCSP status
/// This function checks the OCSP status of a given certificate against a chain of certificates.
/// It returns a RevocationStatus indicating whether the certificate is good, revoked, or unknown.
/// It uses the OCSP responder URLs from the certificate to perform the check.
/// If the issuer certificate is not found in the chain, it returns Unknown.
/// If the OCSP responder is unavailable or the response is not successful, it returns Unknown.
/// If the OCSP response indicates that the certificate is revoked, it returns Revoked with the reason.
/// If the OCSP response indicates that the certificate is good, it returns Good.
/// If the OCSP response is not valid, it returns Unknown.
/// Only responders at public addresses are queried: see [`check_revocation_from_pem`] for others.
#[instrument(skip(cert, chain))]
pub fn check_ocsp_status(cert: &X509, chain: &[X509]) -> Result<RevocationStatus, TLSError> {
    let limits = RevocationLimits::new(Reach::Public);
    Ok(ocsp_revocation(cert, chain, &limits).unwrap_or(RevocationStatus::Unknown))
}

/// Combined revocation checking function that tries both OCSP and CRL, at
/// public addresses only: see [`check_revocation_from_pem`] for others.
#[instrument(skip(cert, chain))]
pub fn check_revocation_status(cert: &X509, chain: &[X509]) -> Result<RevocationStatus, TLSError> {
    Ok(revocation_status_with_detail(cert, chain, Reach::Public).0)
}

/// Looks `cert` up in the CRLs it names, at public addresses only: see
/// [`check_revocation_from_pem`] for others.
#[instrument(skip(cert, chain))]
pub fn check_crl_status(cert: &X509, chain: &[X509]) -> Result<RevocationStatus, TLSError> {
    let limits = RevocationLimits::new(Reach::Public);
    Ok(crl_revocation(cert, chain, &limits).unwrap_or(RevocationStatus::Unknown))
}

/// Checks revocation for a chain given as PEM, leaf first — the form
/// [`CertificateInfo::pem`] keeps — without opening a new TLS connection.
///
/// This is how a result inspected without `check_revocation` can be checked
/// later (the dashboard does it on demand). Returns the status and, when it
/// is `Unknown`, why — as stored in [`CertificateInfo::revocation_detail`].
///
/// `reach` limits the addresses that the OCSP and CRL URLs in the certificate
/// may lead to. For a certificate a host presented, use
/// [`TLS::revocation_reach`].
pub fn check_revocation_from_pem(pem: &str, reach: Reach) -> (RevocationStatus, Option<String>) {
    match X509::stack_from_pem(pem.as_bytes()) {
        Ok(chain) if !chain.is_empty() => revocation_status_with_detail(&chain[0], &chain, reach),
        _ => (
            RevocationStatus::Unknown,
            Some("no certificate chain was kept for this result".to_string()),
        ),
    }
}

/// Checks revocation for every certificate of a chain given as PEM, leaf
/// first, as [`check_revocation_from_pem`] does for the leaf alone (#270).
///
/// Returns a status per certificate, in the same order, each with why it is
/// `Unknown`. The intermediates checked are those in the path that trust
/// validation built, when the leaf is trusted, since clients that trust it
/// need no other; otherwise, from the leaf up, the issuer that the revocation
/// checks take for each, one per level. The others are `NotChecked`, as are a
/// self-signed root, since clients use their own copy of a trust anchor, and
/// another copy of the leaf. The intermediates are checked one at a time, from
/// the leaf up, with no request starting more than 20 seconds after the first
/// is checked, and at most [`MAX_INTERMEDIATES_CHECKED`] of them: alongside
/// the leaf when its chain is trusted, after it otherwise.
/// [`TLS::apply_chain_revocation`] records the result.
pub fn check_chain_revocation_from_pem(
    pem: &str,
    reach: Reach,
) -> Vec<(RevocationStatus, Option<String>)> {
    match X509::stack_from_pem(pem.as_bytes()) {
        Ok(chain) if !chain.is_empty() => chain_revocation(system_trust_store(), &chain, reach),
        _ => vec![(
            RevocationStatus::Unknown,
            Some("no certificate chain was kept for this result".to_string()),
        )],
    }
}

/// How many intermediates [`check_chain_revocation_from_pem`] checks at most.
/// Real chains have one to three.
pub const MAX_INTERMEDIATES_CHECKED: usize = 8;

fn chain_revocation(
    store: Option<&openssl::x509::store::X509Store>,
    chain: &[X509],
    reach: Reach,
) -> Vec<(RevocationStatus, Option<String>)> {
    let ders: Vec<Option<Vec<u8>>> = chain.iter().map(|cert| cert.to_der().ok()).collect();
    // The certificates a client may rely on, from the leaf up, each with its
    // issuer when the trusted path names it: those of the trusted path, found
    // through any certificate placed in front of an issuer, or else those the
    // revocation checks themselves take as issuers. Not a certificate the
    // server sent beyond the trust anchor, such as a cross-signed copy of the
    // root, nor a copy of an issuer that a client could use instead.
    let search = store.map(|store| trusted_path(store, &chain[0], chain));
    let trusted = matches!(search, Some(PathSearch::Found(_)));
    let mut cut = false;
    let in_order: Vec<(usize, Option<X509>)> = match &search {
        Some(PathSearch::Found(path)) => (1..path.len())
            .filter_map(|k| {
                let der = path[k].to_der().ok();
                let i = (1..chain.len()).find(|&i| ders[i].is_some() && ders[i] == der)?;
                Some((i, path.get(k + 1).cloned()))
            })
            .collect(),
        _ => {
            let (walk, walk_cut) = issuer_walk(chain);
            cut = walk_cut;
            walk.into_iter().map(|i| (i, None)).collect()
        }
    };
    let leaf_anchor = anchor_after(search.as_ref(), &chain[0], chain);
    let to_check: Vec<(usize, Option<X509>)> = in_order
        .into_iter()
        .filter(|&(i, _)| ders[i] != ders[0] && !is_self_signed_certificate(&chain[i]))
        .collect();
    let checked = to_check.len().min(MAX_INTERMEDIATES_CHECKED);

    // One at a time, in that order, and none asking after `INTERMEDIATES_TIME`:
    // with a chain that is not trusted, whoever sent it chose every URL, and
    // its CRLs share one allowance with the other such hosts' (see
    // `memory::Downloads`), which one host must not take up.
    let check_intermediates = || {
        let by = Instant::now() + INTERMEDIATES_TIME;
        to_check[..checked]
            .iter()
            .map(|(i, issuer)| {
                if Instant::now() >= by {
                    let reason = "not checked: no time was left after the other intermediates";
                    return (RevocationStatus::Unknown, Some(reason.to_string()));
                }
                let cert = &chain[*i];
                let anchor = match issuer {
                    Some(issuer) => {
                        let issuer = issuer.clone();
                        Anchor::known(cert, chain, Ok(RevocationAnchor { issuer, trusted }))
                    }
                    None => Anchor::with_store(store, cert, chain),
                };
                intermediate_revocation(&anchor, &RevocationLimits::new(reach).ending_by(by))
            })
            .collect::<Vec<_>>()
    };
    let leaf = || {
        let anchor = Anchor::known(&chain[0], chain, leaf_anchor.clone());
        leaf_revocation(&anchor, &RevocationLimits::new(reach))
    };
    let (leaf, intermediates) = if trusted && checked > 0 {
        // Those of a trusted chain are a trusted CA's, alongside the leaf's.
        std::thread::scope(|scope| {
            let running = std::thread::Builder::new()
                .name("intermediates".to_string())
                .spawn_scoped(scope, check_intermediates);
            let leaf = leaf();
            let intermediates = match running {
                Ok(thread) => thread.join().unwrap_or_else(|_| {
                    let reason = "internal error while checking".to_string();
                    vec![(RevocationStatus::Unknown, Some(reason)); checked]
                }),
                // The system has no thread to spare: after the leaf, then.
                Err(_) => check_intermediates(),
            };
            (leaf, intermediates)
        })
    } else {
        (leaf(), check_intermediates())
    };

    let past = || {
        let reason = format!(
            "not checked: the chain has more than {MAX_INTERMEDIATES_CHECKED} intermediates"
        );
        (RevocationStatus::Unknown, Some(reason))
    };
    std::iter::once(leaf)
        .chain((1..chain.len()).map(|i| {
            let slot = to_check
                .iter()
                .position(|&(j, _)| ders[i].is_some() && ders[j] == ders[i]);
            match slot {
                Some(slot) => intermediates.get(slot).cloned().unwrap_or_else(past),
                // Beyond a walk cut short, the path is not known.
                None if cut && ders[i] != ders[0] && !is_self_signed_certificate(&chain[i]) => {
                    past()
                }
                None => (RevocationStatus::NotChecked, None),
            }
        }))
        .collect()
}

/// How long after the first intermediate's check the last may start: as long
/// as one certificate's OCSP or CRL requests may.
const INTERMEDIATES_TIME: Duration = Duration::from_secs(20);

/// The revocation status of an intermediate: from its CRL first, unlike a
/// leaf's, because that is downloaded once for every host whose chain has the
/// intermediate (see [`CrlCache`]), where OCSP would be asked again for each.
/// CAs must publish CRLs for the CAs they issue, and those are small.
fn intermediate_revocation(
    anchor: &Anchor,
    limits: &RevocationLimits,
) -> (RevocationStatus, Option<String>) {
    match crl_revocation_for(anchor, limits) {
        Ok(status) => (status, None),
        Err(crl) => match ocsp_revocation_for(anchor, limits) {
            Ok(status) => (status, None),
            Err(ocsp) => (
                RevocationStatus::Unknown,
                Some(format!("CRL: {crl}; OCSP: {ocsp}")),
            ),
        },
    }
}

/// OCSP first (typically more up to date), then CRL when OCSP is
/// inconclusive. Returns the status and, when it is `Unknown`, why both
/// mechanisms failed — e.g. `OCSP: http://ocsp.example: request failed: …;
/// CRL: certificate lists no CRL distribution point`.
fn revocation_status_with_detail(
    cert: &X509,
    chain: &[X509],
    reach: Reach,
) -> (RevocationStatus, Option<String>) {
    leaf_revocation(&Anchor::new(cert, chain), &RevocationLimits::new(reach))
}

/// [`revocation_status_with_detail`] of `anchor.cert`, with its issuer from
/// `anchor`: OCSP first, made for the certificate, then the CRL.
fn leaf_revocation(
    anchor: &Anchor,
    limits: &RevocationLimits,
) -> (RevocationStatus, Option<String>) {
    match ocsp_revocation_for(anchor, limits) {
        Ok(status) => (status, None),
        Err(ocsp) => match crl_revocation_for(anchor, limits) {
            Ok(status) => (status, None),
            Err(crl) => (
                RevocationStatus::Unknown,
                Some(format!("OCSP: {ocsp}; CRL: {crl}")),
            ),
        },
    }
}

/// Where checking one certificate's revocation may lead, and what it may cost,
/// for OCSP and for CRLs each: responders that do not answer must not use up
/// the time for the CRL.
///
/// The URLs to query come from the certificate, so without these limits a
/// server could hold up the whole run with a certificate that lists many, or
/// one that answers slowly (#264, #266).
struct RevocationLimits {
    reach: Reach,
    /// Time for one request (see [`fetch::fetch`] for large CRLs).
    request: Duration,
    /// URLs queried at most. Certificates list one or two.
    urls: usize,
    /// How long after the first request the last one may start. A request is
    /// not cut short here: a CRL download is shared, and must not fail for
    /// every other certificate that needs it because this one is running late.
    /// Nor does it count, once, if a request fails for lack of memory, which
    /// is not the certificate's doing.
    time: Duration,
    /// A time after which no request starts either, shared by certificates
    /// checked one after another, such as the intermediates of a chain.
    by: Option<Instant>,
}

impl RevocationLimits {
    fn new(reach: Reach) -> Self {
        RevocationLimits {
            reach,
            request: Duration::from_secs(10),
            urls: 4,
            time: Duration::from_secs(20),
            by: None,
        }
    }

    /// The same limits, with no request starting after `by` either.
    fn ending_by(self, by: Instant) -> Self {
        RevocationLimits {
            by: Some(by),
            ..self
        }
    }

    /// Asks each of `urls` in turn until one gives a definitive status. `Err`
    /// is why none did, with each failure prefixed by its URL.
    fn first_answer(
        &self,
        urls: &[String],
        mut query: impl FnMut(&str) -> Result<RevocationStatus, String>,
    ) -> Result<RevocationStatus, String> {
        let is_http = |url: &str| {
            reqwest::Url::parse(url).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
        };
        let mut deadline = Instant::now() + self.time;
        if let Some(by) = self.by {
            deadline = deadline.min(by);
        }
        let mut lacked_memory = false;
        let mut failures = Vec::new();
        let mut queried = 0;
        for (index, url) in urls.iter().enumerate() {
            // Private CAs often list an LDAP URL first: it costs nothing.
            if !is_http(url) {
                failures.push(format!("{url}: not an HTTP URL"));
                continue;
            }
            let left = urls.len() - index;
            if queried == self.urls {
                failures.push(format!("{left} more not tried (limit: {})", self.urls));
                break;
            }
            if Instant::now() >= deadline {
                failures.push(format!("{left} more not tried (out of time)"));
                break;
            }
            queried += 1;
            let start = Instant::now();
            match query(url) {
                Ok(status) => return Ok(status),
                Err(reason) => {
                    if reason == CRL_MEMORY_BUSY && !lacked_memory {
                        lacked_memory = true;
                        deadline += start.elapsed();
                    }
                    failures.push(format!("{url}: {reason}"));
                }
            }
        }
        Err(failures.join("; "))
    }
}

/// The certificate in `chain` that issued `cert`, for revocation checking:
/// [`find_issuer_cert`]'s match when its key verifies `cert`'s signature,
/// else another certificate with the issuer's name whose key does.
///
/// The issuer is the only trust anchor for an OCSP response or a CRL, and it
/// comes from the presented chain, so a match by name or key identifier
/// alone (both are just fields) would let a chain carrying a forged issuer
/// vouch for a revoked certificate through a response or CRL signed with the
/// forger's key. Nor is a matching signature enough: the key must not be one
/// that can be made to match it, and the issuer must be a CA
/// ([`unfit_issuer`]); one valid now is preferred. Used when trust validation
/// found no path to take the issuer from ([`revocation_anchor_with`]).
fn revocation_issuer<'a>(cert: &X509, chain: &'a [X509]) -> Result<&'a X509, String> {
    let signed_cert = |candidate: &X509| {
        candidate
            .public_key()
            .is_ok_and(|key| matches!(cert.verify(&key), Ok(true)))
    };
    let matched = find_issuer_cert(cert, chain)
        .ok_or_else(|| "issuer certificate is not in the presented chain".to_string())?;
    // Cross-signed CAs share a name: another candidate may be the signer.
    let same_name = chain.iter().filter(|candidate| {
        cert.issuer_name()
            .try_cmp(candidate.subject_name())
            .is_ok_and(|ordering| ordering == std::cmp::Ordering::Equal)
    });
    let mut refused = None;
    let mut fit = None;
    for candidate in std::iter::once(matched).chain(same_name) {
        if !signed_cert(candidate) {
            continue;
        }
        match unfit_issuer(candidate) {
            // A server may still send an expired copy of a CA certificate
            // that was issued again for the same key: prefer one valid now.
            None if is_valid_now(candidate) => return Ok(candidate),
            None => fit = fit.or(Some(candidate)),
            Some(reason) => refused = refused.or(Some(reason)),
        }
    }
    if let Some(candidate) = fit {
        return Ok(candidate);
    }
    Err(match refused {
        Some(reason) => format!("the issuer in the presented chain {reason}"),
        None => "the issuer in the presented chain did not sign this certificate".to_string(),
    })
}

/// Why `candidate`, whose key verifies a certificate, still cannot be trusted
/// to sign what is said about its revocation. Its validity period is no
/// reason: a forger sets it at will, and a real issuer may be sent expired.
fn unfit_issuer(candidate: &X509) -> Option<&'static str> {
    // A signature does not bind an ECDSA key on a curve given by its
    // parameters, rather than by name: whoever holds the key of a certificate
    // can make up such a key that verifies the signature on it (#274). RFC
    // 5480 does not allow them in certificates.
    let Ok(key) = candidate.public_key() else {
        return Some("has a key that cannot be read");
    };
    if key.id() == openssl::pkey::Id::EC {
        match key.ec_key() {
            Ok(key) if key.group().curve_name().is_some() => {}
            Ok(_) => return Some("has a key on a curve of its own"),
            Err(_) => return Some("has a key that cannot be read"),
        }
    }
    // SAFETY: the certificate is alive for the call, which reads it and
    // caches its extensions, as every OpenSSL function that inspects them does.
    if unsafe { X509_check_ca(candidate.as_ptr()) } == 0 {
        return Some("is not a CA");
    }
    None
}

fn is_valid_now(cert: &X509) -> bool {
    Asn1Time::days_from_now(0).is_ok_and(|now| cert.not_before() <= now && cert.not_after() >= now)
}

extern "C" {
    /// Whether OpenSSL takes a certificate for a CA when building a path:
    /// nonzero for a CA. Part of libcrypto, but not bound by `openssl-sys`.
    fn X509_check_ca(cert: *mut openssl_sys::X509) -> std::os::raw::c_int;
}

/// The certificate whose key must have signed what OCSP responders and CRLs say
/// about a certificate's revocation.
#[derive(Clone)]
struct RevocationAnchor {
    issuer: X509,
    /// Whether the certificate is from a CA the system trusts, or there is no
    /// telling: the CRL download limits are set by it.
    trusted: bool,
}

/// The issuer a certificate's OCSP responses and CRLs must be signed by
/// ([`revocation_anchor_with`] its `store`), worked out when one of them first
/// needs it and kept for the other, or given when a trusted path already names
/// it (#270).
struct Anchor<'a> {
    store: Option<&'a openssl::x509::store::X509Store>,
    cert: &'a X509,
    chain: &'a [X509],
    found: std::cell::OnceCell<Result<RevocationAnchor, String>>,
}

impl<'a> Anchor<'a> {
    /// The anchor of `cert` in the system trust store.
    fn new(cert: &'a X509, chain: &'a [X509]) -> Self {
        Anchor::with_store(system_trust_store(), cert, chain)
    }

    fn with_store(
        store: Option<&'a openssl::x509::store::X509Store>,
        cert: &'a X509,
        chain: &'a [X509],
    ) -> Self {
        Anchor {
            store,
            cert,
            chain,
            found: std::cell::OnceCell::new(),
        }
    }

    fn known(cert: &'a X509, chain: &'a [X509], anchor: Result<RevocationAnchor, String>) -> Self {
        Anchor {
            store: None,
            cert,
            chain,
            found: anchor.into(),
        }
    }

    fn get(&self) -> Result<&RevocationAnchor, String> {
        let found = self
            .found
            .get_or_init(|| revocation_anchor_with(self.store, self.cert, self.chain));
        found.as_ref().map_err(String::clone)
    }
}

/// What [`trusted_path`] found.
enum PathSearch {
    /// A trusted path: the certificate first, the trust anchor last.
    Found(Vec<X509>),
    /// No trusted path through the presented certificates.
    NotFound,
    /// The search ran out before trying every path: the chain holds more
    /// certificates that may be in its path, or a longer path, than a CA
    /// sends.
    GaveUp,
}

/// Paths [`trusted_path`] validates at most, after the presented chain.
const MAX_PATHS_TRIED: usize = 16;
/// Signatures [`trusted_path`] checks at most to find them.
const MAX_SIGNATURES_CHECKED: usize = 64;
/// Presented certificates in a path [`trusted_path`] tries, at most.
const MAX_PATH_LENGTH: usize = 8;

/// The path in which trust validation finds `cert` trusted: built from the
/// presented chain or, failing that, through the presented certificates one
/// link at a time (#274).
///
/// OpenSSL takes the first presented certificate that may have issued another
/// and does not try the next one when the path through it fails, so a
/// certificate placed in front of a real issuer, at any level, would keep the
/// certificate from being trusted and leave its issuer to the presented chain.
/// The search follows only links where the name matches and the key verifies
/// the signature, and validates each path with only its own certificates, so
/// that OpenSSL has no choice to make. It tries every path of one length
/// before any longer one, so that a certificate whose key signed many others
/// cannot use the search up before a real issuer beside it is tried, and it
/// ends a path at a self-signed certificate, as OpenSSL does.
fn trusted_path(
    store: &openssl::x509::store::X509Store,
    cert: &X509,
    chain: &[X509],
) -> PathSearch {
    #[cfg(test)]
    tests::SEARCHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(cert.to_der().unwrap_or_default());
    if let (TrustStatus::Trusted, path) = verify_path(store, cert, chain) {
        return PathSearch::Found(path);
    }
    let ders: Vec<Option<Vec<u8>>> = chain.iter().map(|c| c.to_der().ok()).collect();
    let cert_der = cert.to_der().ok();
    let mut paths = MAX_PATHS_TRIED;
    let mut signatures = MAX_SIGNATURES_CHECKED;
    // The presented certificates above `cert` in each path, by index.
    let mut waiting: std::collections::VecDeque<Vec<usize>> = [Vec::new()].into();
    while let Some(path) = waiting.pop_front() {
        let last = path.last().map_or(cert, |&i| &chain[i]);
        if !path.is_empty() && is_self_signed_certificate(last) {
            continue;
        }
        let Some(issuers) = issuers_among(last, &cert_der, chain, &ders, &mut signatures) else {
            return PathSearch::GaveUp;
        };
        for i in issuers {
            // A certificate that is already in the path would make a loop.
            if path.iter().any(|&j| ders[j] == ders[i]) {
                continue;
            }
            if paths == 0 || path.len() == MAX_PATH_LENGTH {
                return PathSearch::GaveUp;
            }
            paths -= 1;
            let longer: Vec<usize> = path.iter().copied().chain([i]).collect();
            let certs: Vec<X509> = longer.iter().map(|&j| chain[j].clone()).collect();
            if let (TrustStatus::Trusted, found) = verify_path(store, cert, &certs) {
                return PathSearch::Found(found);
            }
            waiting.push_back(longer);
        }
    }
    PathSearch::NotFound
}

/// The certificates of `chain`, other than the one encoded as `skip` and one
/// per encoding (`ders`), whose name is `subject`'s issuer and whose key
/// verifies its signature; `None` when that takes more signature checks than
/// are left in `signatures`.
fn issuers_among(
    subject: &X509,
    skip: &Option<Vec<u8>>,
    chain: &[X509],
    ders: &[Option<Vec<u8>>],
    signatures: &mut usize,
) -> Option<Vec<usize>> {
    let mut issuers: Vec<usize> = Vec::new();
    for (i, candidate) in chain.iter().enumerate() {
        let named = subject
            .issuer_name()
            .try_cmp(candidate.subject_name())
            .is_ok_and(|order| order.is_eq());
        let seen = issuers.iter().any(|&j| ders[j] == ders[i]);
        if !named || seen || ders[i].is_none() || ders[i] == *skip {
            continue;
        }
        *signatures = signatures.checked_sub(1)?;
        let key = candidate.public_key();
        if key.is_ok_and(|key| matches!(subject.verify(&key), Ok(true))) {
            issuers.push(i);
        }
    }
    Some(issuers)
}

/// The presented certificates from `chain[0]` up, each the issuer that
/// [`revocation_issuer`] takes for the one before: the path the revocation
/// checks of a chain that is not trusted follow, one certificate per level,
/// so that a copy of an issuer that a client could use instead is not checked
/// as well. It ends at a self-signed certificate, at one without such an
/// issuer, or once it is longer than [`MAX_INTERMEDIATES_CHECKED`], since
/// each level checks every candidate's signature; `true` with it when it was
/// cut short there.
fn issuer_walk(chain: &[X509]) -> (Vec<usize>, bool) {
    let ders: Vec<Option<Vec<u8>>> = chain.iter().map(|c| c.to_der().ok()).collect();
    let mut walk: Vec<usize> = Vec::new();
    let mut subject = &chain[0];
    while walk.len() <= MAX_INTERMEDIATES_CHECKED && !is_self_signed_certificate(subject) {
        let Ok(issuer) = revocation_issuer(subject, chain) else {
            break;
        };
        let Some(i) = chain.iter().position(|cert| std::ptr::eq(cert, issuer)) else {
            break;
        };
        // A copy of a certificate already in the walk would make a loop.
        if ders[i] == ders[0] || walk.iter().any(|&j| ders[j] == ders[i]) {
            break;
        }
        walk.push(i);
        subject = &chain[i];
    }
    let cut = walk.len() > MAX_INTERMEDIATES_CHECKED && !is_self_signed_certificate(subject);
    (walk, cut)
}

/// Takes the issuer from the path that trust validation built, when the
/// certificate is trusted: it was checked as a CA, in its validity period and
/// for the signature, and leads to a trusted root. A certificate in the
/// presented chain could have a key made up to verify the signature, as RSA
/// and ECDSA allow (#274).
fn revocation_anchor_with(
    store: Option<&openssl::x509::store::X509Store>,
    cert: &X509,
    chain: &[X509],
) -> Result<RevocationAnchor, String> {
    let search = store.map(|store| trusted_path(store, cert, chain));
    anchor_after(search.as_ref(), cert, chain)
}

/// The anchor of `cert` once `search`, its [`trusted_path`] (`None` without a
/// trust store), has run.
fn anchor_after(
    search: Option<&PathSearch>,
    cert: &X509,
    chain: &[X509],
) -> Result<RevocationAnchor, String> {
    match search {
        // The path starts at the certificate; one that is itself trusted is
        // its own issuer.
        Some(PathSearch::Found(path)) => {
            if let Some(issuer) = path.get(1).or_else(|| path.first()) {
                return Ok(RevocationAnchor {
                    issuer: issuer.clone(),
                    trusted: true,
                });
            }
        }
        // Such a chain was made so: a certificate in it that may have issued
        // this one cannot be told from a made-up one.
        Some(PathSearch::GaveUp) => {
            return Err(
                "the presented chain has too many paths through it to try them all".to_string(),
            )
        }
        Some(PathSearch::NotFound) | None => {}
    }
    // Otherwise only the presented chain can tell, and whoever presents a
    // chain that is not trusted could have made up its CA as well. Without a
    // trust store, which only happens when none could be built, there is no
    // telling whether the certificate is trusted, and the limits for the others
    // would cut off the largest CRLs of public CAs.
    let issuer = revocation_issuer(cert, chain)?.clone();
    Ok(RevocationAnchor {
        issuer,
        trusted: search.is_none(),
    })
}

/// Queries the certificate's OCSP responders in turn.
///
/// `Ok` is a definitive `Good` or `Revoked`. `Err` is why no responder gave
/// one — including a responder answering "unknown" — with each responder's
/// failure prefixed by its URL.
fn ocsp_revocation(
    cert: &X509,
    chain: &[X509],
    limits: &RevocationLimits,
) -> Result<RevocationStatus, String> {
    ocsp_revocation_for(&Anchor::new(cert, chain), limits)
}

/// [`ocsp_revocation`] of `anchor.cert`, with its issuer from `anchor`.
fn ocsp_revocation_for(
    anchor: &Anchor,
    limits: &RevocationLimits,
) -> Result<RevocationStatus, String> {
    use openssl::hash::MessageDigest;
    use openssl::ocsp::{OcspCertId, OcspRequest};
    let (cert, chain) = (anchor.cert, anchor.chain);

    // Without a responder there is nothing to ask, whatever the issuer.
    let responders = match cert.ocsp_responders() {
        Ok(responders) if !responders.is_empty() => responders,
        _ => return Err("certificate lists no OCSP responder".to_string()),
    };
    let issuer = &anchor.get()?.issuer;
    let request = OcspCertId::from_cert(MessageDigest::sha1(), cert, issuer)
        .and_then(|id| {
            let mut request = OcspRequest::new()?;
            request.add_id(id)?;
            request.to_der()
        })
        .map_err(|e| format!("could not build the OCSP request: {e}"))?;

    let urls: Vec<String> = responders
        .iter()
        .map(|url| String::from_utf8_lossy(url.as_ref()).into_owned())
        .collect();
    limits.first_answer(&urls, |url| {
        query_ocsp_responder(url, &request, cert, issuer, chain, limits)
    })
}

/// Asks one OCSP responder about `cert`. `Ok` is a definitive `Good` or
/// `Revoked`; `Err` is why this responder's answer could not be used.
fn query_ocsp_responder(
    url: &str,
    request: &[u8],
    cert: &X509,
    issuer: &X509,
    chain: &[X509],
    limits: &RevocationLimits,
) -> Result<RevocationStatus, String> {
    let post = |client: &reqwest::Client, url: &str| {
        client
            .post(url)
            .header("Content-Type", "application/ocsp-request")
            .body(request.to_vec())
    };
    let body = fetch::fetch(
        url,
        limits.reach,
        post,
        limits.request,
        MAX_OCSP_RESPONSE_BYTES,
        |_| Ok(limits.request),
    )?;
    ocsp_status_from_der(&body, url, cert, issuer, chain)
}

/// How old, in seconds, an OCSP response that names no `nextUpdate` may be
/// when it says "good" or "on hold". RFC 6960 leaves that field out when newer
/// information is always available, so such a response is made when asked for.
/// Firefox allows a day too. A response that has the field holds until then:
/// for CA certificates that can be months.
const OCSP_MAX_AGE_WITHOUT_NEXT_UPDATE: u32 = 24 * 60 * 60;

/// How old, in seconds, a CRL that names no `nextUpdate` may be. RFC 5280
/// requires the field, and the CA/Browser Forum's Baseline Requirements a new
/// CRL at least every seven days.
const CRL_MAX_AGE_WITHOUT_NEXT_UPDATE: i64 = 7 * 24 * 60 * 60;

/// Turns a DER-encoded OCSP response from `url` into the status of `cert`,
/// once its signature checks out against `issuer`. Split from
/// [`query_ocsp_responder`] so tests can feed it synthetic responses.
fn ocsp_status_from_der(
    body: &[u8],
    url: &str,
    cert: &X509,
    issuer: &X509,
    chain: &[X509],
) -> Result<RevocationStatus, String> {
    use openssl::hash::MessageDigest;
    use openssl::ocsp::{
        OcspCertId, OcspFlag, OcspResponse, OcspResponseStatus, OcspRevokedStatus,
    };
    use openssl::x509::verify::X509VerifyFlags;

    let ocsp_response = OcspResponse::from_der(body)
        .map_err(|_| "response is not a valid OCSP response".to_string())?;
    if ocsp_response.status() != OcspResponseStatus::SUCCESSFUL {
        return Err(format!(
            "responder answered {}",
            ocsp_response_status_name(ocsp_response.status())
        ));
    }
    let basic = ocsp_response
        .basic()
        .map_err(|_| "response carries no basic OCSP response".to_string())?;

    // Verify the OCSP response signature before trusting any status it
    // reports. Per RFC 6960 an unsigned or improperly signed response
    // must not be relied upon: doing so would let an on-path attacker forge
    // a "good" response and mask a revoked certificate. If verification
    // fails we skip this responder and ultimately fall back to CRL checking
    // (returning `Unknown`) rather than trusting a potentially forged status.
    //
    // The `certs` stack supplies *untrusted* intermediates used only to
    // build the path from the response's signer to the trusted issuer in
    // `store`. Many CAs use a delegated OCSP responder whose certificate is
    // issued by the CA: without the chain intermediates available, that
    // path can't be built and a perfectly valid response would fail to
    // verify (degrading to `Unknown`). Trust is still anchored solely by
    // `store` (the issuer), so providing these does not weaken the check.
    //
    // PARTIAL_CHAIN is what makes the issuer an anchor at all: the issuer is
    // almost always an intermediate, and without the flag OpenSSL accepts
    // only a self-signed certificate as a trust anchor, so it kept looking
    // for a root that is not in `store` and rejected every valid response
    // ("unable to get local issuer certificate"). It does not widen what is
    // accepted: OCSP_basic_verify still requires the signer to be the issuer
    // itself or a certificate it issued with the OCSPSigning extended key
    // usage (RFC 6960 §4.2.2.2), so a root or the leaf in `certs` cannot
    // sign for this certificate.
    let internal = |e: ErrorStack| format!("could not verify the response: {e}");
    let mut store = openssl::x509::store::X509StoreBuilder::new().map_err(internal)?;
    store.add_cert(issuer.to_owned()).map_err(internal)?;
    store
        .set_flags(X509VerifyFlags::PARTIAL_CHAIN)
        .map_err(internal)?;
    let store = store.build();
    // The issuer first: OCSP_basic_verify looks for the signer here and in the
    // response, never in `store`, and the issuer may come from the trust store
    // rather than the presented chain, or be another copy of it.
    let mut certs = openssl::stack::Stack::<X509>::new().map_err(internal)?;
    for c in std::iter::once(issuer).chain(chain) {
        let _ = certs.push(c.to_owned());
    }
    if let Err(e) = basic.verify(&certs, &store, OcspFlag::empty()) {
        warn!("OCSP response signature verification failed; ignoring response from {url}");
        // OpenSSL's reason (e.g. "unable to get local issuer certificate"),
        // shown with -v: without it, a verification bug looks like a
        // misbehaving responder.
        info!("OCSP verification error for {url}: {e}");
        return Err("response signature verification failed".to_string());
    }

    let cert_id = OcspCertId::from_cert(MessageDigest::sha1(), cert, issuer).map_err(internal)?;
    let status = basic
        .find_status(&cert_id)
        .ok_or_else(|| "response has no status for this certificate".to_string())?;
    if status.check_validity(300, None).is_err() {
        return Err("response is outside its validity window".to_string());
    }
    // Nothing in a response without nextUpdate says how long it holds, so an
    // old one could be replayed: a "good" for a certificate revoked since, or
    // a hold that was lifted since. A revocation is permanent, so that answer
    // is believed at any age.
    let undated_and_old = status.next_update().is_none()
        && status
            .check_validity(300, Some(OCSP_MAX_AGE_WITHOUT_NEXT_UPDATE))
            .is_err();
    let temporary = status.status == OcspCertStatus::GOOD
        || status.reason == OcspRevokedStatus::STATUS_CERTIFICATE_HOLD;
    if undated_and_old && temporary {
        return Err("response has no nextUpdate and is more than a day old".to_string());
    }
    match status.status {
        OcspCertStatus::GOOD => Ok(RevocationStatus::Good),
        OcspCertStatus::REVOKED => Ok(RevocationStatus::Revoked(match status.revocation_time {
            Some(time) => format!("Revoked at {}", time),
            None => "Unknown reason".to_string(),
        })),
        _ => Err("responder does not know this certificate".to_string()),
    }
}

/// RFC 6960 name of a non-successful OCSP response status.
fn ocsp_response_status_name(status: openssl::ocsp::OcspResponseStatus) -> String {
    match status.as_raw() {
        1 => "malformedRequest".to_string(),
        2 => "internalError".to_string(),
        3 => "tryLater".to_string(),
        5 => "sigRequired".to_string(),
        6 => "unauthorized".to_string(),
        other => format!("status {other}"),
    }
}

/// Checks the certificate's CRL distribution points in turn.
///
/// `Ok` is a definitive `Good` or `Revoked`. `Err` is why no CRL gave one,
/// with each distribution point's failure prefixed by its URL.
fn crl_revocation(
    cert: &X509,
    chain: &[X509],
    limits: &RevocationLimits,
) -> Result<RevocationStatus, String> {
    crl_revocation_for(&Anchor::new(cert, chain), limits)
}

/// [`crl_revocation`] of `anchor.cert`, with its issuer from `anchor`.
fn crl_revocation_for(
    anchor: &Anchor,
    limits: &RevocationLimits,
) -> Result<RevocationStatus, String> {
    let cert = anchor.cert;
    // Same helper the reported `crl_urls` come from, so what we display is
    // what we fetch.
    let urls = crl_urls(cert);
    if urls.is_empty() {
        return Err("certificate lists no CRL distribution point".to_string());
    }
    let anchor = anchor.get()?;
    let issuer = &anchor.issuer;

    // A server can present any certificate, but not one from a trusted CA
    // that names a CRL of its choosing.
    let trusted = anchor.trusted;
    limits.first_answer(&urls, |url| {
        let source = CrlSource {
            url: url.to_string(),
            trusted,
            reach: limits.reach,
        };
        crl_status_from(&source, cert, issuer, limits.request)
    })
}

/// Looks `cert` up in the CRL from `source` (downloaded once and shared — see
/// [`cached_crl`]). `Ok` is a definitive `Good` or `Revoked`; `Err` is why
/// this CRL could not be used.
fn crl_status_from(
    source: &CrlSource,
    cert: &X509,
    issuer: &X509,
    timeout: Duration,
) -> Result<RevocationStatus, String> {
    let url = &source.url;
    let shared = cached_crl(source, timeout)?;
    let crl = &shared.crl;

    // Signature and freshness are checked on every use, not once per
    // download: the cache is keyed by URL, and each certificate brings its
    // own issuer to verify against.
    let signed = {
        let _turn = shared.verifying.lock();
        is_crl_signed_by(crl, issuer)
    };
    if !signed {
        warn!("CRL from {url} is not signed by the certificate's issuer; ignoring it");
        return Err("CRL is not signed by the certificate's issuer".to_string());
    }
    // Reject stale CRLs: a correctly-signed but expired CRL (nextUpdate in
    // the past) may predate a revocation, so trusting it could mask a
    // revoked certificate — e.g. an on-path attacker replaying an old CRL.
    if !is_crl_fresh(crl, url) {
        return Err("CRL is stale (nextUpdate is in the past)".to_string());
    }
    let ignored = |reason: &str| {
        warn!("ignoring CRL from {url}: {reason}");
        reason.to_string()
    };
    // Two CAs may use one key, and serial numbers are only unique within one.
    // The name is the one in the certificate: the issuer found for it may
    // have been matched by key identifier, which CAs that share a key share.
    let same_ca = crl
        .issuer_name()
        .try_cmp(cert.issuer_name())
        .is_ok_and(|order| order.is_eq());
    if !same_ca {
        return Err(ignored("CRL is from another CA"));
    }
    shared.scope.usable().map_err(ignored)?;

    match crl.get_by_cert(cert) {
        CrlStatus::Revoked(revoked) => Ok(RevocationStatus::Revoked(
            match revoked.extension::<ReasonCode>() {
                Ok(Some(_)) => "Revoked via CRL".to_string(),
                _ => "Revoked via CRL (no reason specified)".to_string(),
            },
        )),
        // Not listed, or removed from the CRL after a temporary hold. Only a
        // CRL that would list the certificate can say so; one that lists it is
        // believed whatever it covers.
        CrlStatus::NotRevoked | CrlStatus::RemoveFromCrl(_) => {
            shared.scope.covers(cert, url).map_err(ignored)?;
            Ok(RevocationStatus::Good)
        }
    }
}

/// Largest CRL accepted. Real ones run from a few hundred bytes to about 10
/// MB.
const MAX_CRL_BYTES: usize = 16 * 1024 * 1024;

/// Memory for parsed CRLs, in use or cached, across all checks (see
/// [`memory`]). Room for one CRL of [`MAX_CRL_BYTES`] with ordinary entries.
/// With the downloads (see [`CrlCache`]) and [`fetch::FREE_BYTES`] for each of
/// 32 checks, CRLs take 192 MiB at most, besides what their connections have
/// received but not handed over: up to 408 KiB each.
const MAX_CRL_MEMORY: usize = 128 * 1024 * 1024;

/// How long a check waits for other checks to be done with their CRLs when
/// there is no memory left for its own. They only need it for moments.
const CRL_MEMORY_WAIT: Duration = Duration::from_secs(30);

/// Why a CRL failed when that time was not enough. It says nothing about the
/// CRL, so it is not remembered like other failures.
const CRL_MEMORY_BUSY: &str = "timed out waiting for memory that other CRLs are using";

/// Largest OCSP response accepted (real ones are a few KB).
const MAX_OCSP_RESPONSE_BYTES: usize = 32 * 1024;

/// How long a downloaded CRL is reused. Freshness is still checked on every
/// use ([`is_crl_fresh`]); this only bounds how long a long-running process
/// holds one.
const CRL_CACHE_TTL: Duration = Duration::from_secs(3600);

/// How long a failed download is remembered, so hosts sharing a dead or hung
/// distribution point don't each wait out the 10s timeout — short, so a
/// transient failure doesn't stick.
const CRL_FAILURE_TTL: Duration = Duration::from_secs(60);

/// Downloaded CRLs kept at most. A fleet on a CA that shards its CRLs (Let's
/// Encrypt, Google) touches many distinct ones.
const CRL_CACHE_MAX_ENTRIES: usize = 16;

/// A parsed CRL and the memory set aside for it, which is given back when the
/// last check using it is done and the cache has dropped it.
struct SharedCrl {
    crl: X509Crl,
    scope: CrlScope,
    /// Held while checking the signature: OpenSSL encodes the whole CRL again
    /// for it, and the memory set aside has room for one such copy.
    verifying: Mutex<()>,
    _memory: Share,
}

/// One URL's download: the parsed CRL shared by every check that needs it,
/// or why it could not be fetched.
struct CachedCrl {
    crl: Result<Arc<SharedCrl>, String>,
    fetched: Instant,
}

impl CachedCrl {
    fn expired(&self) -> bool {
        let ttl = match &self.crl {
            Ok(_) => CRL_CACHE_TTL,
            Err(reason) if reason == CRL_MEMORY_BUSY => Duration::ZERO,
            Err(_) => CRL_FAILURE_TTL,
        };
        self.fetched.elapsed() >= ttl
    }
}

/// A CRL to download, and on whose behalf. Certificates that differ in any of
/// this do not share a download: one could fail where another would not. Once
/// downloaded, it is for all that may reach it.
#[derive(Clone, PartialEq, Eq, Hash)]
struct CrlSource {
    url: String,
    /// Whether it is for a certificate from a trusted CA (see
    /// [`CrlCache::trusted_downloads`]).
    trusted: bool,
    reach: Reach,
}

/// The memory for one kind of downloads larger than [`fetch::FREE_BYTES`].
struct Downloads {
    memory: Arc<Allowance>,
    /// How long a download can keep its part, from before it is requested
    /// until it is parsed.
    kept: Duration,
    /// How long it waits for its part. More than `kept`, so that others have
    /// to give theirs back in time.
    wait: Duration,
}

struct CrlCacheEntry {
    /// Filled once by whichever check asks first; the others block on it.
    cell: Arc<OnceLock<CachedCrl>>,
    last_used: Instant,
}

/// Downloaded CRLs by URL, shared across threads.
///
/// Hosts issued by the same CA name the same distribution point; without
/// this, each re-downloaded and re-parsed it — every concurrent worker at
/// once. A caller that finds a download in progress waits for it rather than
/// starting its own. The map lock is only held to find the entry, never
/// during the download.
struct CrlCache {
    entries: Mutex<HashMap<CrlSource, CrlCacheEntry>>,
    max_entries: usize,
    /// Largest CRL accepted, in encoded bytes.
    max_size: usize,
    /// For certificates from a trusted CA, two of the largest at a time.
    /// Apart, so that no other server can use it up by sending slowly.
    trusted_downloads: Downloads,
    downloads: Downloads,
    /// Memory for parsed CRLs, cached ones included.
    memory: Arc<Allowance>,
}

impl CrlCache {
    fn new(max_entries: usize, max_size: usize, max_memory: usize) -> Self {
        CrlCache {
            entries: Mutex::default(),
            max_entries,
            max_size,
            trusted_downloads: Downloads {
                memory: Allowance::new(2 * max_size),
                // What the largest takes to begin, to arrive at the lowest
                // rate, and to be parsed.
                kept: Duration::from_secs(110),
                wait: Duration::from_secs(115),
            },
            downloads: Downloads {
                memory: Allowance::new(max_size),
                kept: Duration::from_secs(25),
                // Whoever is downloading, and then two servers sending as
                // slowly as they can, do not make the CRLs of others fail.
                wait: Duration::from_secs(80),
            },
            memory: Allowance::new(max_memory),
        }
    }

    /// The CRL from `source`, from the cache or — at most once per TTL, however
    /// many threads ask — from `fetch`.
    fn get(
        &self,
        source: &CrlSource,
        fetch: impl FnOnce(&CrlSource) -> Result<SharedCrl, String>,
    ) -> Result<Arc<SharedCrl>, String> {
        let cell = {
            let mut entries = self.lock_entries();
            let usable = |entry: &CrlCacheEntry| {
                let cached = entry.cell.get();
                cached.is_some_and(|cached| cached.crl.is_ok() && !cached.expired())
            };
            // One downloaded for a certificate with less reach would have been
            // for this one, too. The reverse would let the outcome depend on
            // which host was checked first.
            let key = entries
                .iter()
                .find(|(other, entry)| {
                    other.url == source.url && other.reach <= source.reach && usable(entry)
                })
                .map_or_else(|| source.clone(), |(other, _)| other.clone());
            if entries
                .get(&key)
                .and_then(|entry| entry.cell.get())
                .is_some_and(CachedCrl::expired)
            {
                entries.remove(&key);
            }
            let now = Instant::now();
            let entry = entries.entry(key.clone()).or_insert_with(|| CrlCacheEntry {
                cell: Arc::default(),
                last_used: now,
            });
            entry.last_used = now;
            let cell = Arc::clone(&entry.cell);
            let finished = |entries: &HashMap<CrlSource, CrlCacheEntry>| {
                entries.values().filter(|e| e.cell.get().is_some()).count()
            };
            while finished(&entries) > self.max_entries
                && Self::evict_oldest(&mut entries, |other, _| *other != key)
            {}
            cell
        };
        cell.get_or_init(|| CachedCrl {
            crl: fetch(source).map(Arc::new),
            fetched: Instant::now(),
        })
        .crl
        .clone()
    }

    fn lock_entries(&self) -> MutexGuard<'_, HashMap<CrlSource, CrlCacheEntry>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Parses a downloaded CRL once there is memory for it, dropping cached
    /// ones to make room, and waiting up to `wait` for those in use.
    fn parse(&self, body: Vec<u8>, wait: Duration) -> Result<SharedCrl, String> {
        let not_a_crl = || "response is not a CRL".to_string();
        // DER is what RFC 5280 distribution points serve; accept PEM too.
        let (der, size) = match memory::parsed_size(&body) {
            Some(size) => (body, size),
            None => {
                let der = memory::crl_from_pem(body).ok_or_else(not_a_crl)?;
                let size = memory::parsed_size(&der).ok_or_else(not_a_crl)?;
                (der, size)
            }
        };
        if size > self.memory.total() {
            return Err(format!(
                "CRL would take more than {} of memory",
                fetch::format_bytes(self.memory.total())
            ));
        }
        let drop_cached = || {
            // Dropping a failure, or a CRL that a check is using, would give
            // nothing back.
            Self::evict_oldest(
                &mut self.lock_entries(),
                |_, cached| matches!(&cached.crl, Ok(crl) if Arc::strong_count(crl) == 1),
            )
        };
        let memory = self
            .memory
            .take_or_free(size, wait, drop_cached)
            .ok_or(CRL_MEMORY_BUSY)?;
        let crl = X509Crl::from_der(&der).map_err(|_| not_a_crl())?;
        Ok(SharedCrl {
            scope: CrlScope::of(&crl),
            crl,
            verifying: Mutex::default(),
            _memory: memory,
        })
    }

    /// Drops the least recently used finished download that `may_drop`
    /// accepts, and returns whether there was one. Downloads in progress are
    /// never dropped, and a check already holding a dropped CRL keeps its own
    /// reference.
    fn evict_oldest(
        entries: &mut HashMap<CrlSource, CrlCacheEntry>,
        may_drop: impl Fn(&CrlSource, &CachedCrl) -> bool,
    ) -> bool {
        let oldest = entries
            .iter()
            .filter(|(key, entry)| entry.cell.get().is_some_and(|c| may_drop(key, c)))
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| key.clone());
        oldest.is_some_and(|key| entries.remove(&key).is_some())
    }
}

/// The CRL from `source`, through the process-wide [`CrlCache`].
fn cached_crl(source: &CrlSource, timeout: Duration) -> Result<Arc<SharedCrl>, String> {
    static CACHE: OnceLock<CrlCache> = OnceLock::new();
    let cache =
        CACHE.get_or_init(|| CrlCache::new(CRL_CACHE_MAX_ENTRIES, MAX_CRL_BYTES, MAX_CRL_MEMORY));
    cache.get(source, |source| fetch_crl(source, cache, timeout))
}

/// Downloads one CRL and parses it, within the limits of `cache`. `timeout`
/// is as for [`fetch::fetch`].
fn fetch_crl(source: &CrlSource, cache: &CrlCache, timeout: Duration) -> Result<SharedCrl, String> {
    let downloads = match source.trusted {
        true => &cache.trusted_downloads,
        false => &cache.downloads,
    };
    let request = |set_aside: &mut dyn FnMut(usize) -> Result<Duration, String>| {
        let get = |client: &reqwest::Client, url: &str| client.get(url);
        fetch::fetch(
            &source.url,
            source.reach,
            get,
            timeout,
            cache.max_size,
            set_aside,
        )
    };
    // Given back once the CRL is parsed, which must be by then.
    let mut share = None;
    let mut lacking = None;
    let mut body = request(&mut |size| {
        let Some(taken) = downloads.memory.take(size, Duration::ZERO) else {
            lacking = Some(size);
            return Err(CRL_MEMORY_BUSY.to_string());
        };
        share = Some((taken, Instant::now() + downloads.kept));
        Ok(downloads.kept)
    });
    if let Some(needed) = lacking {
        // Not with the response half read: servers give up on a client that
        // reads nothing for a while (nginx and Apache after a minute). So it
        // is requested again once there is memory for it.
        let taken = downloads.memory.take(needed, downloads.wait);
        let until = Instant::now() + downloads.kept;
        share = Some((taken.ok_or(CRL_MEMORY_BUSY)?, until));
        body = request(&mut |size| match size <= needed {
            true => Ok(until.saturating_duration_since(Instant::now())),
            false => Err(CRL_MEMORY_BUSY.to_string()),
        });
    }
    let wait = share.as_ref().map_or(CRL_MEMORY_WAIT, |(_, until)| {
        until.saturating_duration_since(Instant::now())
    });
    cache.parse(body?, wait.min(CRL_MEMORY_WAIT))
}

/// Renders an error followed by its `source()` chain (`a: b: c`).
///
/// reqwest's top-level message ("error sending request") leaves out the
/// cause — timed out, connection refused, DNS failure — which is the part
/// that tells a user what went wrong.
pub(crate) fn error_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !out.contains(&cause_text) {
            out.push_str(": ");
            out.push_str(&cause_text);
        }
        source = cause.source();
    }
    out
}

/// Checks whether `crl` carries a valid signature from `issuer`'s key.
///
/// Only `Ok(true)` counts: `X509Crl::verify` reports a signature that does not
/// match as `Ok(false)` and reserves `Err` for malformed input, so treating
/// "not an error" as success would accept a CRL signed by any key. An issuer
/// whose public key cannot be extracted fails the check rather than panicking.
fn is_crl_signed_by(crl: &X509Crl, issuer: &X509) -> bool {
    issuer
        .public_key()
        .is_ok_and(|key| matches!(crl.verify(&key), Ok(true)))
}

/// Checks whether a CRL is still fresh enough to be trusted.
///
/// Returns `false` when `nextUpdate` lies in the past — a correctly-signed but
/// stale CRL may predate a revocation and must not be relied upon. `nextUpdate`
/// is optional per RFC 5280; when absent the CRL is accepted (returns `true`)
/// but a warning is logged, since freshness cannot be established. `source` is
/// only used to make the log messages actionable.
fn is_crl_fresh(crl: &X509Crl, source: &str) -> bool {
    match crl.next_update() {
        Some(next_update) => {
            if has_expired(next_update) {
                warn!(
                    "CRL from {} is stale (nextUpdate {} is in the past); ignoring it",
                    source, next_update
                );
                false
            } else {
                true
            }
        }
        // Such a CRL has no end of its own, so an old one could be replayed
        // for a certificate revoked since.
        None => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs() as i64);
            let issued = asn1_time_to_unix(crl.last_update());
            if issued != 0 && now - issued <= CRL_MAX_AGE_WITHOUT_NEXT_UPDATE {
                true
            } else {
                warn!(
                    "CRL from {source} carries no nextUpdate and is more than 7 days old; ignoring it"
                );
                false
            }
        }
    }
}

/// Resolves `host:port` and returns every address DNS reports, in resolution
/// order.
///
/// Resolution is done through the `(host, port)` tuple rather than a
/// `"{host}:{port}"` string so IPv6 literals (e.g. `::1`) work without bracket
/// syntax.
fn resolve_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, TLSError> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(TLSError::DNS(format!(
            "No addresses resolved for '{}'",
            host
        )));
    }
    Ok(addrs)
}

/// Connects to the first address in `addrs` that accepts, within a total
/// `timeout` budget shared across all attempts.
///
/// A hostname commonly resolves to several addresses — an A and a AAAA record,
/// or a pool of load-balanced servers. Trying only the first makes a check fail
/// whenever that single address is unreachable even though the host is happily
/// serving on another, which is exactly what happens on an IPv4-only network
/// whose resolver still returns the AAAA record first.
///
/// The `timeout` is the budget for the *whole* connect phase, not per address:
/// that keeps the worst case bounded at the value the caller asked for no
/// matter how many addresses DNS returns, which matters because each check
/// occupies a worker thread. This costs nothing in the case that motivates
/// trying several addresses — an unroutable address family or a refused
/// connection fails immediately rather than burning the budget — while a
/// genuinely blackholed first address will still consume it.
///
/// Returns the last connection error when every address fails, so the reported
/// reason describes an actual attempt rather than a synthesized message.
fn connect_first_available(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream, TLSError> {
    let deadline = Instant::now() + timeout;
    let mut last_err: Option<std::io::Error> = None;

    for addr in addrs {
        // `connect_timeout` rejects a zero duration, and no budget left means
        // there is nothing useful to do anyway.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                if addrs.len() > 1 {
                    warn!(
                        "Connection to {} failed: {}; trying next address",
                        addr, err
                    );
                }
                last_err = Some(err);
            }
        }
    }

    Err(match last_err {
        Some(err) => TLSError::Connection(err),
        // Only reachable when the budget was already spent before the first
        // attempt, so no attempt ever produced an error.
        None => TLSError::Connection(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "connection timed out before any address could be tried",
        )),
    })
}

impl TLS {
    /// Establishes a TLS connection and inspects the presented certificate,
    /// using the default 30-second connection limits.
    ///
    /// See [`TLS::from_with_timeout`] for the full description; this is that
    /// function with [`DEFAULT_TIMEOUT`].
    pub fn from(
        host: &str,
        port: Option<u16>,
        check_revocation: bool,
        calculate_grade: bool,
    ) -> Result<TLS, TLSError> {
        TLS::from_with_timeout(
            host,
            port,
            check_revocation,
            calculate_grade,
            DEFAULT_TIMEOUT,
        )
    }

    /// Establishes a TLS connection and inspects the presented certificate,
    /// bounding the connection and its TLS handshake by `timeout`.
    ///
    /// `timeout` is one budget for both: connecting (shared across every
    /// address the hostname resolves to, which are tried in turn) and
    /// the whole handshake, however slowly the server answers, so a server
    /// that accepts the TCP connection but never completes the handshake
    /// cannot block the check.
    ///
    /// A server that rejects the handshake at the protocol level (e.g. it only
    /// speaks TLS 1.0, which OpenSSL's default security level refuses) is
    /// retried once with legacy protocols enabled, on a new connection with
    /// its own `timeout` — so it is inspected and graded rather than reported
    /// as a failure. The negotiated `cipher.version` shows the outcome.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use tlschecker::TLS;
    ///
    /// let result = TLS::from_with_timeout(
    ///     "example.com",
    ///     None,
    ///     false,
    ///     false,
    ///     Duration::from_secs(5),
    /// )?;
    /// println!("Expires in {} days", result.certificate.validity_days);
    /// # Ok::<(), tlschecker::TLSError>(())
    /// ```
    #[instrument]
    pub fn from_with_timeout(
        host: &str,
        port: Option<u16>,
        check_revocation: bool,
        calculate_grade: bool,
        timeout: Duration,
    ) -> Result<TLS, TLSError> {
        // Trim any whitespace, and strip brackets that wrap IPv6 literals
        // (e.g. "[::1]" -> "::1") so address resolution and hostname matching
        // both operate on a bare address. Internationalized hostnames are
        // converted to their ASCII A-label (punycode) form, which is what both
        // DNS and certificate SAN entries use.
        let host = to_ascii_hostname(unbracket_host(host.trim()));
        let host = host.as_str();

        // Validate hostname is not empty
        if host.is_empty() {
            return Err(TLSError::Validation("Hostname cannot be empty".to_string()));
        }

        // Use the provided port or default to 443
        let port = port.unwrap_or(443);
        // Try every resolved address rather than only the first, so a host that
        // is up on one of its addresses is not reported as unreachable.
        let addrs = resolve_addrs(host, port)?;
        // Whether a connection cut short before any answer made every later
        // attempt send the small key share (#316).
        let mut small_key_share = false;
        // One attempt, retried once with the small key share if the server
        // cut it short before answering, within what is left of `budget`, so
        // a server that waits before it resets does not cost it twice.
        let mut attempt = |legacy: bool, budget: Duration| {
            let started = Instant::now();
            let first = Attempt {
                legacy,
                small_key_share,
            };
            match inspecting_handshake(host, &addrs, budget, first) {
                Err(err) if !small_key_share && is_cut_before_answer(&err) => {
                    let Some(left) = budget
                        .checked_sub(started.elapsed())
                        .filter(|t| !t.is_zero())
                    else {
                        return Err(err);
                    };
                    info!("{host}: connection cut short before the server answered; retrying with a smaller ClientHello");
                    small_key_share = true;
                    let retry = Attempt {
                        legacy,
                        small_key_share,
                    };
                    match inspecting_handshake(host, &addrs, left, retry) {
                        // A rejection says more, and the legacy retry may
                        // still get through.
                        Err(retry) if is_protocol_rejection(&retry) => Err(retry),
                        Err(_) => Err(err),
                        ok => ok,
                    }
                }
                other => other,
            }
        };
        let stream = match attempt(false, timeout) {
            Err(err) if is_protocol_rejection(&err) => {
                info!("{host}: handshake rejected with default settings; retrying with legacy protocols enabled");
                // If the legacy attempt fails too, the original error is the
                // one that describes a normal client's experience.
                attempt(true, timeout).map_err(|_| err)?
            }
            other => other?,
        };

        // `Ssl` object associated with this stream
        let ssl = stream.ssl();

        let cipher_name = ssl
            .current_cipher()
            .map(|c| c.name().to_string())
            .unwrap_or_else(|| "Unknown".to_string());
        // The connection's protocol — not `SslCipherRef::version`, which is
        // the oldest version the suite exists in.
        let version = ssl.version_str().to_string();
        let key_exchange = kex::negotiated(ssl, &version, &cipher_name, true);
        // Without the ML-KEM key share, a TLS 1.3 server that uses a share it
        // was sent, rather than ask for another, may choose X25519 where
        // browsers get a post-quantum group (#316). It is still reported as
        // negotiated, so that `--require-pq` fails rather than passes when
        // in doubt; the warning says why it may differ. Only X25519, the one
        // share the retry sent: a group the server asked for it would ask
        // for whatever the hello. Before OpenSSL 3.5 the retry's list is
        // refused, and the hello is the default one, with no ML-KEM to miss.
        if let Some(kex) = key_exchange.as_ref().filter(|k| {
            cfg!(ossl350)
                && small_key_share
                && version == "TLSv1.3"
                && k.group
                    .as_deref()
                    .is_some_and(|g| g.eq_ignore_ascii_case("x25519"))
        }) {
            warn!(
                "{host}: after the server cut the first attempt short, the retry, without an \
                 ML-KEM key share, negotiated {}; browsers may get a post-quantum key exchange",
                kex.label()
            );
        }
        let cipher = Cipher {
            key_exchange,
            name: cipher_name,
            version,
            bits: ssl.current_cipher().map(|c| c.bits().secret).unwrap_or(0),
            // The negotiated ALPN protocol, if any (e.g. "h2", "http/1.1").
            alpn: ssl
                .selected_alpn_protocol()
                .map(|p| String::from_utf8_lossy(p).into_owned()),
        };

        // Get the peer certificate chain
        let peer_cert_chain = ssl
            .peer_cert_chain()
            .ok_or_else(|| TLSError::Certificate("Peer certificate chain not found".to_string()))?;

        // Create the Chain objects for return data
        let chain_info = peer_cert_chain
            .iter()
            .map(chain_entry)
            .collect::<Vec<Chain>>();

        let x509_ref = ssl
            .peer_certificate()
            .ok_or_else(|| TLSError::Certificate("Certificate not found".to_string()))?;

        let data = get_certificate_info(&x509_ref);

        // Analyze certificate chain for security issues
        let cert_chain: Vec<openssl::x509::X509> =
            peer_cert_chain.iter().map(|cert| cert.to_owned()).collect();
        let mut security_warnings = analyze_certificate_chain(&x509_ref, &cert_chain);
        security_warnings.extend(analyze_negotiated(&cipher));

        // Check that the certificate is actually valid for the host we connected to.
        if !cert_matches_hostname(host, &x509_ref) {
            security_warnings.push(SecurityWarning::HostnameMismatch(format!(
                "Certificate is not valid for '{}' (no matching Subject Alternative Name or Common Name)",
                host
            )));
        }

        // Authoritative trust: does the presented chain build to a system root?
        // Offline and always computed. Only a definitive `Untrusted` adds a
        // warning; `Unknown` (no trust store) is silent so it can't false-flag.
        let trust = validate_trust(&x509_ref, &cert_chain);
        if let TrustStatus::Untrusted { reason } = &trust {
            security_warnings.push(SecurityWarning::Untrusted(format!(
                "Certificate chain is not trusted: {}",
                reason
            )));
        }

        // Misissuance checks on the leaf (informational — no grade impact).
        if data.is_ca {
            security_warnings.push(SecurityWarning::CertificateMisissuance(
                "Leaf certificate asserts CA:TRUE in Basic Constraints".to_string(),
            ));
        }
        if !data.ext_key_usage.is_empty()
            && !data
                .ext_key_usage
                .iter()
                .any(|p| p == "serverAuth" || p == "anyExtendedKeyUsage")
        {
            security_warnings.push(SecurityWarning::CertificateMisissuance(
                "Leaf Extended Key Usage does not include serverAuth".to_string(),
            ));
        }
        if !data.key_usage.is_empty()
            && !data
                .key_usage
                .iter()
                .any(|k| k == "digitalSignature" || k == "keyEncipherment")
        {
            security_warnings.push(SecurityWarning::CertificateMisissuance(
                "Leaf Key Usage lacks digitalSignature and keyEncipherment".to_string(),
            ));
        }

        // CA/Browser-Forum baseline sanity (informational). Serial numbers must
        // carry >= 64 bits of entropy; a low bit-count signals a predictable
        // serial. Zero is a parse failure, not a real serial, so it's ignored.
        if let Ok(bits) = x509_ref.serial_number().to_bn().map(|bn| bn.num_bits()) {
            if bits > 0 && bits < 64 {
                security_warnings.push(SecurityWarning::CertificateMisissuance(format!(
                    "Serial number has only {} bits of entropy (CA/B Forum requires >= 64)",
                    bits
                )));
            }
        }
        // Publicly-trusted leaf validity must not exceed 398 days.
        if data.valid_from_unix != 0 && data.valid_to_unix != 0 {
            let span_days = (data.valid_to_unix - data.valid_from_unix) / 86_400;
            if span_days > 398 {
                security_warnings.push(SecurityWarning::CertificateMisissuance(format!(
                    "Validity period is {} days (CA/B Forum limits leaf certs to 398)",
                    span_days
                )));
            }
        }

        // Concatenate the presented chain (leaf first) as PEM for `--export-pem`.
        let pem = cert_chain
            .iter()
            .filter_map(|c| c.to_pem().ok())
            .filter_map(|der| String::from_utf8(der).ok())
            .collect::<String>();

        // Extract public key information
        let public_key = x509_ref
            .public_key()
            .map_err(|e| TLSError::Certificate(e.to_string()))?;
        let cert_key_bits = public_key.bits();
        let cert_key_algorithm = key_algorithm_name(public_key.id());

        let certificate = CertificateInfo {
            hostname: host.to_string(),
            subject: data.subject,
            issued: data.issued,
            valid_from: data.valid_from,
            valid_to: data.valid_to,
            valid_from_unix: data.valid_from_unix,
            valid_to_unix: data.valid_to_unix,
            validity_days: data.validity_days,
            validity_hours: data.validity_hours,
            is_expired: data.is_expired,
            cert_sn: data.cert_sn,
            cert_ver: data.cert_ver,
            cert_alg: data.cert_alg,
            sans: data.sans,
            chain: Some(chain_info),
            revocation_status: data.revocation_status,
            revocation_detail: data.revocation_detail,
            trust,
            is_self_signed: data.is_self_signed,
            security_warnings,
            cert_key_bits,
            cert_key_algorithm,
            cert_sha256: data.cert_sha256,
            cert_sha1: data.cert_sha1,
            subject_key_id: data.subject_key_id,
            authority_key_id: data.authority_key_id,
            validation_level: data.validation_level,
            key_usage: data.key_usage,
            ext_key_usage: data.ext_key_usage,
            is_ca: data.is_ca,
            path_len: data.path_len,
            ocsp_urls: data.ocsp_urls,
            ca_issuer_urls: data.ca_issuer_urls,
            crl_urls: data.crl_urls,
            scts: data.scts,
            pem,
        };

        // Calculate TLS grade if requested. Scan-derived signals are folded in
        // later by `apply_scan` when `--scan` is enabled.
        let grade = if calculate_grade {
            Some(grading::calculate_grade(&build_grading_input(
                &cipher,
                &certificate,
                None,
            )))
        } else {
            None
        };

        let mut tls = TLS {
            cipher,
            certificate,
            grade,
            scan: None,
            ct: None,
            ct_detail: None,
            revocation_reach: stream
                .get_ref()
                .peer()
                .map(Reach::of_host)
                .unwrap_or_default(),
        };
        if check_revocation {
            tls.check_revocation();
        }
        Ok(tls)
    }

    /// Incorporates protocol/cipher scan results into this result.
    ///
    /// Appends any [`SecurityWarning`]s derived from the scan (weak protocols /
    /// ciphers) and, when a grade was already computed, recomputes it so the
    /// grade reflects the server's full protocol and cipher posture rather than
    /// just the single negotiated connection. Finally stores the scan itself.
    pub fn apply_scan(&mut self, scan: probe::TlsScan) {
        self.certificate
            .security_warnings
            .append(&mut analyze_scan(&scan));
        if self.grade.is_some() {
            let input = build_grading_input(&self.cipher, &self.certificate, Some(&scan));
            self.grade = Some(grading::calculate_grade(&input));
        }
        self.scan = Some(scan);
    }

    /// Incorporates a Certificate Transparency lookup into this result.
    ///
    /// Only a *definitive* [`ct::CtStatus::NotLogged`] appends a
    /// [`SecurityWarning::NotInCertificateTransparency`] (a publicly-trusted
    /// certificate that is not logged will be rejected by modern browsers). A
    /// [`ct::CtStatus::Unknown`] ("could not check") deliberately produces **no**
    /// warning — an outage must not be reported as a problem. The
    /// [`ct::CtStatus`] is then stored for output.
    ///
    /// A `NotLogged` for a certificate that carries embedded SCTs is recorded
    /// as `Unknown` instead: crt.sh is one aggregator, not the logs, and it
    /// misses certificates the logs themselves prove they include (seen with
    /// google.com and letsencrypt.org leaves). The SCTs show the certificate
    /// was submitted, so crt.sh's miss cannot be read as absence.
    ///
    /// CT inclusion is informational and does **not** cap the grade: many
    /// legitimately private/internal certificates are intentionally absent
    /// from public CT logs, so callers — not the grade — decide what that
    /// means for a given host.
    pub fn apply_ct(&mut self, ct: ct::CtStatus) {
        self.apply_ct_with_reason(ct, None);
    }

    /// Checks the revocation of the leaf and of the intermediates the host
    /// presented, over OCSP and CRLs, within
    /// [`revocation_reach`](Self::revocation_reach), and records the result.
    pub fn check_revocation(&mut self) {
        let certificate = &self.certificate;
        let results = check_chain_revocation_from_pem(&certificate.pem, self.revocation_reach);
        let host = &certificate.hostname;
        let mut reported = Vec::new();
        for (i, (_, detail)) in results.iter().enumerate() {
            let Some(detail) = detail else { continue };
            if i == 0 {
                warn!("Revocation status of {host} could not be determined: {detail}");
                continue;
            }
            let name = certificate
                .chain
                .as_ref()
                .and_then(|chain| chain.get(i))
                .map_or("", |entry| entry.subject.as_str());
            if !reported.contains(&(name, detail)) {
                warn!(
                    "Revocation status of intermediate '{name}' presented by {host} \
                     could not be determined: {detail}"
                );
                reported.push((name, detail));
            }
        }
        self.apply_chain_revocation(results);
    }

    /// Records revocation results for the presented chain, leaf first, as
    /// [`check_chain_revocation_from_pem`] returns them, and recomputes the
    /// grade, which a revoked certificate caps at F. The intermediates' are
    /// recorded only when there is one result for each presented certificate.
    pub fn apply_chain_revocation(&mut self, results: Vec<(RevocationStatus, Option<String>)>) {
        let mut results = results.into_iter();
        let (status, detail) = results.next().unwrap_or((RevocationStatus::Unknown, None));
        if let Some(chain) = &mut self.certificate.chain {
            if results.len() + 1 == chain.len() {
                for (entry, (status, detail)) in chain.iter_mut().skip(1).zip(results) {
                    entry.revocation_status = status;
                    entry.revocation_detail = detail;
                }
            }
        }
        self.apply_revocation(status, detail);
    }

    /// Records a revocation result obtained after the initial check (e.g.
    /// [`check_revocation_from_pem`], on demand) and recomputes the grade,
    /// which a revoked certificate caps at F.
    pub fn apply_revocation(&mut self, status: RevocationStatus, detail: Option<String>) {
        self.certificate.revocation_status = status;
        self.certificate.revocation_detail = detail;
        if self.grade.is_some() {
            let input = build_grading_input(&self.cipher, &self.certificate, self.scan.as_ref());
            self.grade = Some(grading::calculate_grade(&input));
        }
    }

    /// Reports a classical key exchange (`--pq-check`).
    ///
    /// Appends a [`SecurityWarning::ClassicalKeyExchange`] when the negotiated
    /// key exchange is known and not post-quantum
    /// ([`kex::KeyExchange::is_post_quantum`]). An unknown key exchange adds
    /// nothing, like an unknown CT status. Calling it again adds no second
    /// warning.
    ///
    /// The message says what stands in the way when it can tell: a protocol
    /// older than TLS 1.3, which no post-quantum group supports; otherwise,
    /// after [`TLS::apply_scan`] (so call it after that), a post-quantum group
    /// the scan found the server accepting, since the fix is then the
    /// server's group preference ([`kex::BROWSER_PQ_GROUP`] accepted but not
    /// chosen) or the group itself (only groups browsers do not offer).
    ///
    /// The severity is the verdict's business: Info, or Warning under
    /// [`verdict::VerdictPolicy::require_pq`].
    ///
    /// The grade is unchanged: post-quantum key exchange is still being rolled
    /// out, so its absence says where a host stands rather than that it is
    /// misconfigured.
    pub fn apply_pq_check(&mut self) {
        let Some(kex) = &self.cipher.key_exchange else {
            return;
        };
        let warnings = &mut self.certificate.security_warnings;
        if kex.is_post_quantum()
            || warnings
                .iter()
                .any(|w| matches!(w, SecurityWarning::ClassicalKeyExchange(_)))
        {
            return;
        }
        let mut message = format!(
            "Connection negotiated classical key exchange {}: traffic recorded now could be decrypted by a future quantum computer",
            kex.label()
        );
        // Every post-quantum group is TLS 1.3 only, so an older protocol is
        // the first thing to fix; otherwise the scan may name the fix.
        let hint = if self.cipher.version != "TLSv1.3" {
            Some(format!(
                "post-quantum key exchange needs TLS 1.3, and the connection used {}",
                self.cipher.version
            ))
        } else {
            self.scan.as_ref().and_then(scanned_pq_hint)
        };
        if let Some(hint) = hint {
            message.push_str("; ");
            message.push_str(&hint);
        }
        warnings.push(SecurityWarning::ClassicalKeyExchange(message));
    }

    /// Appends a [`SecurityWarning::QuantumVulnerableKey`] for the leaf and
    /// each presented intermediate whose key a quantum computer could break,
    /// with NIST's transition status for it (`--crypto-transition`, #307).
    ///
    /// The scope is that of the weak-key check: not a self-signed root the
    /// server sends, since clients use their own copy of a trust anchor, and
    /// not a key already reported as weak. Idempotent, like
    /// [`apply_pq_check`](Self::apply_pq_check); informational, so the grade
    /// and the status do not change.
    pub fn apply_crypto_transition(&mut self) {
        let warnings = &mut self.certificate.security_warnings;
        if warnings
            .iter()
            .any(|w| matches!(w, SecurityWarning::QuantumVulnerableKey(_)))
        {
            return;
        }
        let Ok(chain) = X509::stack_from_pem(self.certificate.pem.as_bytes()) else {
            return;
        };
        let Some(leaf) = chain.first() else {
            return;
        };
        if let Some(status) = quantum_transition(leaf) {
            warnings.push(SecurityWarning::QuantumVulnerableKey(format!(
                "Certificate has a quantum-vulnerable {status}"
            )));
        }
        for intermediate in presented_intermediates(leaf, &chain) {
            if let Some(status) = quantum_transition(intermediate) {
                warnings.push(SecurityWarning::QuantumVulnerableKey(format!(
                    "Intermediate certificate '{}' has a quantum-vulnerable {status}",
                    subject_display_name(intermediate)
                )));
            }
        }
    }

    /// Whether the server accepts a post-quantum key exchange, from both the
    /// negotiated connection and the scan: `Some(true)` when the connection
    /// negotiated one (which proves it, whatever the scan missed), otherwise
    /// [`probe::TlsScan::post_quantum_supported`]. `None` without a scan,
    /// unless the connection was post-quantum.
    pub fn accepts_post_quantum(&self) -> Option<bool> {
        self.pq_accepted(|_| true, probe::TlsScan::post_quantum_supported)
    }

    /// Like [`TLS::accepts_post_quantum`], for [`kex::BROWSER_PQ_GROUP`] only
    /// ([`probe::TlsScan::browser_pq_group_supported`]).
    pub fn accepts_browser_pq_group(&self) -> Option<bool> {
        self.pq_accepted(
            |k| k.group.as_deref() == Some(kex::BROWSER_PQ_GROUP),
            probe::TlsScan::browser_pq_group_supported,
        )
    }

    /// The negotiated key exchange when it is post-quantum and `matches`,
    /// else what `scanned` reads from the scan, unless the scan's "no" rests
    /// on TLS 1.3 being unsupported while the connection used it: then a
    /// probe got no answer, and it proves nothing.
    fn pq_accepted(
        &self,
        matches: impl Fn(&kex::KeyExchange) -> bool,
        scanned: impl Fn(&probe::TlsScan) -> Option<bool>,
    ) -> Option<bool> {
        let negotiated = self
            .cipher
            .key_exchange
            .as_ref()
            .is_some_and(|k| k.is_post_quantum() && matches(k));
        if negotiated {
            return Some(true);
        }
        let scan = self.scan.as_ref()?;
        let tls13_missed = self.cipher.version == "TLSv1.3"
            && !scan
                .protocols
                .iter()
                .any(|p| p.version == probe::ProtoVersion::Tls1_3 && p.supported);
        match scanned(scan) {
            Some(false) if tls13_missed => None,
            answer => answer,
        }
    }

    /// Incorporates the outcome of [`ct::check_ct_status`].
    ///
    /// A definitive answer goes through [`TLS::apply_ct`]. An `Err` ("could
    /// not check") is recorded as [`ct::CtStatus::Unknown`] — never
    /// `NotLogged` — with the reason kept in [`TLS::ct_detail`] and logged.
    pub fn apply_ct_lookup(&mut self, lookup: Result<ct::CtStatus, TLSError>) {
        match lookup {
            Ok(status) => self.apply_ct(status),
            Err(err) => {
                // The `ct` module reports these as Unknown/Certificate with a
                // self-describing message; skip the variant's generic prefix.
                let reason = match err {
                    TLSError::Unknown(msg) | TLSError::Certificate(msg) => msg,
                    other => other.to_string(),
                };
                self.apply_ct_with_reason(ct::CtStatus::Unknown, Some(reason));
            }
        }
    }

    /// Records a CT status and, for an `Unknown` one, [`TLS::ct_detail`]:
    /// `reason` (why crt.sh could not answer), then the certificate's embedded
    /// SCTs as offline evidence it was submitted — which still holds when
    /// crt.sh is down, and is why a crt.sh miss is not read as absence.
    fn apply_ct_with_reason(&mut self, ct: ct::CtStatus, reason: Option<String>) {
        let scts = self.certificate.scts.len();
        let (ct, reason) = match ct {
            ct::CtStatus::NotLogged if scts > 0 => (
                ct::CtStatus::Unknown,
                Some("crt.sh has no record of this certificate".to_string()),
            ),
            other => (other, reason),
        };
        self.ct_detail = None;
        if matches!(ct, ct::CtStatus::Unknown) {
            let evidence = (scts > 0).then(|| {
                format!("the certificate carries {scts} embedded SCT(s), so it was submitted to CT logs")
            });
            self.ct_detail = match (reason, evidence) {
                (Some(reason), Some(evidence)) => Some(format!("{reason}; {evidence}")),
                (reason, evidence) => reason.or(evidence),
            };
            if let Some(detail) = &self.ct_detail {
                warn!(
                    "CT status of {} is unknown: {detail}",
                    self.certificate.hostname
                );
            }
        }
        if matches!(ct, ct::CtStatus::NotLogged) {
            self.certificate
                .security_warnings
                .push(SecurityWarning::NotInCertificateTransparency(
                    "Certificate was not found in any public Certificate Transparency log"
                        .to_string(),
                ));
        }
        self.ct = Some(ct);
    }
}

/// The groups the legacy retry offers: the default ones first (the key share
/// goes to the first), then the post-quantum and finite-field groups browsers
/// leave out.
const LEGACY_GROUPS: &str = "?X25519MLKEM768:?X25519:?secp256r1:?X448:?secp384r1:?secp521r1:\
?SecP256r1MLKEM768:?SecP384r1MLKEM1024:?MLKEM512:?MLKEM768:?MLKEM1024:\
?ffdhe2048:?ffdhe3072:?ffdhe4096:?ffdhe6144:?ffdhe8192";

/// The cipher suites the legacy retry offers below TLS 1.3: OpenSSL's
/// defaults, in their order, then the DSS suites they leave out (#306).
///
/// Not `DEFAULT:aDSS`: `DEFAULT` is `ALL:!COMPLEMENTOFDEFAULT:!eNULL`, and a
/// suite deleted with `!` cannot be added again, so that list has no DSS
/// suite. Deleting with `-` instead leaves the same defaults, and `aDSS` then
/// appends the DSS suites (pinned by `test_legacy_cipher_list`).
pub(crate) const LEGACY_CIPHER_LIST: &str = "ALL:-COMPLEMENTOFDEFAULT:-eNULL:aDSS:!aNULL:!eNULL";

/// The groups of the retry after a reset (#316): OpenSSL 3.5's defaults, in
/// their order and tuples, with a key share for X25519 alone (the `*`). The
/// default ClientHello also has one for `X25519MLKEM768`, which takes it past
/// 1,500 bytes, two TCP segments, and some servers reset that. A server that
/// prefers ML-KEM still gets it, asking with a HelloRetryRequest, so the key
/// exchange reported does not change. An OpenSSL before 3.5 refuses the
/// list, and keeps its own defaults, which have no ML-KEM to leave out.
const SMALL_KEY_SHARE_GROUPS: &str = "?X25519MLKEM768 / ?*X25519:?secp256r1 / \
?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072";

/// [`LEGACY_GROUPS`] with the key share on X25519 alone, as
/// [`SMALL_KEY_SHARE_GROUPS`] has it: the legacy retry after a reset (#316).
/// Pinned to differ from [`LEGACY_GROUPS`] by that `*` only.
const LEGACY_GROUPS_SMALL_KEY_SHARE: &str =
    "?X25519MLKEM768:?*X25519:?secp256r1:?X448:?secp384r1:?secp521r1:\
?SecP256r1MLKEM768:?SecP384r1MLKEM1024:?MLKEM512:?MLKEM768:?MLKEM1024:\
?ffdhe2048:?ffdhe3072:?ffdhe4096:?ffdhe6144:?ffdhe8192";

/// Which ClientHello [`inspecting_handshake`] sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Attempt {
    /// Everything this OpenSSL can offer: the retry after a rejection.
    legacy: bool,
    /// A key share small enough for one TCP segment, on X25519 alone
    /// ([`SMALL_KEY_SHARE_GROUPS`]): every attempt after a reset before the
    /// server answered (#316).
    small_key_share: bool,
}

/// Connects to `addrs` and completes the inspecting handshake with `host`,
/// both within `timeout`.
///
/// Peer verification is disabled on purpose (see [`TLS::from_with_timeout`]).
/// With [`Attempt::legacy`], OpenSSL's security level is lowered to 0 so
/// protocol versions and parameters the default level refuses (TLS 1.0/1.1,
/// SHA-1 signatures, small keys) can still be negotiated, and every key
/// exchange group is offered ([`LEGACY_GROUPS`]) — only used to retry a
/// server that rejected the default handshake.
fn inspecting_handshake(
    host: &str,
    addrs: &[SocketAddr],
    timeout: Duration,
    attempt: Attempt,
) -> Result<openssl::ssl::SslStream<DeadlineStream>, TLSError> {
    use openssl::ssl::{Ssl, SslContext, SslMethod, SslVerifyMode};

    let mut context = SslContext::builder(SslMethod::tls())?;
    context.set_verify(SslVerifyMode::empty());
    if attempt.small_key_share && !attempt.legacy {
        // Best-effort, like the legacy lists.
        let _ = context.set_groups_list(SMALL_KEY_SHARE_GROUPS);
    }
    if attempt.legacy {
        context.set_security_level(0);
        // Every group, not only the browser-like defaults the first attempt
        // offers, so a server that takes only, say, SecP384r1MLKEM1024 or
        // ffdhe4096 can still be inspected. Best-effort: `?` skips a group
        // this OpenSSL lacks, and if the list is refused the defaults stay.
        // The small key share's list needs OpenSSL 3.5; refused, every group
        // is still offered.
        if !(attempt.small_key_share
            && context
                .set_groups_list(LEGACY_GROUPS_SMALL_KEY_SHARE)
                .is_ok())
        {
            let _ = context.set_groups_list(LEGACY_GROUPS);
        }
        // OpenSSL's default list leaves out the DSS suites, so a server with
        // only a DSA certificate had nothing in common with either attempt
        // and could not be inspected (#306). They go last, after the
        // defaults, so a server that takes another suite still chooses as
        // before. Best-effort, like the groups.
        let _ = context.set_cipher_list(LEGACY_CIPHER_LIST);
    }
    // Advertise HTTP/2 and HTTP/1.1 via ALPN so we can report what the
    // server negotiates. Wire format: each protocol is a length-prefixed
    // byte string. Best-effort — a server that ignores ALPN just yields
    // `None`, and a failure to set it must not abort the diagnostic.
    let _ = context.set_alpn_protos(b"\x02h2\x08http/1.1");
    let context = context.build();

    let mut connector = Ssl::new(&context)?;
    connector.set_hostname(host)?;

    let deadline = Instant::now() + timeout;
    let tcp_stream = connect_first_available(addrs, timeout)?;
    Ok(connector.connect(DeadlineStream::new(tcp_stream, deadline))?)
}

/// Whether a handshake failed because the server rejected it at the TLS
/// protocol level (an alert, or no common version/cipher) — the case a legacy
/// retry can fix. Timeouts and socket errors carry an I/O error and are not
/// retried: a second attempt would only cost another `timeout`.
fn is_protocol_rejection(err: &TLSError) -> bool {
    matches!(
        err,
        TLSError::Handshake(HandshakeError::Failure(mid)) if mid.error().io_error().is_none()
    )
}

/// Whether a handshake failed because the connection was reset, broke or
/// was closed before the server sent a byte (#316): the case a smaller
/// ClientHello can fix ([`Attempt::small_key_share`]). A close counts, since
/// a proxy in between (Docker Desktop's, for one) can turn a reset into one.
/// Once the server has answered, even with an alert, that is its answer; a
/// timeout is not retried, as it would cost the timeout again.
fn is_cut_before_answer(err: &TLSError) -> bool {
    use openssl::ssl::ErrorCode;
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    let TLSError::Handshake(HandshakeError::Failure(mid)) = err else {
        return false;
    };
    if mid.get_ref().received_any() {
        return false;
    }
    match mid.error().io_error() {
        Some(e) => matches!(
            e.kind(),
            ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof
        ),
        // A close: OpenSSL says SYSCALL with no OS error. Not its own errors,
        // such as no usable protocol or suite, which say SSL.
        None => mid.error().code() == ErrorCode::SYSCALL,
    }
}

/// Extracts the first entry from X.509 name entries and converts it to a string.
///
/// # Arguments
///
/// * `entries` - Iterator over X.509 name entries
///
/// # Returns
///
/// The first entry as a UTF-8 string, or "None" if no entries exist.
fn from_entries(mut entries: X509NameEntries) -> String {
    match entries.next() {
        None => "None".to_string(),
        // A certificate under inspection may carry non-UTF-8 name entries;
        // degrade to a lossy conversion instead of panicking on it.
        Some(x509_name_ref) => match x509_name_ref.data().to_string() {
            Ok(s) => s,
            Err(_) => String::from_utf8_lossy(x509_name_ref.data().as_slice()).into_owned(),
        },
    }
}

/// Extracts subject information from an X.509 certificate.
///
/// Parses the certificate's subject distinguished name (DN) and extracts
/// all relevant fields into a structured `Subject` object.
///
/// # Arguments
///
/// * `cert_ref` - Reference to the X.509 certificate
///
/// # Returns
///
/// A `Subject` struct containing country, state, locality, organization unit,
/// organization, and common name fields.
fn get_subject(cert_ref: &X509) -> Subject {
    let subject = cert_ref.subject_name();

    let country_or_region = from_entries(subject.entries_by_nid(Nid::COUNTRYNAME));
    let state_or_province = from_entries(subject.entries_by_nid(Nid::STATEORPROVINCENAME));
    let locality = from_entries(subject.entries_by_nid(Nid::LOCALITYNAME));
    let organization_unit = from_entries(subject.entries_by_nid(Nid::ORGANIZATIONALUNITNAME));
    let common_name = from_entries(subject.entries_by_nid(Nid::COMMONNAME));
    let organization = from_entries(subject.entries_by_nid(Nid::ORGANIZATIONNAME));

    Subject {
        country_or_region,
        state_or_province,
        locality,
        organization_unit,
        organization,
        common_name,
    }
}

/// Extracts issuer information from an X.509 certificate.
///
/// Parses the certificate's issuer distinguished name (DN) to identify
/// the Certificate Authority that issued the certificate.
///
/// # Arguments
///
/// * `cert_ref` - Reference to the X.509 certificate
///
/// # Returns
///
/// An `Issuer` struct containing the CA's country, organization, and common name.
fn get_issuer(cert_ref: &X509) -> Issuer {
    let issuer = cert_ref.issuer_name();

    let common_name = from_entries(issuer.entries_by_nid(Nid::COMMONNAME));
    let organization = from_entries(issuer.entries_by_nid(Nid::ORGANIZATIONNAME));
    let country_or_region = from_entries(issuer.entries_by_nid(Nid::COUNTRYNAME));

    Issuer {
        country_or_region,
        organization,
        common_name,
    }
}

/// Extracts comprehensive information from an X.509 certificate.
///
/// This is an internal helper function that parses all certificate metadata
/// including subject, issuer, validity dates, serial number, and SANs.
///
/// # Arguments
///
/// * `cert_ref` - Reference to the X.509 certificate
///
/// # Returns
///
/// A `CertificateInfo` struct with all extracted certificate metadata.
/// The hostname field is set to "None" and should be populated by the caller.
fn get_certificate_info(cert_ref: &X509) -> CertificateInfo {
    let mut sans = Vec::new();
    if let Some(general_names) = cert_ref.subject_alt_names() {
        for general_name in general_names {
            // Only DNS-name SANs are relevant here; other types (IP address,
            // email, URI, ...) are skipped rather than panicking.
            if let Some(dns) = general_name.dnsname() {
                sans.push(dns.to_string());
            }
        }
    }
    let usage = certext::usage(cert_ref);
    CertificateInfo {
        hostname: "None".to_string(),
        subject: get_subject(cert_ref),
        issued: get_issuer(cert_ref),
        valid_from: cert_ref.not_before().to_string(),
        valid_to: cert_ref.not_after().to_string(),
        valid_from_unix: asn1_time_to_unix(cert_ref.not_before()),
        valid_to_unix: asn1_time_to_unix(cert_ref.not_after()),
        validity_days: get_validity_days(cert_ref.not_after()),
        validity_hours: get_validity_in_hours(cert_ref.not_after()),
        is_expired: has_expired(cert_ref.not_after()),
        cert_sn: serial_hex(cert_ref),
        cert_ver: cert_ref.version().to_string(),
        cert_alg: cert_ref.signature_algorithm().object().to_string(),
        sans,
        chain: None,
        revocation_status: RevocationStatus::NotChecked,
        revocation_detail: None,
        trust: TrustStatus::Unknown,
        is_self_signed: is_self_signed_certificate(cert_ref),
        security_warnings: Vec::new(),
        cert_key_bits: 0,
        cert_key_algorithm: String::new(),
        cert_sha256: fingerprint(cert_ref, openssl::hash::MessageDigest::sha256()),
        cert_sha1: fingerprint(cert_ref, openssl::hash::MessageDigest::sha1()),
        subject_key_id: cert_ref
            .subject_key_id()
            .map(|id| bytes_to_hex_colon(id.as_slice())),
        authority_key_id: cert_ref
            .authority_key_id()
            .map(|id| bytes_to_hex_colon(id.as_slice())),
        validation_level: certext::validation_level(cert_ref),
        key_usage: usage.key_usage,
        ext_key_usage: usage.ext_key_usage,
        is_ca: usage.is_ca,
        path_len: cert_ref.pathlen(),
        ocsp_urls: cert_ref
            .ocsp_responders()
            .map(|responders| {
                responders
                    .iter()
                    .filter_map(|r| std::str::from_utf8(r.as_ref()).ok())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        ca_issuer_urls: certext::ca_issuer_urls(cert_ref),
        crl_urls: crl_urls(cert_ref),
        scts: sct::embedded_scts(cert_ref),
        pem: String::new(),
    }
}

/// Computes a certificate fingerprint as colon-separated uppercase hex.
///
/// This is the standard fingerprint representation shown by browsers and
/// `openssl x509 -fingerprint` (e.g., `AB:CD:EF:...`). Returns an empty
/// string if the digest cannot be computed.
fn fingerprint(cert_ref: &X509, digest: openssl::hash::MessageDigest) -> String {
    match cert_ref.digest(digest) {
        Ok(bytes) => bytes_to_hex_colon(&bytes),
        Err(_) => String::new(),
    }
}

/// Formats a certificate's serial number as colon-separated uppercase hex.
///
/// Serial numbers are conventionally displayed in hex (`F4:4A:01:...`) rather
/// than as the decimal value of the ASN.1 INTEGER, so this matches what a CA
/// portal, a browser's certificate viewer, or `openssl x509 -text` will show.
/// A serial of zero renders as `00`. Negative serials — malformed per RFC 5280
/// §4.1.2.2, but this is a diagnostic tool that surfaces non-conformant certs
/// rather than normalizing them — are prefixed with `-`, since `BigNum::to_vec`
/// returns only the magnitude bytes.
fn serial_hex(cert_ref: &X509) -> String {
    match cert_ref.serial_number().to_bn() {
        Ok(bn) => {
            let bytes = bn.to_vec();
            if bytes.is_empty() {
                "00".to_string()
            } else {
                let hex = bytes_to_hex_colon(&bytes);
                if bn.is_negative() {
                    format!("-{}", hex)
                } else {
                    hex
                }
            }
        }
        Err(_) => "Unknown".to_string(),
    }
}

/// Collects every URI carried in the certificate's CRL Distribution Points
/// extension, across all distribution points.
///
/// Returns an empty vector when the extension is absent or carries no URI-form
/// names — consistent with the best-effort handling used elsewhere in
/// certificate parsing. Duplicate URIs are collapsed so revocation checks don't
/// fetch the same CRL twice; the list is tiny, so the linear `contains` scan is
/// cheaper than a set.
fn crl_urls(cert_ref: &X509) -> Vec<String> {
    let mut urls = Vec::new();
    let Some(dps) = cert_ref.crl_distribution_points() else {
        return urls;
    };
    for dp in dps.iter() {
        let Some(fullname) = dp.distpoint().and_then(|dp_nm| dp_nm.fullname()) else {
            continue;
        };
        for name in fullname.iter() {
            if let Some(uri) = name.uri() {
                let uri = uri.to_string();
                if !urls.contains(&uri) {
                    urls.push(uri);
                }
            }
        }
    }
    urls
}

/// Formats bytes as colon-separated uppercase hex (e.g. `AB:CD:EF`), the
/// conventional rendering for fingerprints and key identifiers.
fn bytes_to_hex_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// Converts an ASN.1 time to a Unix timestamp (seconds since the epoch).
///
/// Returns 0 when the conversion cannot be performed, consistent with the
/// degrade-rather-than-panic handling elsewhere in certificate parsing.
fn asn1_time_to_unix(t: &Asn1TimeRef) -> i64 {
    let epoch = match Asn1Time::from_unix(0) {
        Ok(epoch) => epoch,
        Err(_) => return 0,
    };
    match epoch.diff(t) {
        Ok(diff) => i64::from(diff.days) * 86_400 + i64::from(diff.secs),
        Err(_) => {
            warn!("Failed to convert certificate timestamp");
            0
        }
    }
}

/// Computes the time remaining until certificate expiration.
///
/// Returns the openssl `TimeDiff` (days + leftover seconds, both negative when
/// already expired), or `None` if the current time or the diff cannot be
/// computed — callers degrade to zero rather than panicking.
fn validity_diff(not_after: &Asn1TimeRef) -> Option<openssl::asn1::TimeDiff> {
    let now = Asn1Time::days_from_now(0).ok()?;
    match now.diff(not_after) {
        Ok(diff) => Some(diff),
        Err(_) => {
            warn!("Failed to compute certificate validity period");
            None
        }
    }
}

/// Calculates the number of hours until certificate expiration.
///
/// Unlike `days * 24`, this includes the sub-day remainder, so a certificate
/// expiring in 10 hours reports 10 rather than 0.
///
/// # Arguments
///
/// * `not_after` - Certificate expiration timestamp
///
/// # Returns
///
/// Number of hours until expiration (negative if already expired).
fn get_validity_in_hours(not_after: &Asn1TimeRef) -> i32 {
    validity_diff(not_after)
        .map(|diff| diff.days * 24 + diff.secs / 3600)
        .unwrap_or(0)
}

/// Calculates the number of days until certificate expiration.
///
/// # Arguments
///
/// * `not_after` - Certificate expiration timestamp
///
/// # Returns
///
/// Number of days until expiration (negative if already expired).
fn get_validity_days(not_after: &Asn1TimeRef) -> i32 {
    validity_diff(not_after).map(|diff| diff.days).unwrap_or(0)
}

/// Checks whether a certificate has expired.
///
/// # Arguments
///
/// * `not_after` - Certificate expiration timestamp
///
/// # Returns
///
/// `true` if the certificate has expired, `false` otherwise.
fn has_expired(not_after: &Asn1TimeRef) -> bool {
    not_after < Asn1Time::days_from_now(0).unwrap()
}

/// Error type for TLS certificate validation failures.
#[derive(Error, Debug)]
pub enum TLSError {
    #[error("Validation error: {0}")]
    Validation(String),
    #[error("DNS resolution error: {0}")]
    DNS(String),
    #[error("Connection error: {0}")]
    Connection(#[from] std::io::Error),
    #[error("OpenSSL error: {0}")]
    OpenSSL(#[from] ErrorStack),
    #[error("TLS Handshake error: {0}")]
    Handshake(#[from] HandshakeError<DeadlineStream>),
    #[error("Certificate error: {0}")]
    Certificate(String),
    #[error("Unknown error: {0}")]
    Unknown(String),
}

/// Determines whether a certificate is self-signed.
///
/// A certificate is considered self-signed if it meets both criteria:
/// 1. The subject and issuer distinguished names are identical
/// 2. The certificate's signature can be verified using its own public key
///
/// Self-signed certificates are commonly used in testing environments or for
/// internal services, but are not suitable for production use on the public internet.
///
/// # Arguments
///
/// * `cert` - The certificate to check
///
/// # Returns
///
/// `true` if the certificate is self-signed, `false` otherwise.
///
/// # Example
///
/// ```no_run
/// use openssl::x509::X509;
/// use tlschecker::is_self_signed_certificate;
///
/// # fn example(cert: &X509) {
/// if is_self_signed_certificate(cert) {
///     println!("Warning: This is a self-signed certificate");
/// }
/// # }
/// ```
pub fn is_self_signed_certificate(cert: &X509) -> bool {
    let subject = cert.subject_name();
    let issuer = cert.issuer_name();

    // A certificate is considered self-signed if the issuer and subject are the same,
    // and the certificate's signature can be verified with its own public key.
    // `verify` returns `Ok(false)` for a signature that does not match, so
    // only `Ok(true)` proves the certificate signed itself.
    subject.try_cmp(issuer).is_ok_and(|o| o.is_eq())
        && cert
            .public_key()
            .is_ok_and(|pkey| matches!(cert.verify(&pkey), Ok(true)))
}

#[cfg(test)]
mod tests {
    /// The certificates [`crate::trusted_path`] was asked about, in every
    /// test: each test tells its own apart by their encoding.
    pub(crate) static SEARCHED: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

    use crate::grading;
    use crate::probe::ProtoVersion;
    use crate::{
        connect_first_available, resolve_addrs, CertificateInfo, Chain, Cipher, Issuer,
        RevocationStatus, SecurityWarning, Subject, TLSError, TrustStatus, TLS,
    };
    use std::net::{SocketAddr, TcpListener};
    use std::time::Duration;

    /// Binds a loopback listener and returns it with its address. The listener
    /// is never accepted from; the kernel backlog is enough for a connect to
    /// succeed, which is all these tests need.
    fn live_addr() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        (listener, addr)
    }

    /// Returns a loopback address with nothing listening on it, by binding a
    /// port and immediately releasing it. Connecting there is refused
    /// immediately rather than timing out, which is the fast-failure case
    /// multi-address connect relies on.
    fn dead_addr() -> SocketAddr {
        let (listener, addr) = live_addr();
        drop(listener);
        addr
    }

    /// Starts an in-process loopback TLS server accepting protocol versions
    /// `min..=max` (security level 0, so legacy versions are really offered)
    /// with the given OpenSSL `cipher_list`, and returns its port. It serves
    /// handshakes sequentially until the test process exits — enough for a
    /// check or a scan, without depending on any external host.
    fn spawn_tls_server(
        min: openssl::ssl::SslVersion,
        max: openssl::ssl::SslVersion,
        cipher_list: &str,
    ) -> u16 {
        use openssl::ssl::{Ssl, SslContext, SslMethod};

        let (cert, key) = make_test_x509("localhost");
        let mut ctx = SslContext::builder(SslMethod::tls_server()).unwrap();
        ctx.set_security_level(0);
        ctx.set_min_proto_version(Some(min)).unwrap();
        ctx.set_max_proto_version(Some(max)).unwrap();
        ctx.set_cipher_list(cipher_list).unwrap();
        ctx.set_certificate(&cert).unwrap();
        ctx.set_private_key(&key).unwrap();
        let ctx = ctx.build();

        let (listener, addr) = live_addr();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                if let Ok(ssl) = Ssl::new(&ctx) {
                    // Failures are expected: the scan offers versions and
                    // ciphers the server rejects, and connect_first_available
                    // opens a plain TCP connection first.
                    let _ = ssl.accept(stream);
                }
            }
        });
        addr.port()
    }

    /// The length of the first TLS record of a connection, which is the
    /// ClientHello's, read from its 5-byte header without consuming the rest.
    fn client_hello_record_length(stream: &std::net::TcpStream) -> usize {
        let mut header = [0u8; 5];
        let mut tries = 0;
        while stream.peek(&mut header).unwrap_or(0) < 5 && tries < 200 {
            std::thread::sleep(Duration::from_millis(5));
            tries += 1;
        }
        usize::from(u16::from_be_bytes([header[3], header[4]]))
    }

    /// Like `spawn_tls_server` (TLS 1.2 and 1.3), but `misbehave` runs first
    /// on each connection, with its number (from 0): `true` hands it to the
    /// TLS server, `false` drops it. Dropping a socket with unread data resets
    /// the connection. Returns the port and a count of connections.
    fn spawn_resetting_server(
        misbehave: impl Fn(usize, &std::net::TcpStream) -> bool + Send + 'static,
    ) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        spawn_resetting_server_with(|_| {}, misbehave)
    }

    /// [`spawn_resetting_server`], with the TLS server set up by `configure`.
    fn spawn_resetting_server_with(
        configure: impl FnOnce(&mut openssl::ssl::SslContextBuilder),
        misbehave: impl Fn(usize, &std::net::TcpStream) -> bool + Send + 'static,
    ) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use openssl::ssl::{Ssl, SslContext, SslMethod};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (cert, key) = make_test_x509("localhost");
        let mut ctx = SslContext::builder(SslMethod::tls_server()).unwrap();
        configure(&mut ctx);
        ctx.set_certificate(&cert).unwrap();
        ctx.set_private_key(&key).unwrap();
        let ctx = ctx.build();
        let count = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let (listener, addr) = live_addr();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let n = seen.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                if misbehave(n, &stream) {
                    if let Ok(ssl) = Ssl::new(&ctx) {
                        let _ = ssl.accept(stream);
                    }
                }
            }
        });
        (addr.port(), count)
    }

    /// #316: a reset before the server answered is retried with a smaller
    /// ClientHello, and the check goes through.
    #[test]
    fn test_reset_before_answer_is_retried_with_a_smaller_hello() {
        use std::sync::atomic::Ordering;
        let lengths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = lengths.clone();
        let (port, count) = spawn_resetting_server(move |n, stream| {
            seen.lock()
                .unwrap()
                .push(client_hello_record_length(stream));
            n > 0 // the first connection is reset
        });
        let tls = TLS::from_with_timeout(
            "127.0.0.1",
            Some(port),
            false,
            false,
            Duration::from_secs(10),
        )
        .expect("the retry goes through");
        assert_eq!(tls.certificate.hostname, "127.0.0.1");
        // OpenSSL's server prefers ML-KEM, and asks for it.
        #[cfg(ossl350)]
        assert!(
            tls.cipher
                .key_exchange
                .as_ref()
                .is_some_and(|k| k.is_post_quantum()),
            "{:?}",
            tls.cipher.key_exchange
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);
        // With the vendored OpenSSL, the default hello has an ML-KEM key share
        // (1,216 bytes) and the retry's does not.
        #[cfg(ossl350)]
        {
            let lengths = lengths.lock().unwrap();
            assert!(lengths[0] > 1400, "default hello: {lengths:?}");
            assert!(lengths[1] < 600, "retry's hello: {lengths:?}");
        }
        #[cfg(not(ossl350))]
        drop(lengths);

        // Every connection reset: one retry, then the first error.
        let (port, count) = spawn_resetting_server(|_, stream| {
            client_hello_record_length(stream);
            false
        });
        let err = TLS::from_with_timeout(
            "127.0.0.1",
            Some(port),
            false,
            false,
            Duration::from_secs(10),
        )
        .err()
        .expect("every attempt is reset");
        assert!(matches!(err, TLSError::Handshake(_)), "{err}");
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    /// #316: once the server has sent something, a reset is its answer and
    /// is not retried.
    #[test]
    fn test_reset_after_the_server_answered_is_not_retried() {
        use std::io::Write;
        use std::sync::atomic::Ordering;
        let (port, count) = spawn_resetting_server(|_, stream| {
            client_hello_record_length(stream);
            // The start of a record header, then the reset.
            let _ = (&*stream).write_all(&[0x16, 0x03]);
            std::thread::sleep(Duration::from_millis(300));
            false
        });
        let err = TLS::from_with_timeout(
            "127.0.0.1",
            Some(port),
            false,
            false,
            Duration::from_secs(10),
        )
        .err()
        .expect("the server resets");
        assert!(matches!(err, TLSError::Handshake(_)), "{err}");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    /// #316: after a reset, the legacy retry sends the small key share too.
    #[test]
    #[cfg(ossl350)]
    fn test_legacy_retry_after_a_reset_sends_the_small_key_share() {
        use openssl::ssl::SslVersion;
        let lengths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = lengths.clone();
        let (port, count) = spawn_resetting_server_with(
            |ctx| {
                ctx.set_security_level(0);
                ctx.set_min_proto_version(Some(SslVersion::TLS1)).unwrap();
                ctx.set_max_proto_version(Some(SslVersion::TLS1)).unwrap();
            },
            move |n, stream| {
                seen.lock()
                    .unwrap()
                    .push(client_hello_record_length(stream));
                n > 0
            },
        );
        let tls = TLS::from_with_timeout(
            "127.0.0.1",
            Some(port),
            false,
            false,
            Duration::from_secs(10),
        )
        .expect("the legacy retry goes through");
        assert_eq!(tls.cipher.version, "TLSv1");
        // Reset, refused at TLS 1.0, then the legacy retry.
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3);
        let lengths = lengths.lock().unwrap();
        assert!(lengths[0] > 1400, "{lengths:?}");
        assert!(lengths[1] < 600 && lengths[2] < 600, "{lengths:?}");
    }

    /// #316: a legacy retry cut short is retried with the small key share
    /// too.
    #[test]
    #[cfg(ossl350)]
    fn test_legacy_retry_cut_short_is_retried() {
        use openssl::ssl::SslVersion;
        let lengths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = lengths.clone();
        let (port, count) = spawn_resetting_server_with(
            |ctx| {
                ctx.set_security_level(0);
                ctx.set_min_proto_version(Some(SslVersion::TLS1)).unwrap();
                ctx.set_max_proto_version(Some(SslVersion::TLS1)).unwrap();
            },
            move |n, stream| {
                seen.lock()
                    .unwrap()
                    .push(client_hello_record_length(stream));
                // Refused at TLS 1.0 by the server, then reset, then served.
                n != 1
            },
        );
        let tls = TLS::from_with_timeout(
            "127.0.0.1",
            Some(port),
            false,
            false,
            Duration::from_secs(10),
        )
        .expect("the second legacy attempt goes through");
        assert_eq!(tls.cipher.version, "TLSv1");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3);
        let lengths = lengths.lock().unwrap();
        assert!(lengths[1] > 1400 && lengths[2] < 600, "{lengths:?}");
    }

    /// #316: the retries' group lists are ones this OpenSSL accepts, and the
    /// legacy one only moves the key share.
    #[test]
    #[cfg(ossl350)]
    fn test_small_key_share_groups_are_accepted() {
        for list in [
            super::SMALL_KEY_SHARE_GROUPS,
            super::LEGACY_GROUPS_SMALL_KEY_SHARE,
        ] {
            let mut ctx =
                openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls()).unwrap();
            ctx.set_groups_list(list)
                .unwrap_or_else(|e| panic!("{list}: {e}"));
        }
        assert_eq!(
            super::LEGACY_GROUPS_SMALL_KEY_SHARE.replacen("?*X25519:", "?X25519:", 1),
            super::LEGACY_GROUPS
        );
    }

    /// #316: the retry's key exchange is reported as negotiated, so that
    /// `--pq-check` (and `--require-pq`) fails rather than passes in doubt;
    /// only X25519 is in doubt, and the check warns about it on stderr.
    #[test]
    fn test_retry_reports_the_negotiated_key_exchange() {
        let (port, _) = spawn_resetting_server_with(
            |ctx| ctx.set_groups_list("X25519:P-256").unwrap(),
            |n, stream| {
                client_hello_record_length(stream);
                n > 0
            },
        );
        let tls = TLS::from_with_timeout(
            "127.0.0.1",
            Some(port),
            false,
            false,
            Duration::from_secs(10),
        )
        .expect("the retry goes through");
        assert_eq!(tls.cipher.version, "TLSv1.3");
        let mut tls = tls;
        let kex = tls.cipher.key_exchange.as_ref().expect("known");
        assert_eq!(kex.group.as_deref(), Some("x25519"), "{kex:?}");
        tls.apply_pq_check();
        assert!(tls
            .certificate
            .security_warnings
            .iter()
            .any(|w| matches!(w, SecurityWarning::ClassicalKeyExchange(_))));

        // A group the server asks for, P-256 here, it would ask for whatever
        // the hello: it stays known.
        let (port, _) = spawn_resetting_server_with(
            |ctx| ctx.set_groups_list("P-256").unwrap(),
            |n, stream| {
                client_hello_record_length(stream);
                n > 0
            },
        );
        let tls = TLS::from_with_timeout(
            "127.0.0.1",
            Some(port),
            false,
            false,
            Duration::from_secs(10),
        )
        .expect("the retry goes through");
        let kex = tls.cipher.key_exchange.expect("known");
        assert_eq!(kex.method, crate::kex::KexMethod::Ecdhe);

        // Without a reset, the same server's key exchange is known.
        let (port, _) = spawn_resetting_server_with(
            |ctx| ctx.set_groups_list("X25519:P-256").unwrap(),
            |_, _| true,
        );
        let tls = TLS::from_with_timeout(
            "127.0.0.1",
            Some(port),
            false,
            false,
            Duration::from_secs(10),
        )
        .unwrap();
        assert!(tls.cipher.key_exchange.is_some());
    }

    /// #316: a close with nothing sent is retried like a reset, since a proxy
    /// in between can turn one into the other.
    #[test]
    fn test_close_before_answer_is_retried() {
        use std::io::Read;
        let lengths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = lengths.clone();
        let (port, count) = spawn_resetting_server(move |n, stream| {
            let length = client_hello_record_length(stream);
            seen.lock().unwrap().push(length);
            if n > 0 {
                return true;
            }
            // Read it all, so that dropping the socket closes it cleanly.
            let mut hello = vec![0u8; 5 + length];
            let _ = (&*stream).read_exact(&mut hello);
            false
        });
        TLS::from_with_timeout(
            "127.0.0.1",
            Some(port),
            false,
            false,
            Duration::from_secs(10),
        )
        .expect("the retry goes through");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
        // The small key share, not the legacy retry's.
        #[cfg(ossl350)]
        {
            let lengths = lengths.lock().unwrap();
            assert!(lengths[1] < 600, "{lengths:?}");
        }
        #[cfg(not(ossl350))]
        drop(lengths);
    }

    #[test]
    fn test_reports_negotiated_protocol_not_cipher_minimum_version() {
        // ECDHE-RSA-AES128-SHA dates from TLS 1.0, so the cipher's own version
        // is "TLSv1.0" even though TLS 1.2 is what was negotiated.
        use openssl::ssl::SslVersion;
        let port = spawn_tls_server(
            SslVersion::TLS1_2,
            SslVersion::TLS1_2,
            "ECDHE-RSA-AES128-SHA",
        );

        let tls =
            TLS::from_with_timeout("127.0.0.1", Some(port), false, true, Duration::from_secs(5))
                .expect("loopback TLS 1.2 handshake");

        assert_eq!(tls.cipher.name, "ECDHE-RSA-AES128-SHA");
        assert_eq!(tls.cipher.version, "TLSv1.2");
        let protocol = &tls.grade.unwrap().categories[0];
        assert_eq!(protocol.category, "Protocol Version");
        assert_eq!(protocol.score, 80, "graded as TLS 1.2: {}", protocol.reason);
    }

    #[test]
    fn test_tls10_only_server_is_inspected() {
        // A diagnostic tool must report a legacy-only server, not fail on it.
        use openssl::ssl::SslVersion;
        let port = spawn_tls_server(SslVersion::TLS1, SslVersion::TLS1, "DEFAULT");

        let tls =
            TLS::from_with_timeout("127.0.0.1", Some(port), false, true, Duration::from_secs(5))
                .expect("a TLS 1.0-only server should still be inspected");

        assert_eq!(tls.cipher.version, "TLSv1");
        let grade = tls.grade.unwrap();
        assert!(
            grade.score <= 54,
            "TLS 1.0 caps the grade at D, got {}",
            grade.score
        );
    }

    #[test]
    fn test_scan_detects_tls10_and_tls11() {
        use openssl::ssl::SslVersion;
        let port = spawn_tls_server(SslVersion::TLS1, SslVersion::TLS1_3, "DEFAULT");

        let scan =
            crate::probe::scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_secs(5))
                .expect("loopback scan");
        let supported = |v: ProtoVersion| {
            scan.protocols
                .iter()
                .find(|p| p.version == v)
                .is_some_and(|p| p.supported)
        };

        for v in [
            ProtoVersion::Tls1_0,
            ProtoVersion::Tls1_1,
            ProtoVersion::Tls1_2,
            ProtoVersion::Tls1_3,
        ] {
            assert!(
                supported(v),
                "{v} is accepted by the server but was not detected"
            );
        }
        let sslv3 = scan
            .protocols
            .iter()
            .find(|p| p.version == ProtoVersion::Ssl3)
            .unwrap();
        assert!(
            !sslv3.tested,
            "SSLv3 is compiled out, so it cannot be probed"
        );
        let tls10 = scan
            .protocols
            .iter()
            .find(|p| p.version == ProtoVersion::Tls1_0)
            .unwrap();
        assert!(
            tls10.ciphers.iter().any(|c| c == "ECDHE-RSA-AES128-SHA"),
            "TLS 1.0 ciphers should be enumerated: {:?}",
            tls10.ciphers
        );
    }

    #[test]
    fn test_resolve_addrs_returns_loopback() {
        let addrs = resolve_addrs("127.0.0.1", 443).expect("loopback resolves");
        assert_eq!(addrs, vec!["127.0.0.1:443".parse::<SocketAddr>().unwrap()]);
    }

    /// Network test: `to_socket_addrs` calls the system resolver, so this is
    /// gated like the other network tests. It is not merely slow — a resolver
    /// that hijacks NXDOMAIN (ISP "search assist", captive portals, corporate
    /// wildcard DNS) answers `.invalid` with a real address and fails the
    /// assertion, which would make `cargo test` red because of the tester's
    /// network rather than the code.
    #[test]
    #[ignore]
    fn test_resolve_addrs_unresolvable_host_errors() {
        // `.invalid` is reserved by RFC 2606 and must never resolve.
        let err = resolve_addrs("nonexistent.invalid", 443);
        assert!(err.is_err(), "reserved .invalid TLD must not resolve");
    }

    #[test]
    fn test_connect_uses_first_reachable_address() {
        let (_listener, live) = live_addr();
        let dead = dead_addr();

        // The reachable address is deliberately last: taking only the first
        // resolved address (the old behaviour) would fail here.
        let stream = connect_first_available(&[dead, live], Duration::from_secs(5))
            .expect("should fall through to the reachable address");
        assert_eq!(stream.peer_addr().unwrap(), live);
    }

    #[test]
    fn test_connect_prefers_earlier_address_when_reachable() {
        let (_first, first_addr) = live_addr();
        let (_second, second_addr) = live_addr();

        let stream = connect_first_available(&[first_addr, second_addr], Duration::from_secs(5))
            .expect("first address is reachable");
        assert_eq!(
            stream.peer_addr().unwrap(),
            first_addr,
            "resolution order must be preserved"
        );
    }

    #[test]
    fn test_connect_all_addresses_fail_reports_connection_error() {
        let addrs = [dead_addr(), dead_addr()];
        let err = connect_first_available(&addrs, Duration::from_secs(5))
            .expect_err("no address is reachable");
        assert!(
            matches!(err, TLSError::Connection(_)),
            "expected a connection error, got {err:?}"
        );
    }

    #[test]
    fn test_connect_with_no_addresses_errors() {
        let err = connect_first_available(&[], Duration::from_secs(5))
            .expect_err("nothing to connect to");
        assert!(matches!(err, TLSError::Connection(_)));
    }

    /// Creates a synthetic TLS struct for offline testing.
    /// No network connection needed — all fields are populated with realistic data.
    pub(crate) fn make_test_tls() -> TLS {
        TLS {
            cipher: Cipher {
                name: "TLS_AES_256_GCM_SHA384".to_string(),
                version: "TLSv1.3".to_string(),
                bits: 256,
                alpn: Some("h2".to_string()),
                key_exchange: Some(crate::kex::KeyExchange {
                    method: crate::kex::KexMethod::MlKem,
                    group: Some("X25519MLKEM768".to_string()),
                    bits: None,
                    dh_prime: None,
                }),
            },
            certificate: CertificateInfo {
                hostname: "test.example.com".to_string(),
                subject: Subject {
                    country_or_region: "US".to_string(),
                    state_or_province: "California".to_string(),
                    locality: "San Francisco".to_string(),
                    organization_unit: "Engineering".to_string(),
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
                chain: Some(vec![Chain {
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
                cert_sha256: "AB:CD".to_string(),
                cert_sha1: "12:34".to_string(),
                subject_key_id: Some("AA:BB".to_string()),
                authority_key_id: Some("CC:DD".to_string()),
                validation_level: Some("DV".to_string()),
                key_usage: vec!["digitalSignature".to_string()],
                ext_key_usage: vec!["serverAuth".to_string()],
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

    /// Creates a synthetic TLS struct with a grade for offline testing.
    fn make_test_tls_with_grade() -> TLS {
        let mut tls = make_test_tls();
        let input = grading::GradingInput {
            protocol_version: tls.cipher.version.clone(),
            cipher_name: tls.cipher.name.clone(),
            cipher_bits: tls.cipher.bits,
            key_exchange: tls.cipher.key_exchange.clone(),
            cert_key_bits: tls.certificate.cert_key_bits,
            cert_key_algorithm: tls.certificate.cert_key_algorithm.clone(),
            is_expired: tls.certificate.is_expired,
            is_self_signed: tls.certificate.is_self_signed,
            has_incomplete_chain: false,
            has_weak_signature: false,
            has_weak_key: false,
            has_hostname_mismatch: false,
            has_invalid_chain_signature: false,
            supports_obsolete_protocol: false,
            accepts_weak_cipher: false,
            accepts_weak_key_exchange: false,
            is_revoked: false,
            is_untrusted: false,
            trust_unknown: false,
        };
        tls.grade = Some(grading::calculate_grade(&input));
        tls
    }

    // ── Integration tests (network-dependent, run with: cargo test -- --ignored) ──

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_check_tls_for_valid_host() {
        let host = "google.com";
        // Check without revocation checking
        let tls_result = TLS::from(host, None, true, false).unwrap();

        assert!(!tls_result.certificate.is_expired);
        assert_eq!(tls_result.certificate.hostname, host);
        assert_eq!(
            tls_result.certificate.revocation_status,
            RevocationStatus::Good
        );
    }

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_alpn_negotiated_with_google() {
        let tls_result = TLS::from("google.com", None, false, false).unwrap();
        // google.com supports HTTP/2, so ALPN should select "h2". Tolerate
        // "http/1.1" in case of an intermediary, but it must be populated.
        let alpn = tls_result.cipher.alpn.expect("ALPN should be negotiated");
        assert!(
            alpn == "h2" || alpn == "http/1.1",
            "unexpected ALPN protocol: {alpn}"
        );
    }

    #[test]
    #[ignore] // requires network + a system trust store: connects to google.com
    fn test_trust_valid_host_is_trusted() {
        let tls_result = TLS::from("google.com", None, false, false).unwrap();
        // On a machine with a CA bundle this is Trusted; tolerate Unknown so the
        // test doesn't fail in a bare container without system roots.
        assert!(
            matches!(
                tls_result.certificate.trust,
                TrustStatus::Trusted | TrustStatus::Unknown
            ),
            "expected Trusted/Unknown, got {:?}",
            tls_result.certificate.trust
        );
    }

    #[test]
    #[ignore] // requires network: connects to untrusted-root.badssl.com
    fn test_trust_untrusted_host_reports_untrusted() {
        let tls_result = TLS::from("untrusted-root.badssl.com", None, false, false).unwrap();
        // Tolerate Unknown (no system roots) but never claim Trusted.
        assert!(
            !matches!(tls_result.certificate.trust, TrustStatus::Trusted),
            "an untrusted-root host must not be reported Trusted, got {:?}",
            tls_result.certificate.trust
        );
    }

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_check_tls_with_revocation() {
        // This test depends on external services, so we'll just check that it runs
        // without error and returns a valid status (not specifically which status)
        let host = "google.com";
        let tls_result = TLS::from(host, None, true, false).unwrap();

        // Good/Unknown are both acceptable (external OCSP responders can be
        // unreliable) and Revoked would be surprising but is tolerated; only
        // NotChecked is wrong, since checking was requested.
        assert!(
            !matches!(
                tls_result.certificate.revocation_status,
                RevocationStatus::NotChecked
            ),
            "Revocation status should not be NotChecked when enabled"
        );
    }

    #[test]
    #[ignore] // requires network: connects to expired.badssl.com
    fn test_check_tls_expired_host() {
        let host = "expired.badssl.com";
        let tls_result = TLS::from(host, None, false, false).unwrap();

        assert!(tls_result.certificate.is_expired);
        assert!(tls_result.certificate.validity_days < 0);
        assert_eq!(tls_result.certificate.hostname, host);
    }

    #[test]
    #[ignore] // requires network: connects to revoked.badssl.com
    fn test_check_revoked_host() {
        // NOTE: This test may be flaky due to external service dependencies
        // Test that the revoked.badssl.com host returns a revoked status
        // If the OCSP responder is unavailable, this might return Unknown instead
        let host = "revoked.badssl.com";

        match TLS::from(host, None, true, false) {
            Ok(tls_result) => {
                // The badssl.com site should either show as revoked or unknown
                // depending on whether the OCSP responder is working
                match tls_result.certificate.revocation_status {
                    RevocationStatus::Revoked(_) => {
                        // This is the expected result
                    }
                    RevocationStatus::Unknown => {
                        // This is acceptable if the OCSP responder is unavailable
                        println!("Warning: revoked.badssl.com showed as Unknown, not Revoked. OCSP responder may be unavailable.");
                    }
                    status => {
                        // Any other status would be unexpected
                        panic!(
                            "Expected Revoked or Unknown status for revoked.badssl.com, got {:?}",
                            status
                        );
                    }
                }
            }
            Err(err) => {
                // It's okay if the connection fails (certificate rejected)
                assert!(
                    matches!(err, TLSError::Certificate(_)),
                    "Expected certificate error, got: {:?}",
                    err
                );
            }
        }
    }

    #[test]
    fn test_empty_hostname() {
        let host = "";
        let result = TLS::from(host, None, false, false).err().unwrap();
        assert!(matches!(result, TLSError::Validation(msg) if msg == "Hostname cannot be empty"));
    }

    #[test]
    fn test_whitespace_hostname() {
        let host = "  ";
        let result = TLS::from(host, None, false, false).err().unwrap();
        assert!(matches!(result, TLSError::Validation(msg) if msg == "Hostname cannot be empty"));
    }

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_combined_revocation_checking() {
        // This test checks that the combined revocation checking function works correctly
        // It depends on external services, so we'll just test that it doesn't error out
        // rather than checking specific result values

        let host = "google.com";
        match TLS::from(host, None, true, false) {
            Ok(tls_result) => {
                // Just check that we get a valid status type
                match tls_result.certificate.revocation_status {
                    RevocationStatus::Good | RevocationStatus::Unknown => {
                        // Either is acceptable since external services might be unreliable
                    }
                    RevocationStatus::Revoked(_) => {
                        // This would be unexpected for google.com - log it
                        println!("Unexpected RevocationStatus::Revoked for google.com");
                    }
                    RevocationStatus::NotChecked => {
                        // This should not happen since we requested checking
                        panic!("Revocation status should not be NotChecked when enabled");
                    }
                }
            }
            Err(e) => {
                // Connection error - this is unexpected but could happen
                println!("Connection error to google.com: {}", e);
            }
        }
    }

    #[test]
    #[ignore] // requires network: connects to digicert.com
    fn test_crl_distribution_point_parsing() {
        // Try to connect to a site that definitely has CRL distribution points
        // We'll use digicert.com as they're a major CA and likely have proper CRLs
        let host = "digicert.com";
        match TLS::from(host, None, true, false) {
            Ok(tls_result) => {
                // The test passes if we get any valid status
                match tls_result.certificate.revocation_status {
                    RevocationStatus::Good
                    | RevocationStatus::Unknown
                    | RevocationStatus::Revoked(_) => {
                        // Any of these is acceptable
                    }
                    RevocationStatus::NotChecked => {
                        // This should not happen since we requested checking
                        panic!("Revocation status should not be NotChecked when enabled");
                    }
                }
            }
            Err(e) => {
                // Connection error - this is unexpected but could happen
                println!("Connection error to digicert.com: {}", e);
            }
        }
    }

    #[test]
    #[ignore] // requires network: connects to revoked.badssl.com
    fn test_revoked_cert_detection() {
        // Try to test with a known revoked certificate
        // badssl.com provides a revoked certificate test site
        let host = "revoked.badssl.com";

        match TLS::from(host, None, true, false) {
            Ok(tls_result) => {
                // The certificate should either be detected as revoked or unknown
                // depending on whether the revocation checking services are available
                match tls_result.certificate.revocation_status {
                    RevocationStatus::Revoked(_) => {
                        // This is the expected result
                    }
                    RevocationStatus::Unknown => {
                        // This is acceptable if the revocation services are unavailable
                        println!("Warning: revoked.badssl.com showed as Unknown, not Revoked");
                    }
                    status => {
                        // Any other status would be unexpected
                        panic!(
                            "Expected Revoked or Unknown status for revoked.badssl.com, got {:?}",
                            status
                        );
                    }
                }
            }
            Err(err) => {
                // It's okay if the connection fails (certificate rejected)
                assert!(
                    matches!(err, TLSError::Certificate(_)),
                    "Expected certificate error, got: {:?}",
                    err
                );
            }
        }
    }

    // ── Grading flag tests (offline) ──────────────────────────────────

    #[test]
    fn test_tls_with_grading_has_grade() {
        let tls_result = make_test_tls_with_grade();
        assert!(tls_result.grade.is_some());
        let grade = tls_result.grade.unwrap();
        assert!(
            ["A+", "A", "B"].contains(&grade.grade.as_str()),
            "Expected A+, A, or B, got {}",
            grade.grade
        );
        assert!(grade.score >= 70);
        assert_eq!(grade.categories.len(), 5);
    }

    #[test]
    fn test_tls_without_grading_has_no_grade() {
        let tls_result = make_test_tls();
        assert!(tls_result.grade.is_none());
    }

    // ── Cipher / key info tests (offline) ─────────────────────────────

    #[test]
    fn test_cipher_bits_populated() {
        let tls_result = make_test_tls();
        assert!(
            tls_result.cipher.bits > 0,
            "Expected cipher bits > 0, got {}",
            tls_result.cipher.bits
        );
    }

    #[test]
    fn test_cert_key_info_populated() {
        let tls_result = make_test_tls();
        assert!(
            tls_result.certificate.cert_key_bits > 0,
            "Expected cert_key_bits > 0, got {}",
            tls_result.certificate.cert_key_bits
        );
        assert!(
            !tls_result.certificate.cert_key_algorithm.is_empty(),
            "Expected non-empty cert_key_algorithm"
        );
    }

    // ── is_weak_algorithm tests ──────────────────────────────────────

    #[test]
    fn test_is_weak_algorithm_sha1() {
        assert!(super::is_weak_algorithm("sha1WithRSAEncryption"));
        assert!(super::is_weak_algorithm("SHA1withECDSA"));
    }

    #[test]
    fn test_is_weak_algorithm_md5() {
        assert!(super::is_weak_algorithm("md5WithRSAEncryption"));
        assert!(super::is_weak_algorithm("MD5withRSA"));
    }

    #[test]
    fn test_is_weak_algorithm_oids() {
        // sha1WithRSAEncryption OID
        assert!(super::is_weak_algorithm("1.2.840.113549.1.1.5"));
        // md5WithRSAEncryption OID
        assert!(super::is_weak_algorithm("1.2.840.113549.1.1.4"));
        // dsaWithSHA1 OID
        assert!(super::is_weak_algorithm("1.2.840.10040.4.3"));
    }

    /// #306: DSA signatures are weak with any digest, by name or by OID; the
    /// ECDSA and RSA ones next to them are not.
    #[test]
    fn test_is_weak_algorithm_dsa() {
        for name in [
            "dsa_with_SHA224",
            "dsa_with_SHA256",
            "dsa_with_SHA384",
            "dsa_with_SHA512",
            "dsa_with_SHA3-256",
            "dsaWithSHA1",
            "2.16.840.1.101.3.4.3.2",
            "2.16.840.1.101.3.4.3.8",
        ] {
            assert!(super::is_weak_algorithm(name), "{name}");
        }
        for name in [
            "ecdsa-with-SHA256",
            "ecdsa_with_SHA3-256",
            "RSA-SHA3-256",
            "2.16.840.1.101.3.4.3.10", // ecdsa_with_SHA3-256
            "2.16.840.1.101.3.4.3.14", // RSA-SHA3-256
            "ED25519",
        ] {
            assert!(!super::is_weak_algorithm(name), "{name}");
        }
    }

    /// The names OpenSSL gives the DSA signature algorithms are the ones
    /// `is_weak_algorithm` expects.
    #[test]
    #[cfg(ossl350)] // kex::tests::self_signed
    fn test_dsa_signature_names_from_openssl() {
        use openssl::hash::MessageDigest;

        let key = PKey::from_dsa(openssl::dsa::Dsa::generate(2048).unwrap()).unwrap();
        for digest in [MessageDigest::sha224(), MessageDigest::sha256()] {
            let cert = crate::kex::tests::self_signed(&key, digest);
            let name = cert.signature_algorithm().object().to_string();
            assert!(super::is_weak_algorithm(&name), "{name}");
        }
    }

    /// #306: the legacy retry offers OpenSSL's default suites, in their order,
    /// then the DSS ones.
    #[test]
    fn test_legacy_cipher_list() {
        use foreign_types::ForeignTypeRef;
        use openssl::ssl::{SslCipher, SslContext, SslMethod};
        use openssl::stack::StackRef;

        extern "C" {
            fn SSL_CTX_get_ciphers(
                ctx: *const openssl_sys::SSL_CTX,
            ) -> *mut openssl_sys::stack_st_SSL_CIPHER;
        }
        let names = |list: Option<&str>| -> Vec<String> {
            let mut builder = SslContext::builder(SslMethod::tls()).unwrap();
            builder.set_security_level(0);
            if let Some(list) = list {
                builder.set_cipher_list(list).unwrap();
            }
            let context = builder.build();
            // SAFETY: the context is live; the stack it returns is its own
            // and is only read while the context is.
            let stack =
                unsafe { StackRef::<SslCipher>::from_ptr(SSL_CTX_get_ciphers(context.as_ptr())) };
            stack.iter().map(|c| c.name().to_string()).collect()
        };
        let default = names(None);
        let legacy = names(Some(super::LEGACY_CIPHER_LIST));
        let (dss, rest): (Vec<_>, Vec<_>) =
            legacy.iter().cloned().partition(|n| n.contains("-DSS-"));
        assert_eq!(rest, default, "the defaults, in their order");
        assert!(!dss.is_empty() && default.iter().all(|n| !n.contains("-DSS-")));
        assert!(
            dss.contains(&"DHE-DSS-AES128-GCM-SHA256".to_string()),
            "{dss:?}"
        );
        assert_eq!(legacy[default.len()..], dss[..], "the DSS suites come last");
    }

    #[test]
    fn test_is_not_weak_algorithm() {
        assert!(!super::is_weak_algorithm("sha256WithRSAEncryption"));
        assert!(!super::is_weak_algorithm("sha384WithRSAEncryption"));
        assert!(!super::is_weak_algorithm("sha512WithRSAEncryption"));
        assert!(!super::is_weak_algorithm("ecdsa-with-SHA256"));
        assert!(!super::is_weak_algorithm("ecdsa-with-SHA384"));
    }

    // ── find_issuer_cert tests ───────────────────────────────────────

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_find_issuer_cert_in_real_chain() {
        // Use a real certificate chain from google.com
        let host = "google.com";
        let tls_result = TLS::from(host, None, false, false).unwrap();
        let chain = tls_result.certificate.chain.as_ref().unwrap();
        assert!(
            chain.len() >= 2,
            "Expected at least 2 certs in chain, got {}",
            chain.len()
        );
    }

    #[test]
    fn test_find_issuer_cert_prefers_key_id_over_name() {
        use openssl::x509::extension::{
            AuthorityKeyIdentifier, BasicConstraints, SubjectKeyIdentifier,
        };

        // A real CA carrying a Subject Key Identifier.
        let (ca_key, ca_cert) = {
            let rsa = Rsa::generate(2048).unwrap();
            let key = PKey::from_rsa(rsa).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "Shared CA Name")
                .unwrap();
            let name = name.build();
            let mut b = X509Builder::new().unwrap();
            b.set_version(2).unwrap();
            let mut serial = BigNum::new().unwrap();
            serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();
            b.set_serial_number(&serial.to_asn1_integer().unwrap())
                .unwrap();
            b.set_subject_name(&name).unwrap();
            b.set_issuer_name(&name).unwrap();
            b.set_pubkey(&key).unwrap();
            b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            b.set_not_after(&Asn1Time::days_from_now(3650).unwrap())
                .unwrap();
            b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            let ctx = b.x509v3_context(None, None);
            let skid = SubjectKeyIdentifier::new().build(&ctx).unwrap();
            b.append_extension(skid).unwrap();
            b.sign(&key, MessageDigest::sha256()).unwrap();
            (key, b.build())
        };

        // A leaf whose Authority Key Identifier points at that CA's SKI.
        let leaf = {
            let rsa = Rsa::generate(2048).unwrap();
            let key = PKey::from_rsa(rsa).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "leaf.example.com")
                .unwrap();
            let name = name.build();
            let mut b = X509Builder::new().unwrap();
            b.set_version(2).unwrap();
            let mut serial = BigNum::new().unwrap();
            serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();
            b.set_serial_number(&serial.to_asn1_integer().unwrap())
                .unwrap();
            b.set_subject_name(&name).unwrap();
            b.set_issuer_name(ca_cert.subject_name()).unwrap();
            b.set_pubkey(&key).unwrap();
            b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            b.set_not_after(&Asn1Time::days_from_now(365).unwrap())
                .unwrap();
            let ctx = b.x509v3_context(Some(&ca_cert), None);
            let akid = AuthorityKeyIdentifier::new()
                .keyid(true)
                .build(&ctx)
                .unwrap();
            b.append_extension(akid).unwrap();
            b.sign(&ca_key, MessageDigest::sha256()).unwrap();
            b.build()
        };

        // A decoy sharing the CA's subject *name* but a different key (hence a
        // different/absent SKI). Placed first so a name-only match would pick it.
        let (decoy, _) = make_test_x509("Shared CA Name");

        let chain = [decoy.clone(), ca_cert.clone()];
        let found = super::find_issuer_cert(&leaf, &chain).expect("issuer should be found");
        // AKI→SKI must select the real CA, not the same-named decoy.
        assert_eq!(
            found.digest(MessageDigest::sha256()).unwrap().to_vec(),
            ca_cert.digest(MessageDigest::sha256()).unwrap().to_vec(),
            "find_issuer_cert should prefer the key-id match over the name match"
        );
    }

    // ── analyze_certificate_chain tests ──────────────────────────────

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_analyze_chain_valid_cert_no_warnings() {
        let host = "google.com";
        let tls_result = TLS::from(host, None, false, false).unwrap();
        // google.com should have no security warnings
        assert!(
            tls_result.certificate.security_warnings.is_empty(),
            "Expected no security warnings for google.com, got {:?}",
            tls_result.certificate.security_warnings
        );
    }

    // ── TLS struct serialization tests (offline) ────────────────────

    #[test]
    fn test_tls_json_serialization() {
        let tls_result = make_test_tls();
        let json = serde_json::to_string(&tls_result).unwrap();
        assert!(json.contains("test.example.com"));
        assert!(json.contains("cipher"));
        assert!(json.contains("\"bits\":256"));
        assert!(json.contains("cert_key_bits"));
        assert!(json.contains("cert_key_algorithm"));
        // grade should not appear when None (skip_serializing_if)
        assert!(!json.contains("grade"));
    }

    #[test]
    fn test_tls_json_serialization_with_grade() {
        let tls_result = make_test_tls_with_grade();
        let json = serde_json::to_string(&tls_result).unwrap();
        assert!(json.contains("grade"));
        assert!(json.contains("score"));
        assert!(json.contains("categories"));
    }

    #[test]
    fn test_tls_json_deserialization_roundtrip() {
        let tls_result = make_test_tls();
        let json = serde_json::to_string(&tls_result).unwrap();
        let deserialized: TLS = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.certificate.hostname, "test.example.com");
        assert_eq!(deserialized.cipher.name, tls_result.cipher.name);
        assert_eq!(deserialized.cipher.bits, tls_result.cipher.bits);
        assert_eq!(
            deserialized.certificate.cert_key_bits,
            tls_result.certificate.cert_key_bits
        );
    }

    // ── RevocationStatus default ─────────────────────────────────────

    #[test]
    fn test_revocation_status_default() {
        let status = RevocationStatus::default();
        assert_eq!(status, RevocationStatus::NotChecked);
    }

    // ── TLSError variants ────────────────────────────────────────────

    #[test]
    fn test_tls_error_display() {
        let err = TLSError::Validation("empty host".to_string());
        assert_eq!(format!("{}", err), "Validation error: empty host");

        let err = TLSError::DNS("not found".to_string());
        assert_eq!(format!("{}", err), "DNS resolution error: not found");

        let err = TLSError::Certificate("bad cert".to_string());
        assert_eq!(format!("{}", err), "Certificate error: bad cert");

        let err = TLSError::Unknown("something".to_string());
        assert_eq!(format!("{}", err), "Unknown error: something");

        let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        let err = TLSError::Connection(io_err);
        assert!(format!("{}", err).contains("refused"));
    }

    // ── Certificate info via TLS::from ───────────────────────────────

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_valid_cert_has_sans() {
        let host = "google.com";
        let tls_result = TLS::from(host, None, false, false).unwrap();
        assert!(
            !tls_result.certificate.sans.is_empty(),
            "Expected SANs for google.com"
        );
    }

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_valid_cert_has_chain() {
        let host = "google.com";
        let tls_result = TLS::from(host, None, false, false).unwrap();
        let chain = tls_result.certificate.chain.as_ref().unwrap();
        assert!(!chain.is_empty(), "Expected non-empty chain for google.com");
        // Each chain cert should have non-empty fields
        for c in chain {
            assert!(!c.subject.is_empty());
            assert!(!c.issuer.is_empty());
            assert!(!c.signature_algorithm.is_empty());
        }
    }

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_valid_cert_has_issuer_info() {
        let host = "google.com";
        let tls_result = TLS::from(host, None, false, false).unwrap();
        assert!(
            tls_result.certificate.issued.organization != "None",
            "Expected issuer organization for google.com"
        );
    }

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_valid_cert_not_expired() {
        let host = "google.com";
        let tls_result = TLS::from(host, None, false, false).unwrap();
        assert!(!tls_result.certificate.is_expired);
        assert!(tls_result.certificate.validity_days > 0);
        assert!(tls_result.certificate.validity_hours > 0);
        // Hours include the sub-day remainder, so they fall between the whole
        // days and the next full day.
        let days = tls_result.certificate.validity_days;
        let hours = tls_result.certificate.validity_hours;
        assert!(hours >= days * 24 && hours < (days + 1) * 24);
    }

    #[test]
    #[ignore] // requires network: connects to expired.badssl.com
    fn test_expired_cert_has_negative_days() {
        let host = "expired.badssl.com";
        let tls_result = TLS::from(host, None, false, false).unwrap();
        assert!(tls_result.certificate.is_expired);
        assert!(tls_result.certificate.validity_days < 0);
        assert!(tls_result.certificate.validity_hours < 0);
    }

    // ── In-memory X509 helpers and chain analysis tests (offline) ────

    use openssl::asn1::Asn1Time;
    use openssl::bn::{BigNum, MsbOption};
    use openssl::hash::MessageDigest;
    use openssl::pkey::{PKey, Private};
    use openssl::rsa::Rsa;
    use openssl::x509::{X509Builder, X509NameBuilder, X509};

    /// Creates a self-signed X509 certificate with the given CN.
    fn make_test_x509(common_name: &str) -> (X509, PKey<Private>) {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, common_name)
            .unwrap();
        let name = name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();

        (builder.build(), pkey)
    }

    /// Builds a self-signed cert with a caller-chosen serial number, so serial
    /// formatting can be asserted against a known value.
    fn make_test_x509_with_serial(serial_hex_str: &str) -> X509 {
        let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "serial.example.com")
            .unwrap();
        let name = name.build();

        let serial = BigNum::from_hex_str(serial_hex_str).unwrap();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    /// Wraps URIs into a DER `CRLDistributionPoints` value:
    /// `SEQUENCE OF DistributionPoint { [0] { [0] { [6] IA5String } } }`.
    fn crl_dp_der(urls: &[&str]) -> Vec<u8> {
        use crate::memory::tests::tlv;
        let point = |url: &&str| {
            let full_name = tlv(0xA0, &tlv(0x86, url.as_bytes()));
            tlv(0x30, &tlv(0xA0, &full_name))
        };
        tlv(0x30, &urls.iter().flat_map(point).collect::<Vec<u8>>())
    }

    /// The same for a DER `AuthorityInfoAccess` value naming OCSP responders:
    /// `SEQUENCE OF AccessDescription { id-ad-ocsp, [6] IA5String }`.
    fn ocsp_aia_der(urls: &[&str]) -> Vec<u8> {
        use crate::memory::tests::tlv;
        let id_ad_ocsp = tlv(6, &[0x2b, 6, 1, 5, 5, 7, 0x30, 1]);
        let access = |url: &&str| {
            let responder = tlv(0x86, url.as_bytes());
            tlv(0x30, &[&id_ad_ocsp[..], &responder].concat())
        };
        tlv(0x30, &urls.iter().flat_map(access).collect::<Vec<u8>>())
    }

    /// Builds a self-signed cert carrying a CRL Distribution Points extension
    /// for the given URLs (none when `urls` is empty).
    fn make_test_x509_with_crl_dps(urls: &[&str]) -> X509 {
        use openssl::asn1::{Asn1Object, Asn1OctetString};
        use openssl::x509::X509Extension;

        let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "crl.example.com")
            .unwrap();
        let name = name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        // It is its own issuer when a test checks its revocation.
        builder
            .append_extension(
                openssl::x509::extension::BasicConstraints::new()
                    .ca()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        if !urls.is_empty() {
            let obj = Asn1Object::from_str("2.5.29.31").unwrap(); // cRLDistributionPoints
            let value = Asn1OctetString::new_from_bytes(&crl_dp_der(urls)).unwrap();
            builder
                .append_extension(X509Extension::new_from_der(&obj, false, &value).unwrap())
                .unwrap();
        }
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    #[test]
    fn test_serial_hex_uses_colon_separated_uppercase_hex() {
        // The serial carried by the *.tools.walmartdigital.cl leaf.
        let cert = make_test_x509_with_serial("F44A01829C08CF4D13D188A939D27103");
        assert_eq!(
            super::serial_hex(&cert),
            "F4:4A:01:82:9C:08:CF:4D:13:D1:88:A9:39:D2:71:03"
        );
    }

    #[test]
    fn test_serial_hex_short_and_zero_serials() {
        assert_eq!(super::serial_hex(&make_test_x509_with_serial("01")), "01");
        // A zero serial has no magnitude bytes; it must still render as a byte.
        assert_eq!(super::serial_hex(&make_test_x509_with_serial("00")), "00");
    }

    #[test]
    fn test_serial_hex_negative_serial_keeps_sign() {
        // Non-conformant per RFC 5280, but the tool inspects rather than
        // normalizes: the magnitude must not read as a positive serial.
        let cert = make_test_x509_with_serial("-1A2B");
        assert_eq!(super::serial_hex(&cert), "-1A:2B");
    }

    #[test]
    fn test_crl_urls_collects_every_distribution_point() {
        let cert = make_test_x509_with_crl_dps(&[
            "http://c.pki.example/we1/a.crl",
            "http://c.pki.example/we1/b.crl",
        ]);
        assert_eq!(
            super::crl_urls(&cert),
            vec![
                "http://c.pki.example/we1/a.crl".to_string(),
                "http://c.pki.example/we1/b.crl".to_string()
            ]
        );
    }

    #[test]
    fn test_crl_urls_absent_extension() {
        assert!(super::crl_urls(&make_test_x509_with_crl_dps(&[])).is_empty());
    }

    #[test]
    fn test_crl_urls_deduplicates_repeated_uris() {
        let cert = make_test_x509_with_crl_dps(&[
            "http://c.pki.example/we1/a.crl",
            "http://c.pki.example/we1/a.crl",
        ]);
        assert_eq!(
            super::crl_urls(&cert),
            vec!["http://c.pki.example/we1/a.crl".to_string()]
        );
    }

    #[test]
    fn test_certificate_info_carries_revocation_urls() {
        let cert = make_test_x509_with_crl_dps(&["http://c.pki.example/we1/a.crl"]);
        let info = super::get_certificate_info(&cert);
        assert_eq!(info.crl_urls, vec!["http://c.pki.example/we1/a.crl"]);
        // No AIA on this synthetic cert, so both AIA-derived lists stay empty.
        assert!(info.ocsp_urls.is_empty());
        assert!(info.ca_issuer_urls.is_empty());
    }

    /// Builds a signed CRL whose `nextUpdate` is `next_update_offset_secs`
    /// from now (negative = already stale). The builder requires an AKID,
    /// a CRL number, and at least one revoked entry, so those are included.
    fn make_test_crl(next_update_offset_secs: i64) -> openssl::x509::X509Crl {
        let (issuer_cert, issuer_key) = make_test_x509("Test CA");
        make_test_crl_signed_by(next_update_offset_secs, &issuer_cert, &issuer_key)
    }

    /// Like [`make_test_crl`], but naming `issuer_cert` as the CRL issuer and
    /// signing with `signing_key` — which need not be `issuer_cert`'s key, so
    /// a forged CRL can be built.
    fn make_test_crl_signed_by(
        next_update_offset_secs: i64,
        issuer_cert: &X509,
        signing_key: &PKey<Private>,
    ) -> openssl::x509::X509Crl {
        use openssl::x509::extension::AuthorityKeyIdentifier;
        use openssl::x509::{CrlNumber, X509CrlBuilder, X509RevokedBuilder};

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let mut revoked = X509RevokedBuilder::new().unwrap();
        revoked
            .set_serial_number(&BigNum::from_u32(1024).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        revoked
            .set_revocation_date(&Asn1Time::from_unix(now - 86_400).unwrap())
            .unwrap();

        let dummy = X509Builder::new().unwrap();
        let ctx = dummy.x509v3_context(Some(issuer_cert.as_ref()), None);
        let aki = AuthorityKeyIdentifier::new()
            .issuer(true)
            .build(&ctx)
            .unwrap();
        let crl_number = CrlNumber::new(BigNum::from_u32(1).unwrap())
            .unwrap()
            .build()
            .unwrap();

        let mut builder = X509CrlBuilder::new().unwrap();
        builder.set_issuer_name(issuer_cert.subject_name()).unwrap();
        builder
            .set_last_update(&Asn1Time::from_unix(now - 7 * 86_400).unwrap())
            .unwrap();
        builder
            .set_next_update(&Asn1Time::from_unix(now + next_update_offset_secs).unwrap())
            .unwrap();
        builder.append_extension(aki).unwrap();
        builder.append_extension(crl_number).unwrap();
        builder.add_revoked(revoked.build()).unwrap();
        builder.sign(signing_key, MessageDigest::sha256()).unwrap();
        builder.build().unwrap()
    }

    /// Which certificates a CRL can answer for (#261).
    mod crl_scope {
        use super::*;
        use crate::crlscope::CrlScope;
        use crate::memory::tests::tlv;
        use openssl::x509::extension::{BasicConstraints, SubjectKeyIdentifier};

        /// A self-signed certificate for `name` with an existing key.
        fn ca_with_key(name: &str, key: &PKey<Private>) -> X509 {
            let mut builder = X509NameBuilder::new().unwrap();
            builder
                .append_entry_by_nid(openssl::nid::Nid::COMMONNAME, name)
                .unwrap();
            let name = builder.build();
            let mut builder = X509Builder::new().unwrap();
            builder.set_version(2).unwrap();
            builder.set_subject_name(&name).unwrap();
            builder.set_issuer_name(&name).unwrap();
            builder.set_pubkey(key).unwrap();
            builder
                .set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            builder
                .set_not_after(&Asn1Time::days_from_now(365).unwrap())
                .unwrap();
            let constraints = BasicConstraints::new().critical().ca().build().unwrap();
            builder.append_extension(constraints).unwrap();
            let key_id = SubjectKeyIdentifier::new()
                .build(&builder.x509v3_context(None, None))
                .unwrap();
            builder.append_extension(key_id).unwrap();
            builder.sign(key, MessageDigest::sha256()).unwrap();
            builder.build()
        }

        /// The CRL extensions the scope tests use, by OID.
        const ISSUING_DISTRIBUTION_POINT: &str = "2.5.29.28";
        const DELTA_CRL_INDICATOR: &str = "2.5.29.27";

        /// An issuing distribution point naming `url`, followed by `fields`.
        fn idp_der(url: Option<&str>, fields: &[u8]) -> Vec<u8> {
            let mut content = Vec::new();
            if let Some(url) = url {
                content.extend(tlv(0xa0, &tlv(0xa0, &tlv(0x86, url.as_bytes()))));
            }
            content.extend(fields);
            tlv(0x30, &content)
        }

        /// A current CRL of `issuer` with `extensions` (OID, critical, value)
        /// that lists `revoked`, if given.
        fn make_scoped_crl(
            issuer: &X509,
            key: &PKey<Private>,
            extensions: &[(&str, bool, Vec<u8>)],
            revoked: Option<&X509>,
        ) -> openssl::x509::X509Crl {
            // The builder wants at least one entry.
            let other = BigNum::from_u32(1024).unwrap().to_asn1_integer().unwrap();
            let serial = revoked.map_or(other.as_ref(), |cert| cert.serial_number());
            make_crl_with_entry(issuer, key, extensions, entry(serial))
        }

        fn entry(serial: &openssl::asn1::Asn1IntegerRef) -> openssl::x509::X509Revoked {
            let mut entry = openssl::x509::X509RevokedBuilder::new().unwrap();
            entry.set_serial_number(serial).unwrap();
            entry
                .set_revocation_date(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            entry.build()
        }

        fn make_crl_with_entry(
            issuer: &X509,
            key: &PKey<Private>,
            extensions: &[(&str, bool, Vec<u8>)],
            entry: openssl::x509::X509Revoked,
        ) -> openssl::x509::X509Crl {
            use openssl::x509::extension::AuthorityKeyIdentifier;
            use openssl::x509::{CrlNumber, X509CrlBuilder};

            let mut builder = X509CrlBuilder::new().unwrap();
            builder.set_issuer_name(issuer.subject_name()).unwrap();
            builder
                .set_last_update(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            builder
                .set_next_update(&Asn1Time::days_from_now(7).unwrap())
                .unwrap();
            let dummy = X509Builder::new().unwrap();
            let ctx = dummy.x509v3_context(Some(issuer.as_ref()), None);
            let aki = AuthorityKeyIdentifier::new().issuer(true).build(&ctx);
            builder.append_extension(aki.unwrap()).unwrap();
            let number = CrlNumber::new(BigNum::from_u32(1).unwrap()).unwrap();
            builder.append_extension(number.build().unwrap()).unwrap();
            for (oid, critical, value) in extensions {
                builder
                    .append_extension(extension(oid, *critical, value))
                    .unwrap();
            }
            builder.add_revoked(entry).unwrap();
            builder.sign(key, MessageDigest::sha256()).unwrap();
            builder.build().unwrap()
        }

        fn extension(oid: &str, critical: bool, value: &[u8]) -> openssl::x509::X509Extension {
            use openssl::asn1::{Asn1Object, Asn1OctetString};
            let oid = Asn1Object::from_str(oid).unwrap();
            let value = Asn1OctetString::new_from_bytes(value).unwrap();
            openssl::x509::X509Extension::new_from_der(&oid, critical, &value).unwrap()
        }

        /// Answers one request on `listener` with `body`.
        fn serve(listener: std::net::TcpListener, body: Vec<u8>) {
            use std::io::{Read, Write};
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 4096]);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&[head.as_bytes(), &body].concat());
            });
        }

        fn listener() -> (std::net::TcpListener, String) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/1.crl", listener.local_addr().unwrap());
            (listener, url)
        }

        fn check(leaf: &X509, chain: &[X509]) -> Result<RevocationStatus, String> {
            crate::crl_revocation(
                leaf,
                chain,
                &crate::RevocationLimits::new(crate::Reach::Loopback),
            )
        }

        /// A certificate for `cn` issued by `issuer`, a CA when `ca`, whose CRL
        /// is at `url`.
        fn issued(
            cn: &str,
            ca: bool,
            issuer: (&X509, &PKey<Private>),
            url: Option<&str>,
        ) -> (X509, PKey<Private>) {
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            (issued_with(cn, ca, &key, issuer, url, None), key)
        }

        /// `issued` for `key`, with `ocsp` as its OCSP responder when given.
        fn issued_with(
            cn: &str,
            ca: bool,
            key: &PKey<Private>,
            (issuer, issuer_key): (&X509, &PKey<Private>),
            url: Option<&str>,
            ocsp: Option<&str>,
        ) -> X509 {
            use openssl::asn1::{Asn1Object, Asn1OctetString};
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, cn)
                .unwrap();
            let mut serial = BigNum::new().unwrap();
            serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
            let mut builder = X509Builder::new().unwrap();
            builder.set_version(2).unwrap();
            builder
                .set_serial_number(&serial.to_asn1_integer().unwrap())
                .unwrap();
            builder.set_subject_name(&name.build()).unwrap();
            builder.set_issuer_name(issuer.subject_name()).unwrap();
            builder.set_pubkey(key).unwrap();
            builder
                .set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            builder
                .set_not_after(&Asn1Time::days_from_now(30).unwrap())
                .unwrap();
            if ca {
                let constraints = BasicConstraints::new().critical().ca().build().unwrap();
                builder.append_extension(constraints).unwrap();
            }
            if let Some(url) = url {
                let obj = Asn1Object::from_str("2.5.29.31").unwrap();
                let value = Asn1OctetString::new_from_bytes(&crl_dp_der(&[url])).unwrap();
                let points = openssl::x509::X509Extension::new_from_der(&obj, false, &value);
                builder.append_extension(points.unwrap()).unwrap();
            }
            if let Some(ocsp) = ocsp {
                let obj = Asn1Object::from_str("1.3.6.1.5.5.7.1.1").unwrap();
                let value = Asn1OctetString::new_from_bytes(&ocsp_aia_der(&[ocsp])).unwrap();
                let access = openssl::x509::X509Extension::new_from_der(&obj, false, &value);
                builder.append_extension(access.unwrap()).unwrap();
            }
            builder.sign(issuer_key, MessageDigest::sha256()).unwrap();
            builder.build()
        }

        fn pem(chain: &[&X509]) -> String {
            chain
                .iter()
                .map(|cert| String::from_utf8(cert.to_pem().unwrap()).unwrap())
                .collect()
        }

        /// The intermediate is checked against its CRL, from its issuer, at the
        /// same time as the leaf; a copy of it is checked once, and the root
        /// not at all (#270).
        #[test]
        fn test_a_revoked_intermediate_is_found_with_the_leaf() {
            let (root, root_key) = make_test_ca("Chain Root");
            let (root_listener, root_url) = listener();
            let (middle, middle_key) = issued(
                "Chain Intermediate",
                true,
                (&root, &root_key),
                Some(&root_url),
            );
            let (middle_listener, middle_url) = listener();
            let (leaf, _) = issued(
                "chain.example",
                false,
                (&middle, &middle_key),
                Some(&middle_url),
            );
            let lists_middle = make_scoped_crl(&root, &root_key, &[], Some(&middle));
            serve(root_listener, lists_middle.to_der().unwrap());
            let lists_other = make_scoped_crl(&middle, &middle_key, &[], None);
            serve(middle_listener, lists_other.to_der().unwrap());

            let pem = pem(&[&leaf, &middle, &middle, &root]);
            let results = crate::check_chain_revocation_from_pem(&pem, crate::Reach::Loopback);
            assert_eq!(results.len(), 4);
            assert_eq!(results[0], (RevocationStatus::Good, None));
            assert!(
                matches!(results[1], (RevocationStatus::Revoked(_), None)),
                "{results:?}"
            );
            assert_eq!(results[2], results[1]);
            assert_eq!(results[3], (RevocationStatus::NotChecked, None));
        }

        /// With a trusted path, a certificate outside it is not checked: a
        /// client that trusts the leaf does not rely on it.
        #[test]
        fn test_only_the_trusted_path_is_checked() {
            let (root, root_key) = make_test_ca("Path Root");
            let (root_listener, root_url) = listener();
            let (middle, middle_key) = issued(
                "Path Intermediate",
                true,
                (&root, &root_key),
                Some(&root_url),
            );
            let (other, _) = issued("Other CA", true, (&root, &root_key), None);
            let (leaf, _) = issued("path.example", false, (&middle, &middle_key), None);
            let lists_middle = make_scoped_crl(&root, &root_key, &[], Some(&middle));
            serve(root_listener, lists_middle.to_der().unwrap());

            let chain = [leaf, other, middle, root.clone()];
            let mut store = openssl::x509::store::X509StoreBuilder::new().unwrap();
            store.add_cert(root).unwrap();
            let store = store.build();
            let results = crate::chain_revocation(Some(&store), &chain, crate::Reach::Loopback);
            assert!(
                matches!(results[2], (RevocationStatus::Revoked(_), None)),
                "{results:?}"
            );
            assert_eq!(results[1], (RevocationStatus::NotChecked, None));
            assert_eq!(results[3], (RevocationStatus::NotChecked, None));
        }

        /// Past `MAX_INTERMEDIATES_CHECKED`, the rest of a chain is not
        /// checked.
        #[test]
        fn test_intermediates_past_the_limit_are_not_checked() {
            let (root, root_key) = make_test_ca("Long Chain Root");
            let mut issuer = (root, root_key);
            let mut above = Vec::new();
            for i in 0..crate::MAX_INTERMEDIATES_CHECKED + 2 {
                let next = issued(
                    &format!("Long Chain CA {i}"),
                    true,
                    (&issuer.0, &issuer.1),
                    None,
                );
                above.push(next.0.clone());
                issuer = next;
            }
            let (leaf, _) = issued("long.example", false, (&issuer.0, &issuer.1), None);
            // Presented from the leaf up, as servers do.
            let chain: Vec<&X509> = std::iter::once(&leaf).chain(above.iter().rev()).collect();
            let results =
                crate::check_chain_revocation_from_pem(&pem(&chain), crate::Reach::Loopback);
            let none = "CRL: certificate lists no CRL distribution point; \
                        OCSP: certificate lists no OCSP responder";
            let past = "not checked: the chain has more than 8 intermediates";
            for (i, (status, detail)) in results.iter().enumerate().skip(1) {
                assert_eq!(status, &RevocationStatus::Unknown);
                let expected = if i <= crate::MAX_INTERMEDIATES_CHECKED {
                    none
                } else {
                    past
                };
                assert_eq!(detail.as_deref(), Some(expected), "certificate {i}");
            }
            assert_eq!(results.len(), crate::MAX_INTERMEDIATES_CHECKED + 3);
        }

        /// Certificates with the intermediate's name in front of it, more
        /// than are checked, neither break the trusted path nor push the
        /// intermediate out of the check: they signed nothing presented.
        #[test]
        fn test_decoys_do_not_hide_a_revoked_intermediate() {
            for trusted in [true, false] {
                let (root, root_key) = make_test_ca("Decoy Root");
                let (other, other_key) = make_test_ca("Decoy Other");
                let (root_listener, root_url) = listener();
                let (middle, middle_key) = issued(
                    "Decoy Intermediate",
                    true,
                    (&root, &root_key),
                    Some(&root_url),
                );
                let (leaf, _) = issued("decoy.example", false, (&middle, &middle_key), None);
                let lists_middle = make_scoped_crl(&root, &root_key, &[], Some(&middle));
                serve(root_listener, lists_middle.to_der().unwrap());

                let mut chain = vec![leaf];
                chain.extend(
                    (0..crate::MAX_INTERMEDIATES_CHECKED + 1)
                        .map(|_| issued("Decoy Intermediate", true, (&other, &other_key), None).0),
                );
                chain.push(middle);
                chain.push(root.clone());
                let mut store = openssl::x509::store::X509StoreBuilder::new().unwrap();
                store.add_cert(root).unwrap();
                let store = store.build();
                let store = trusted.then_some(&store);
                let results = crate::chain_revocation(store, &chain, crate::Reach::Loopback);
                let middle = chain.len() - 2;
                assert!(
                    matches!(results[middle], (RevocationStatus::Revoked(_), None)),
                    "trusted: {trusted}: {results:?}"
                );
                for decoy in &results[1..middle] {
                    assert_eq!(decoy, &(RevocationStatus::NotChecked, None));
                }
            }
        }

        /// The intermediates of a chain that is not trusted are checked after
        /// the leaf, so one host holds one download at a time.
        #[test]
        fn test_intermediates_of_an_untrusted_chain_wait_for_the_leaf() {
            use std::io::{Read, Write};
            use std::sync::{Arc, Mutex};
            let (root, root_key) = make_test_ca("Order Root");
            let (root_listener, root_url) = listener();
            let (middle, middle_key) = issued(
                "Order Intermediate",
                true,
                (&root, &root_key),
                Some(&root_url),
            );
            let (middle_listener, middle_url) = listener();
            let (leaf, _) = issued(
                "order.example",
                false,
                (&middle, &middle_key),
                Some(&middle_url),
            );
            let events = Arc::new(Mutex::new(Vec::new()));
            for (listener, crl, name) in [
                (
                    middle_listener,
                    make_scoped_crl(&middle, &middle_key, &[], None),
                    "leaf",
                ),
                (
                    root_listener,
                    make_scoped_crl(&root, &root_key, &[], None),
                    "intermediate",
                ),
            ] {
                let events = Arc::clone(&events);
                std::thread::spawn(move || {
                    let (mut stream, _) = listener.accept().unwrap();
                    events.lock().unwrap().push(format!("{name} asked"));
                    let _ = stream.read(&mut [0; 4096]);
                    std::thread::sleep(Duration::from_millis(300));
                    let body = crl.to_der().unwrap();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    events.lock().unwrap().push(format!("{name} answered"));
                    let _ = stream.write_all(&[head.as_bytes(), &body].concat());
                });
            }
            let chain = [leaf, middle, root];
            let results = crate::chain_revocation(None, &chain, crate::Reach::Loopback);
            assert_eq!(results[0], (RevocationStatus::Good, None));
            assert_eq!(results[1], (RevocationStatus::Good, None));
            assert_eq!(
                *events.lock().unwrap(),
                [
                    "leaf asked",
                    "leaf answered",
                    "intermediate asked",
                    "intermediate answered"
                ]
            );
        }

        /// More certificates named as the leaf's issuer than the path search
        /// checks do not leave a revoked intermediate unchecked: the issuer
        /// the revocation checks take is checked.
        #[test]
        fn test_a_revoked_intermediate_behind_more_decoys_than_the_search_checks() {
            let (root, root_key) = make_test_ca("Many Root");
            let (other, other_key) = make_test_ca("Many Other");
            let (root_listener, root_url) = listener();
            let (middle, middle_key) = issued(
                "Many Intermediate",
                true,
                (&root, &root_key),
                Some(&root_url),
            );
            let (leaf, _) = issued("many.example", false, (&middle, &middle_key), None);
            let lists_middle = make_scoped_crl(&root, &root_key, &[], Some(&middle));
            serve(root_listener, lists_middle.to_der().unwrap());
            // An RSA key like the real issuer's, or OpenSSL would pass over them.
            let decoy_key = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();

            let mut chain = vec![leaf];
            chain.extend((0..=crate::MAX_SIGNATURES_CHECKED).map(|_| {
                let issuer = (&other, &other_key);
                issued_with("Many Intermediate", true, &decoy_key, issuer, None, None)
            }));
            chain.push(middle);
            chain.push(root.clone());
            let store = make_store(&[&root]);
            let results = crate::chain_revocation(Some(&store), &chain, crate::Reach::Loopback);
            let middle = chain.len() - 2;
            assert!(
                matches!(results[middle], (RevocationStatus::Revoked(_), None)),
                "{:?}",
                &results[middle..]
            );
            for decoy in &results[1..middle] {
                assert_eq!(decoy, &(RevocationStatus::NotChecked, None));
            }
        }

        /// Without a trusted path, a cross-signed copy of the issuer, with its
        /// name and key, is not checked as well: a client may build the chain
        /// through the one the revocation checks take, so a revoked copy beside
        /// it does not make the host critical.
        #[test]
        fn test_a_cross_signed_copy_of_the_issuer_is_not_checked_too() {
            let (root_a, root_a_key) = make_test_ca("Cross Root A");
            let (root_b, root_b_key) = make_test_ca("Cross Root B");
            let (a_listener, a_url) = listener();
            let (b_listener, b_url) = listener();
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let by_a = (&root_a, &root_a_key);
            let middle = issued_with("Cross Intermediate", true, &key, by_a, Some(&a_url), None);
            let by_b = (&root_b, &root_b_key);
            let copy = issued_with("Cross Intermediate", true, &key, by_b, Some(&b_url), None);
            let (leaf, _) = issued("cross.example", false, (&middle, &key), None);
            let lists_none = make_scoped_crl(&root_a, &root_a_key, &[], None);
            serve(a_listener, lists_none.to_der().unwrap());
            let lists_copy = make_scoped_crl(&root_b, &root_b_key, &[], Some(&copy));
            serve(b_listener, lists_copy.to_der().unwrap());

            let chain = [leaf, middle, copy, root_a, root_b];
            let results = crate::chain_revocation(None, &chain, crate::Reach::Loopback);
            assert_eq!(results[1], (RevocationStatus::Good, None));
            assert_eq!(results[2], (RevocationStatus::NotChecked, None));
        }

        /// Each certificate's issuer is found once for its OCSP and CRL checks
        /// together, and those a trusted path names are not searched again.
        #[test]
        fn test_each_issuer_is_found_once() {
            for trusted in [true, false] {
                let (root, root_key) = make_test_ca("Once Root");
                let (other, _) = make_test_ca("Once Other");
                let rsa = || PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
                let (upper_key, lower_key, leaf_key) = (rsa(), rsa(), rsa());
                // Not HTTP, so asking costs nothing once the issuer is found.
                let url = Some("ldap://once.invalid/");
                let by_root = (&root, &root_key);
                let upper = issued_with("Once Upper", true, &upper_key, by_root, url, url);
                let by_upper = (&upper, &upper_key);
                let lower = issued_with("Once Lower", true, &lower_key, by_upper, url, url);
                let by_lower = (&lower, &lower_key);
                let leaf = issued_with("once.example", false, &leaf_key, by_lower, url, url);
                let store = make_store(&[if trusted { &root } else { &other }]);
                let chain = [leaf, lower, upper, root.clone()];
                crate::chain_revocation(Some(&store), &chain, crate::Reach::Loopback);

                let searched = crate::tests::SEARCHED.lock().unwrap();
                let count = |cert: &X509| {
                    let der = cert.to_der().unwrap();
                    searched.iter().filter(|searched| **searched == der).count()
                };
                let counts: Vec<usize> = chain[..3].iter().map(count).collect();
                let expected = if trusted { [1, 0, 0] } else { [1, 1, 1] };
                assert_eq!(counts, expected, "trusted: {trusted}");
            }
        }

        /// What `check_revocation` finds is recorded on each chain entry, and a
        /// revoked intermediate makes the host critical with an F.
        #[test]
        fn test_chain_revocation_is_recorded_and_assessed() {
            let mut tls = make_test_tls();
            tls.grade = Some(grading::calculate_grade(&crate::build_grading_input(
                &tls.cipher,
                &tls.certificate,
                None,
            )));
            let leaf = tls.certificate.chain.as_ref().unwrap()[0].clone();
            let mut middle = leaf.clone();
            middle.subject = "Test Intermediate".to_string();
            tls.certificate.chain = Some(vec![leaf, middle]);

            // Results that do not match the chain leave it alone.
            let revoked = RevocationStatus::Revoked("Revoked at now".to_string());
            let mut mismatched = tls.clone();
            mismatched.apply_chain_revocation(vec![(RevocationStatus::Good, None)]);
            assert_eq!(
                mismatched.certificate.revocation_status,
                RevocationStatus::Good
            );
            assert_eq!(
                mismatched.certificate.chain.as_ref().unwrap()[1].revocation_status,
                RevocationStatus::NotChecked
            );

            tls.apply_chain_revocation(vec![
                (RevocationStatus::Good, None),
                (revoked.clone(), None),
            ]);
            let chain = tls.certificate.chain.as_ref().unwrap();
            assert_eq!(chain[0].revocation_status, RevocationStatus::NotChecked);
            assert_eq!(chain[1].revocation_status, revoked);
            assert_eq!(tls.certificate.revocation_status, RevocationStatus::Good);
            assert_eq!(tls.grade.as_ref().unwrap().grade, "F");
            let assessment = tls.assess(&crate::verdict::VerdictPolicy::default());
            assert_eq!(assessment.verdict, crate::verdict::Verdict::Critical);
            assert_eq!(
                assessment.findings[0].code,
                crate::verdict::FindingCode::IntermediateRevoked
            );
        }

        /// A certificate with a key identifier, which `find_issuer_cert`
        /// matches before names.
        fn leaf_with_key_id(ca: &X509, ca_key: &PKey<Private>, url: &str) -> X509 {
            use openssl::x509::extension::AuthorityKeyIdentifier;
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "key-id.example")
                .unwrap();
            let mut builder = X509Builder::new().unwrap();
            builder.set_version(2).unwrap();
            let serial = BigNum::from_u32(4242).unwrap().to_asn1_integer().unwrap();
            builder.set_serial_number(&serial).unwrap();
            builder.set_subject_name(&name.build()).unwrap();
            builder.set_issuer_name(ca.subject_name()).unwrap();
            builder.set_pubkey(&key).unwrap();
            builder
                .set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            builder
                .set_not_after(&Asn1Time::days_from_now(30).unwrap())
                .unwrap();
            let aki = AuthorityKeyIdentifier::new()
                .keyid(true)
                .build(&builder.x509v3_context(Some(ca), None))
                .unwrap();
            builder.append_extension(aki).unwrap();
            builder
                .append_extension(extension("2.5.29.31", false, &crl_dp_der(&[url])))
                .unwrap();
            builder.sign(ca_key, MessageDigest::sha256()).unwrap();
            builder.build()
        }

        /// CAs that share a key share its identifier too, so the issuer found
        /// for a certificate can be the other one: the CRL must be from the CA
        /// the certificate names.
        #[test]
        fn test_a_crl_is_from_the_ca_the_certificate_names() {
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let one = ca_with_key("CA one", &key);
            let two = ca_with_key("CA two", &key);

            let (served, url) = listener();
            let leaf = leaf_with_key_id(&one, &key, &url);
            serve(
                served,
                make_scoped_crl(&two, &key, &[], None).to_der().unwrap(),
            );
            let status = check(&leaf, &[leaf.clone(), two.clone()]);
            assert!(
                status
                    .as_ref()
                    .is_err_and(|e| e.ends_with("CRL is from another CA")),
                "{status:?}"
            );

            let (served, url) = listener();
            let leaf = leaf_with_key_id(&one, &key, &url);
            serve(
                served,
                make_scoped_crl(&one, &key, &[], Some(&leaf))
                    .to_der()
                    .unwrap(),
            );
            let status = check(&leaf, &[leaf.clone(), two, one]);
            assert!(
                matches!(status, Ok(RevocationStatus::Revoked(_))),
                "{status:?}"
            );
        }

        /// RFC 5280 §6.3.3: a distribution point with `reasons` gives a CRL
        /// for those reasons only, and one with `cRLIssuer` a CRL of another
        /// issuer. The next one is asked.
        #[test]
        fn test_a_distribution_point_for_some_reasons_is_not_the_whole_answer() {
            let (ca, key) = make_test_ca("Reasons CA");
            let point = |url: &str, field: &[u8]| {
                tlv(
                    0x30,
                    &[
                        tlv(0xa0, &tlv(0xa0, &tlv(0x86, url.as_bytes()))),
                        field.to_vec(),
                    ]
                    .concat(),
                )
            };
            let reasons = tlv(0x81, &[5, 0xe0]);
            let crl_issuer = tlv(0xa2, &tlv(0x86, b"http://other.test/"));
            for field in [reasons, crl_issuer] {
                let ((first, a), (second, b)) = (listener(), listener());
                let points = tlv(0x30, &[point(&a, &field), point(&b, &field)].concat());
                let leaf = make_test_leaf_with_extension(&ca, &key, "2.5.29.31", &points);
                serve(
                    first,
                    make_scoped_crl(&ca, &key, &[], None).to_der().unwrap(),
                );
                serve(
                    second,
                    make_scoped_crl(&ca, &key, &[], Some(&leaf))
                        .to_der()
                        .unwrap(),
                );
                let status = check(&leaf, &[leaf.clone(), ca.clone()]);
                assert!(
                    matches!(status, Ok(RevocationStatus::Revoked(_))),
                    "{status:?}"
                );

                let scope = CrlScope::of(&make_scoped_crl(&ca, &key, &[], None));
                assert_eq!(
                    scope.covers(&leaf, &a),
                    Err("the certificate's distribution point covers only some revocation reasons, or names another issuer of its CRLs")
                );
            }
        }

        /// Many names on both sides: each certificate and CRL brings its own.
        #[test]
        fn test_many_names_take_no_time_to_compare() {
            let (ca, key) = make_test_ca("Many names CA");
            const URL: &str = "http://ca.test/many.crl";
            let empty = tlv(0xa4, &tlv(0x30, &[]));
            let names = [tlv(0x86, URL.as_bytes()), empty.repeat(2000)].concat();
            let points = tlv(0x30, &tlv(0x30, &tlv(0xa0, &tlv(0xa0, &names))));
            let leaf = make_test_leaf_with_extension(&ca, &key, "2.5.29.31", &points);
            let other: Vec<u8> = (0..10_000)
                .flat_map(|i: u32| {
                    let cn = tlv(0x0c, format!("n{i}").as_bytes());
                    let attribute = tlv(0x30, &[tlv(6, &[0x55, 4, 3]), cn].concat());
                    tlv(0xa4, &tlv(0x30, &tlv(0x31, &attribute)))
                })
                .collect();
            let idp = tlv(0x30, &tlv(0xa0, &tlv(0xa0, &other)));
            let crl = make_scoped_crl(&ca, &key, &[(ISSUING_DISTRIBUTION_POINT, true, idp)], None);
            let started = std::time::Instant::now();
            let scope = CrlScope::of(&crl);
            assert!(scope.covers(&leaf, URL).is_err());
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "{:?}",
                started.elapsed()
            );
        }

        /// Checks `cert` against `crl`, served at the URL the certificate names.
        /// `crl` builds it from the certificate and that URL.
        fn status_from_crl(
            ca: &X509,
            ca_key: &PKey<Private>,
            crl: impl FnOnce(&X509, &str) -> openssl::x509::X509Crl,
        ) -> Result<RevocationStatus, String> {
            use std::io::{Read, Write};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/1.crl", listener.local_addr().unwrap());
            let leaf = make_test_leaf_with_crl_dp(ca, ca_key, &url);
            let body = crl(&leaf, &url).to_der().unwrap();
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 4096]);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&[head.as_bytes(), &body].concat());
            });
            crate::crl_revocation(
                &leaf,
                &[leaf.clone(), ca.clone()],
                &crate::RevocationLimits::new(crate::Reach::Loopback),
            )
        }

        #[test]
        fn test_a_crl_for_other_certificates_does_not_mean_not_revoked() {
            // Every one of these is current and signed by the certificate's own
            // CA, so whoever can alter the plain-HTTP download can serve it in
            // place of the CRL that lists the certificate (#261).
            let (ca, key) = make_test_ca("Scoped CRL CA");
            let idp = |url: Option<&str>, fields: &[u8]| {
                vec![(ISSUING_DISTRIBUTION_POINT, true, idp_der(url, fields))]
            };
            let cases = [
                (
                    "it is for another distribution point",
                    idp(Some("http://127.0.0.1/2.crl"), &[]),
                ),
                ("only CA certificates", idp(None, &tlv(0x82, &[0xff]))),
                ("attribute certificates", idp(None, &tlv(0x85, &[0xff]))),
                ("some revocation reasons", idp(None, &tlv(0x83, &[1, 0x40]))),
                ("other issuers", idp(None, &tlv(0x84, &[0xff]))),
                (
                    "changes since another CRL",
                    vec![(DELTA_CRL_INDICATOR, true, vec![2, 1, 1])],
                ),
                (
                    "critical extension",
                    vec![("1.3.6.1.4.1.99999.1", true, vec![5, 0])],
                ),
            ];
            for (reason, extensions) in cases {
                let status = status_from_crl(&ca, &key, |_, _| {
                    make_scoped_crl(&ca, &key, &extensions, None)
                });
                assert!(
                    status.as_ref().is_err_and(|e| e.contains(reason)),
                    "{reason}: {status:?}"
                );
            }
        }

        #[test]
        fn test_a_crl_for_this_certificate_means_not_revoked() {
            let (ca, key) = make_test_ca("Matching CRL CA");
            type Fields = fn(&str) -> Vec<u8>;
            let cases: [(&str, Fields); 5] = [
                ("names the certificate's URL", |url| idp_der(Some(url), &[])),
                ("covers only end-entity certificates", |url| {
                    idp_der(Some(url), &tlv(0x81, &[0xff]))
                }),
                ("names no distribution point", |_| {
                    idp_der(None, &tlv(0x81, &[0xff]))
                }),
                ("says that it is not limited", |url| {
                    let fields = [0x81, 0x82, 0x84, 0x85].map(|tag| tlv(tag, &[0]));
                    idp_der(Some(url), &fields.concat())
                }),
                ("has the certificate's URL among others", |url| {
                    let names = [tlv(0x86, b"ldap://ca.example/1"), tlv(0x86, url.as_bytes())];
                    tlv(0x30, &tlv(0xa0, &tlv(0xa0, &names.concat())))
                }),
            ];
            for (case, idp) in cases {
                let status = status_from_crl(&ca, &key, |_, url| {
                    let idp = (ISSUING_DISTRIBUTION_POINT, true, idp(url));
                    make_scoped_crl(&ca, &key, &[idp], None)
                });
                assert_eq!(status, Ok(RevocationStatus::Good), "a CRL that {case}");
            }
            let plain = status_from_crl(&ca, &key, |_, _| make_scoped_crl(&ca, &key, &[], None));
            assert_eq!(plain, Ok(RevocationStatus::Good));
        }

        #[test]
        fn test_a_listed_certificate_is_revoked_whatever_the_crl_covers() {
            let (ca, key) = make_test_ca("Listing CRL CA");
            let elsewhere = idp_der(Some("http://127.0.0.1/2.crl"), &[]);
            for extension in [
                (ISSUING_DISTRIBUTION_POINT, true, elsewhere),
                (DELTA_CRL_INDICATOR, true, vec![2, 1, 1]),
            ] {
                let status = status_from_crl(&ca, &key, |leaf, _| {
                    make_scoped_crl(&ca, &key, std::slice::from_ref(&extension), Some(leaf))
                });
                assert!(
                    matches!(status, Ok(RevocationStatus::Revoked(_))),
                    "{status:?}"
                );
            }
            // Unless something in it that we cannot read may say otherwise, or
            // its serial numbers are not those of certificates.
            for extension in [
                ("1.3.6.1.4.1.99999.1", true, vec![5, 0]),
                (
                    ISSUING_DISTRIBUTION_POINT,
                    true,
                    idp_der(None, &tlv(0x85, &[0xff])),
                ),
            ] {
                let status = status_from_crl(&ca, &key, |leaf, _| {
                    make_scoped_crl(&ca, &key, std::slice::from_ref(&extension), Some(leaf))
                });
                assert!(status.is_err(), "{status:?}");
            }
        }

        #[test]
        fn test_unreadable_scopes_and_unknown_extensions() {
            let (ca, key) = make_test_ca("Odd CRL CA");
            let usable = |extensions: &[(&str, bool, Vec<u8>)]| {
                CrlScope::of(&make_scoped_crl(&ca, &key, extensions, None))
                    .usable()
                    .is_ok()
            };
            let idp = |value: &[u8]| (ISSUING_DISTRIBUTION_POINT, true, value.to_vec());
            assert!(usable(&[("1.3.6.1.4.1.99999.1", false, vec![5, 0])]));
            assert!(usable(&[idp(&[0x30, 0])]));
            for malformed in [
                &[][..],
                &[0x30],
                &[4, 0],
                &[0x30, 0, 0],
                &[0x30, 2, 0x86, 0],
            ] {
                assert!(!usable(&[idp(malformed)]), "{malformed:?}");
            }
            // One that says two things is as unclear.
            assert!(!usable(&[idp(&[0x30, 0]), idp(&[0x30, 0])]));
        }

        #[test]
        fn test_critical_extension_of_an_entry() {
            use foreign_types::ForeignTypeRef;
            let (ca, key) = make_test_ca("Entry extension CA");
            let usable = |oid: &str, critical: bool| {
                let entry = entry(&BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap());
                let extension = extension(oid, critical, &[10, 1, 1]);
                // SAFETY: both are alive, and OpenSSL adds a copy.
                let added = unsafe {
                    openssl_sys::X509_REVOKED_add_ext(entry.as_ptr(), extension.as_ptr(), -1)
                };
                assert_eq!(added, 1);
                let crl = make_crl_with_entry(&ca, &key, &[], entry);
                CrlScope::of(&crl).usable().is_ok()
            };
            // The reason code is understood, critical or not.
            assert!(usable("2.5.29.21", true));
            assert!(usable("1.3.6.1.4.1.99999.1", false));
            assert!(!usable("1.3.6.1.4.1.99999.1", true));
        }

        #[test]
        fn test_ca_certificates_and_directory_names() {
            const URL: &str = "http://ca.test/1.crl";
            let (ca, key) = make_test_ca("Name CRL CA");
            let name = ca.subject_name().to_der().unwrap();
            let point = tlv(0xa0, &tlv(0xa0, &tlv(0xa4, &name)));
            let names = [tlv(0x86, URL.as_bytes()), tlv(0xa4, &name)].concat();
            let crl_points = tlv(0x30, &tlv(0x30, &tlv(0xa0, &tlv(0xa0, &names))));
            let leaf = make_test_leaf_with_extension(&ca, &key, "2.5.29.31", &crl_points);
            let covers = |idp: Vec<u8>, cert: &X509| {
                let idp = (ISSUING_DISTRIBUTION_POINT, true, idp);
                CrlScope::of(&make_scoped_crl(&ca, &key, &[idp], None))
                    .covers(cert, URL)
                    .is_ok()
            };
            assert!(covers(tlv(0x30, &point), &leaf));
            // The same name in another string type, PrintableString.
            let mut printable = name.clone();
            let at = printable.iter().position(|b| *b == 0x0c).unwrap();
            printable[at] = 0x13;
            let printable = tlv(0xa0, &tlv(0xa0, &tlv(0xa4, &printable)));
            assert!(covers(tlv(0x30, &printable), &leaf));
            assert!(!covers(idp_der(Some("http://127.0.0.1/"), &[]), &leaf));

            let mut builder = X509Builder::new().unwrap();
            builder.set_version(2).unwrap();
            builder.set_issuer_name(ca.subject_name()).unwrap();
            builder.set_pubkey(&key).unwrap();
            builder
                .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            builder
                .append_extension(extension("2.5.29.31", false, &crl_points))
                .unwrap();
            builder.sign(&key, MessageDigest::sha256()).unwrap();
            let intermediate = builder.build();
            for (field, for_ca) in [(0x81, false), (0x82, true)] {
                let idp = idp_der(None, &tlv(field, &[0xff]));
                assert_eq!(covers(idp.clone(), &intermediate), for_ca);
                assert_eq!(covers(idp, &leaf), !for_ca);
            }
        }

        #[test]
        fn test_the_next_url_is_tried_after_a_crl_for_other_certificates() {
            let (ca, key) = make_test_ca("Two URL CA");
            let elsewhere = idp_der(Some("http://127.0.0.1/2.crl"), &[]);
            let idp = (ISSUING_DISTRIBUTION_POINT, true, elsewhere);
            let wrong = make_scoped_crl(&ca, &key, &[idp], None);
            let right = make_scoped_crl(&ca, &key, &[], None);
            let [wrong, right] = [wrong, right]
                .map(|crl| spawn_http_server(200, crl.to_der().unwrap(), true, Duration::ZERO).0);
            let points = crl_dp_der(&[&wrong, &right]);
            let leaf = make_test_leaf_with_extension(&ca, &key, "2.5.29.31", &points);
            let status = crate::crl_revocation(
                &leaf,
                &[leaf.clone(), ca],
                &crate::RevocationLimits::new(crate::Reach::Loopback),
            );
            assert_eq!(status, Ok(RevocationStatus::Good));
        }

        #[test]
        fn test_a_crl_of_another_ca_with_the_same_key_is_refused() {
            let (ca, key) = make_test_ca("CA of the certificate");
            let other_name = ca_with_key("Another CA", &key);
            let status = status_from_crl(&ca, &key, |_, _| {
                make_scoped_crl(&other_name, &key, &[], None)
            });
            assert!(status.is_err(), "{status:?}");
        }
    }

    #[test]
    fn test_crl_signed_by_issuer_is_accepted() {
        let (issuer_cert, issuer_key) = make_test_x509("Test CA");
        let crl = make_test_crl_signed_by(7 * 86_400, &issuer_cert, &issuer_key);
        assert!(crate::is_crl_signed_by(&crl, &issuer_cert));
    }

    #[test]
    fn test_crl_with_foreign_signature_is_rejected() {
        // Names the real issuer but is signed by an unrelated key — what an
        // on-path attacker serving a forged CRL over HTTP would produce.
        // `X509Crl::verify` reports a bad signature as `Ok(false)`, not `Err`.
        let (issuer_cert, _) = make_test_x509("Test CA");
        let (_, attacker_key) = make_test_x509("Attacker");
        let crl = make_test_crl_signed_by(7 * 86_400, &issuer_cert, &attacker_key);
        assert!(!crate::is_crl_signed_by(&crl, &issuer_cert));
    }

    #[test]
    fn test_stale_crl_is_rejected() {
        // nextUpdate a day in the past -> stale, must not be trusted.
        let crl = make_test_crl(-86_400);
        assert!(!crate::is_crl_fresh(&crl, "test"));
    }

    /// A CRL without nextUpdate, issued `age` seconds ago. The crate's CRL
    /// builder insists on the field.
    fn undated_crl(age: i64) -> openssl::x509::X509Crl {
        use foreign_types::{ForeignType, ForeignTypeRef};
        let (issuer, key) = make_test_ca("Undated CRL CA");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let issued = Asn1Time::from_unix(now - age).unwrap();
        // SAFETY: every pointer is alive for the calls, which copy what they
        // set, and the new CRL is handed to its owner at the end.
        unsafe {
            let crl = openssl_sys::X509_CRL_new();
            assert!(!crl.is_null());
            let crl = openssl::x509::X509Crl::from_ptr(crl);
            assert_eq!(openssl_sys::X509_CRL_set_version(crl.as_ptr(), 1), 1);
            let name = issuer.subject_name().as_ptr();
            assert_eq!(openssl_sys::X509_CRL_set_issuer_name(crl.as_ptr(), name), 1);
            assert_eq!(
                openssl_sys::X509_CRL_set1_lastUpdate(crl.as_ptr(), issued.as_ptr()),
                1
            );
            let md = MessageDigest::sha256().as_ptr();
            assert!(openssl_sys::X509_CRL_sign(crl.as_ptr(), key.as_ptr(), md) > 0);
            crl
        }
    }

    #[test]
    fn test_crl_without_next_update_must_be_recent() {
        let crl = undated_crl(86_400);
        assert!(crl.next_update().is_none());
        assert!(crate::is_crl_fresh(&crl, "test"));
        assert!(!crate::is_crl_fresh(&undated_crl(8 * 86_400), "test"));
    }

    #[test]
    fn test_fresh_crl_is_accepted() {
        // nextUpdate a week in the future -> fresh.
        let crl = make_test_crl(7 * 86_400);
        assert!(crate::is_crl_fresh(&crl, "test"));
    }

    #[test]
    fn test_unix_validity_timestamps() {
        // make_test_x509 issues a cert valid from now for 365 days.
        let (cert, _) = make_test_x509("unix.example.com");
        let info = crate::get_certificate_info(&cert);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(
            (info.valid_from_unix - now).abs() < 300,
            "valid_from_unix should be ~now, got {}",
            info.valid_from_unix
        );
        let lifetime = info.valid_to_unix - info.valid_from_unix;
        assert_eq!(lifetime, 365 * 86_400);
    }

    #[test]
    fn test_validity_hours_includes_subday_remainder() {
        // A certificate expiring in ~10 hours must report 0 days but ~10
        // hours (regression: hours used to be computed as days * 24).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let not_after = Asn1Time::from_unix(now + 10 * 3600).unwrap();

        assert_eq!(crate::get_validity_days(&not_after), 0);
        let hours = crate::get_validity_in_hours(&not_after);
        assert!(
            (9..=10).contains(&hours),
            "expected ~10 hours remaining, got {}",
            hours
        );
    }

    /// Creates a certificate signed by an issuer (not self-signed).
    fn make_test_x509_signed_by(
        common_name: &str,
        issuer_cert: &X509,
        issuer_key: &PKey<Private>,
    ) -> X509 {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut subject_name = X509NameBuilder::new().unwrap();
        subject_name
            .append_entry_by_nid(openssl::nid::Nid::COMMONNAME, common_name)
            .unwrap();
        let subject_name = subject_name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&subject_name).unwrap();
        builder.set_issuer_name(issuer_cert.subject_name()).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        // Sign with issuer's key
        builder.sign(issuer_key, MessageDigest::sha256()).unwrap();

        builder.build()
    }

    /// Creates a self-signed CA root: like `make_test_x509` but with
    /// `basicConstraints: CA:TRUE` + `keyCertSign`, which OpenSSL's
    /// `verify_cert` requires of a trust anchor / signer.
    fn make_test_ca(common_name: &str) -> (X509, PKey<Private>) {
        use openssl::x509::extension::{BasicConstraints, KeyUsage};

        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, common_name)
            .unwrap();
        let name = name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(3650).unwrap())
            .unwrap();
        builder
            .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        builder
            .append_extension(
                KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();

        (builder.build(), pkey)
    }

    /// Builds an `X509Store` trusting exactly the given roots.
    fn make_store(roots: &[&X509]) -> openssl::x509::store::X509Store {
        let mut builder = openssl::x509::store::X509StoreBuilder::new().unwrap();
        for root in roots {
            builder.add_cert((*root).clone()).unwrap();
        }
        builder.build()
    }

    /// OCSP response verification, offline: a synthetic root → intermediate
    /// → leaf PKI and responses signed in-process, so the trust decisions of
    /// `ocsp_status_from_der` are pinned without a live responder (the
    /// network test accepts `Unknown`, which hid every response being
    /// rejected when the issuer was an intermediate).
    mod ocsp {
        use crate::{ocsp_status_from_der, revocation_issuer, RevocationStatus};
        use foreign_types::ForeignType;
        use openssl::asn1::Asn1Time;
        use openssl::bn::{BigNum, MsbOption};
        use openssl::ec::{EcGroup, EcKey};
        use openssl::hash::MessageDigest;
        use openssl::nid::Nid;
        use openssl::ocsp::{OcspBasicResponse, OcspCertId, OcspResponse, OcspResponseStatus};
        use openssl::pkey::{PKey, Private};
        use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
        use openssl::x509::{X509Builder, X509NameBuilder, X509};
        use std::ffi::c_void;
        use std::os::raw::{c_int, c_ulong};

        // The response-building half of libcrypto's OCSP API, which
        // `openssl-sys` does not bind; the vendored libcrypto exports it.
        extern "C" {
            fn OCSP_basic_add1_status(
                rsp: *mut openssl_sys::OCSP_BASICRESP,
                cid: *mut openssl_sys::OCSP_CERTID,
                status: c_int,
                reason: c_int,
                revtime: *mut openssl_sys::ASN1_TIME,
                thisupd: *mut openssl_sys::ASN1_TIME,
                nextupd: *mut openssl_sys::ASN1_TIME,
            ) -> *mut c_void;
            fn OCSP_basic_sign(
                brsp: *mut openssl_sys::OCSP_BASICRESP,
                signer: *mut openssl_sys::X509,
                key: *mut openssl_sys::EVP_PKEY,
                dgst: *const openssl_sys::EVP_MD,
                certs: *mut openssl_sys::stack_st_X509,
                flags: c_ulong,
            ) -> c_int;
        }

        type Identity = (X509, PKey<Private>);

        #[derive(Clone, Copy)]
        enum Role {
            Ca,
            Leaf,
            /// Issued by the CA with the OCSPSigning extended key usage:
            /// RFC 6960's delegated responder.
            OcspResponder,
        }

        /// Issues a P-256 certificate (the key type of the CAs that exposed
        /// the bug), self-signed when `issuer` is `None`.
        fn issue(cn: &str, role: Role, issuer: Option<&Identity>) -> Identity {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
            let name = name.build();
            let mut serial = BigNum::new().unwrap();
            serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();

            let mut builder = X509Builder::new().unwrap();
            builder.set_version(2).unwrap();
            builder
                .set_serial_number(&serial.to_asn1_integer().unwrap())
                .unwrap();
            builder.set_subject_name(&name).unwrap();
            match issuer {
                Some((issuer_cert, _)) => builder.set_issuer_name(issuer_cert.subject_name()),
                None => builder.set_issuer_name(&name),
            }
            .unwrap();
            builder.set_pubkey(&key).unwrap();
            builder
                .set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            builder
                .set_not_after(&Asn1Time::days_from_now(365).unwrap())
                .unwrap();
            match role {
                Role::Ca => {
                    let constraints = BasicConstraints::new().critical().ca().build().unwrap();
                    builder.append_extension(constraints).unwrap();
                    let usage = KeyUsage::new()
                        .critical()
                        .digital_signature()
                        .key_cert_sign()
                        .crl_sign()
                        .build()
                        .unwrap();
                    builder.append_extension(usage).unwrap();
                }
                Role::Leaf => {
                    let usage = ExtendedKeyUsage::new().server_auth().build().unwrap();
                    builder.append_extension(usage).unwrap();
                }
                Role::OcspResponder => {
                    let usage = ExtendedKeyUsage::new()
                        .other("OCSPSigning")
                        .build()
                        .unwrap();
                    builder.append_extension(usage).unwrap();
                }
            }
            let signing_key = issuer.map_or(&key, |(_, issuer_key)| issuer_key);
            builder.sign(signing_key, MessageDigest::sha256()).unwrap();
            (builder.build(), key)
        }

        const DAY: i64 = 24 * 3600;

        /// What a synthetic response says and how it is signed.
        #[derive(Clone, Copy)]
        struct Answer {
            status: c_int,
            /// The revocation reason, when revoked.
            reason: c_int,
            /// thisUpdate and nextUpdate, in seconds from now.
            window: (i64, Option<i64>),
            /// Attach the signer's certificate, as delegated responders do.
            include_signer: bool,
            /// Name the signer by its subject (byName) rather than by the
            /// hash of its key (byKey).
            signer_by_name: bool,
        }

        impl Answer {
            /// The shape of the CA responses that exposed the bug (Sectigo,
            /// SSL.com): valid for a week, signer named byKey, no
            /// certificates attached.
            fn good() -> Self {
                Answer {
                    status: openssl_sys::V_OCSP_CERTSTATUS_GOOD,
                    reason: openssl_sys::OCSP_REVOKED_STATUS_NOSTATUS,
                    window: (0, Some(7 * DAY)),
                    include_signer: false,
                    signer_by_name: false,
                }
            }

            fn revoked() -> Self {
                Answer {
                    status: openssl_sys::V_OCSP_CERTSTATUS_REVOKED,
                    ..Self::good()
                }
            }

            fn signed_by_delegate(self) -> Self {
                Answer {
                    include_signer: true,
                    ..self
                }
            }
        }

        /// A DER OCSP response about `subject` (issued by `issuer`), signed
        /// by `signer`.
        fn signed_response(
            subject: &X509,
            issuer: &X509,
            signer: &Identity,
            answer: Answer,
        ) -> Vec<u8> {
            let id = OcspCertId::from_cert(MessageDigest::sha1(), subject, issuer).unwrap();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let this_update = Asn1Time::from_unix(now + answer.window.0).unwrap();
            let next_update = answer
                .window
                .1
                .map(|end| Asn1Time::from_unix(now + end).unwrap());
            let revocation_time = if answer.status == openssl_sys::V_OCSP_CERTSTATUS_REVOKED {
                this_update.as_ptr()
            } else {
                std::ptr::null_mut()
            };
            let mut flags: c_ulong = 0;
            if !answer.include_signer {
                flags |= openssl_sys::OCSP_NOCERTS;
            }
            if !answer.signer_by_name {
                flags |= openssl_sys::OCSP_RESPID_KEY;
            }
            // SAFETY: every pointer comes from a live owned value above;
            // add1_status copies the id and times, sign only borrows signer
            // and key, and `basic` takes ownership of the fresh BASICRESP.
            let basic = unsafe {
                let raw = openssl_sys::OCSP_BASICRESP_new();
                assert!(!raw.is_null());
                let basic = OcspBasicResponse::from_ptr(raw);
                let single = OCSP_basic_add1_status(
                    basic.as_ptr(),
                    id.as_ptr(),
                    answer.status,
                    answer.reason,
                    revocation_time,
                    this_update.as_ptr(),
                    next_update
                        .as_ref()
                        .map_or(std::ptr::null_mut(), |t| t.as_ptr()),
                );
                assert!(!single.is_null());
                let signed = OCSP_basic_sign(
                    basic.as_ptr(),
                    signer.0.as_ptr(),
                    signer.1.as_ptr(),
                    MessageDigest::sha256().as_ptr(),
                    std::ptr::null_mut(),
                    flags,
                );
                assert_eq!(signed, 1, "OCSP_basic_sign failed");
                basic
            };
            OcspResponse::create(OcspResponseStatus::SUCCESSFUL, Some(&*basic))
                .unwrap()
                .to_der()
                .unwrap()
        }

        struct Pki {
            root: Identity,
            intermediate: Identity,
            leaf: Identity,
        }

        fn pki() -> Pki {
            let root = issue("Test OCSP Root", Role::Ca, None);
            let intermediate = issue("Test OCSP Intermediate", Role::Ca, Some(&root));
            let leaf = issue("leaf.example.com", Role::Leaf, Some(&intermediate));
            Pki {
                root,
                intermediate,
                leaf,
            }
        }

        /// Evaluates `der` as `query_ocsp_responder` does, for the leaf of
        /// `pki` presented with its full chain (leaf, intermediate, root).
        fn evaluate(pki: &Pki, der: &[u8]) -> Result<RevocationStatus, String> {
            let chain = [
                pki.leaf.0.clone(),
                pki.intermediate.0.clone(),
                pki.root.0.clone(),
            ];
            ocsp_status_from_der(
                der,
                "http://ocsp.test",
                &pki.leaf.0,
                &pki.intermediate.0,
                &chain,
            )
        }

        /// A response about `pki`'s leaf, signed by `signer`.
        fn about_leaf(pki: &Pki, signer: &Identity, answer: Answer) -> Vec<u8> {
            signed_response(&pki.leaf.0, &pki.intermediate.0, signer, answer)
        }

        fn assert_rejected(result: Result<RevocationStatus, String>) {
            match result {
                Err(reason) => assert_eq!(reason, "response signature verification failed"),
                Ok(status) => panic!("expected the response to be rejected, got {status:?}"),
            }
        }

        /// The bug: an intermediate issuer signing for its own certificate
        /// (Sectigo, SSL.com, DigiCert…) was rejected with "unable to get
        /// local issuer certificate", because the store held a non-self-signed
        /// anchor without PARTIAL_CHAIN.
        #[test]
        fn test_ocsp_response_signed_by_intermediate_issuer_is_trusted() {
            let pki = pki();
            let der = about_leaf(&pki, &pki.intermediate, Answer::good());
            assert_eq!(evaluate(&pki, &der), Ok(RevocationStatus::Good));
        }

        /// OpenSSL looks the signer up by a different route for each
        /// responder-ID form; real CAs use byKey, which the others cover.
        #[test]
        fn test_ocsp_response_naming_its_signer_by_name_is_trusted() {
            let pki = pki();
            let answer = Answer {
                signer_by_name: true,
                ..Answer::good()
            };
            let der = about_leaf(&pki, &pki.intermediate, answer);
            assert_eq!(evaluate(&pki, &der), Ok(RevocationStatus::Good));
        }

        #[test]
        fn test_ocsp_revoked_response_from_intermediate_issuer_reports_revoked() {
            let pki = pki();
            let der = about_leaf(&pki, &pki.intermediate, Answer::revoked());
            assert!(
                matches!(evaluate(&pki, &der), Ok(RevocationStatus::Revoked(_))),
                "expected Revoked"
            );
        }

        #[test]
        fn test_ocsp_response_signed_by_delegated_responder_is_trusted() {
            let pki = pki();
            let responder = issue(
                "Test OCSP Responder",
                Role::OcspResponder,
                Some(&pki.intermediate),
            );
            let der = about_leaf(&pki, &responder, Answer::good().signed_by_delegate());
            assert_eq!(evaluate(&pki, &der), Ok(RevocationStatus::Good));
        }

        /// A leaf issued straight by a self-signed root: the case that worked
        /// before the fix, kept working.
        #[test]
        fn test_ocsp_response_signed_by_root_issuer_is_trusted() {
            let root = issue("Test OCSP Root", Role::Ca, None);
            let leaf = issue("leaf.example.com", Role::Leaf, Some(&root));
            let der = signed_response(&leaf.0, &root.0, &root, Answer::good());
            let chain = [leaf.0.clone(), root.0.clone()];
            let result = ocsp_status_from_der(&der, "http://ocsp.test", &leaf.0, &root.0, &chain);
            assert_eq!(result, Ok(RevocationStatus::Good));
        }

        // PARTIAL_CHAIN must not widen who may sign: only the issuer or a
        // certificate it issued for OCSP signing.

        #[test]
        fn test_ocsp_response_signed_by_unrelated_ca_is_rejected() {
            let pki = pki();
            let other = issue("Unrelated CA", Role::Ca, None);
            let der = about_leaf(&pki, &other, Answer::good().signed_by_delegate());
            assert_rejected(evaluate(&pki, &der));
        }

        /// The root is in the presented chain, but it did not issue the leaf.
        #[test]
        fn test_ocsp_response_signed_by_the_root_of_the_chain_is_rejected() {
            let pki = pki();
            let der = about_leaf(&pki, &pki.root, Answer::good());
            assert_rejected(evaluate(&pki, &der));
        }

        /// A genuine responder, but for another CA (the root, which is in
        /// the presented chain): RFC 6960 §4.2.2.2 accepts only a delegate
        /// of the CA that issued the certificate.
        #[test]
        fn test_ocsp_response_from_a_delegate_of_another_ca_is_rejected() {
            let pki = pki();
            let roots_responder =
                issue("Root OCSP Responder", Role::OcspResponder, Some(&pki.root));
            let der = about_leaf(&pki, &roots_responder, Answer::good().signed_by_delegate());
            assert_rejected(evaluate(&pki, &der));
        }

        /// Issued by the right CA, but not for OCSP signing.
        #[test]
        fn test_ocsp_response_from_responder_without_ocsp_signing_is_rejected() {
            let pki = pki();
            let impostor = issue("Not A Responder", Role::Leaf, Some(&pki.intermediate));
            let der = about_leaf(&pki, &impostor, Answer::good().signed_by_delegate());
            assert_rejected(evaluate(&pki, &der));
        }

        /// The leaf chains to the trusted issuer, so it is the closest a
        /// presented certificate comes to vouching for itself.
        #[test]
        fn test_ocsp_response_signed_by_the_leaf_itself_is_rejected() {
            let pki = pki();
            let der = about_leaf(&pki, &pki.leaf, Answer::good());
            assert_rejected(evaluate(&pki, &der));
        }

        // A correctly signed response is still not a result unless it is
        // current, about this certificate, and definitive; each falls back
        // to the CRL.

        /// A replayed response whose nextUpdate has passed.
        #[test]
        fn test_ocsp_response_outside_its_validity_window_is_not_a_result() {
            let pki = pki();
            let stale = Answer {
                window: (-10 * DAY, Some(-3 * DAY)),
                ..Answer::good()
            };
            let der = about_leaf(&pki, &pki.intermediate, stale);
            assert_eq!(
                evaluate(&pki, &der),
                Err("response is outside its validity window".to_string())
            );
        }

        /// Without nextUpdate a response has no end of its own, so an old one
        /// could be replayed for a certificate revoked since (#276).
        #[test]
        fn test_ocsp_good_response_without_next_update_must_be_recent() {
            let pki = pki();
            let aged = |age: i64| {
                let answer = Answer {
                    window: (-age, None),
                    ..Answer::good()
                };
                evaluate(&pki, &about_leaf(&pki, &pki.intermediate, answer))
            };
            assert_eq!(aged(60), Ok(RevocationStatus::Good));
            assert_eq!(aged(DAY - 60), Ok(RevocationStatus::Good));
            for age in [DAY + 600, 365 * DAY] {
                assert_eq!(
                    aged(age),
                    Err("response has no nextUpdate and is more than a day old".to_string())
                );
            }
        }

        /// A nextUpdate says how long the CA stands by an answer, so one that
        /// has it may be older than a day.
        #[test]
        fn test_ocsp_good_response_with_next_update_may_be_older_than_a_day() {
            let pki = pki();
            let answer = Answer {
                window: (-30 * DAY, Some(DAY)),
                ..Answer::good()
            };
            let der = about_leaf(&pki, &pki.intermediate, answer);
            assert_eq!(evaluate(&pki, &der), Ok(RevocationStatus::Good));
        }

        /// A hold can be lifted, so an old one is no answer either.
        #[test]
        fn test_ocsp_hold_without_next_update_must_be_recent() {
            let pki = pki();
            let hold = |age: i64| {
                let answer = Answer {
                    reason: openssl_sys::OCSP_REVOKED_STATUS_CERTIFICATEHOLD,
                    window: (-age, None),
                    ..Answer::revoked()
                };
                evaluate(&pki, &about_leaf(&pki, &pki.intermediate, answer))
            };
            assert!(matches!(hold(60), Ok(RevocationStatus::Revoked(_))));
            assert_eq!(
                hold(365 * DAY),
                Err("response has no nextUpdate and is more than a day old".to_string())
            );
        }

        /// A revoked certificate stays revoked, so the age of that answer must
        /// not turn it into "unknown".
        #[test]
        fn test_ocsp_revoked_response_without_next_update_counts_at_any_age() {
            let pki = pki();
            let answer = Answer {
                status: openssl_sys::V_OCSP_CERTSTATUS_REVOKED,
                window: (-365 * DAY, None),
                ..Answer::good()
            };
            let der = about_leaf(&pki, &pki.intermediate, answer);
            assert!(matches!(
                evaluate(&pki, &der),
                Ok(RevocationStatus::Revoked(_))
            ));
        }

        #[test]
        fn test_ocsp_response_about_another_certificate_is_not_a_result() {
            let pki = pki();
            let sibling = issue("other.example.com", Role::Leaf, Some(&pki.intermediate));
            let der = signed_response(
                &sibling.0,
                &pki.intermediate.0,
                &pki.intermediate,
                Answer::good(),
            );
            assert_eq!(
                evaluate(&pki, &der),
                Err("response has no status for this certificate".to_string())
            );
        }

        #[test]
        fn test_ocsp_unknown_status_is_not_a_result() {
            let pki = pki();
            let unknown = Answer {
                status: openssl_sys::V_OCSP_CERTSTATUS_UNKNOWN,
                ..Answer::good()
            };
            let der = about_leaf(&pki, &pki.intermediate, unknown);
            assert_eq!(
                evaluate(&pki, &der),
                Err("responder does not know this certificate".to_string())
            );
        }

        /// A key made to match a signature already on `cert`, as someone who
        /// holds the key of a revoked certificate can do (#274). ECDSA does not
        /// bind a signature to one key: verifying (r, s) on hash h checks that
        /// x(h/s·G + r/s·Q) = r, so with a generator of its own, G' = s/(h +
        /// r·d')·R where x(R) = r, any d' gives a key that verifies it. Such a
        /// curve can only be given by its parameters, not by a name.
        fn key_matching_signature_of(cert: &X509) -> PKey<Private> {
            use openssl::bn::BigNumContext;
            use openssl::ec::EcPoint;
            use openssl::ecdsa::EcdsaSig;
            use openssl::sha::sha256;

            let der = cert.to_der().unwrap();
            let (_, body, _) = crate::der::read_tlv(&der).unwrap();
            // tbsCertificate as signed, header included.
            let (_, _, rest) = crate::der::read_tlv(body).unwrap();
            let tbs = &body[..body.len() - rest.len()];
            let (_, _, rest) = crate::der::read_tlv(rest).unwrap();
            let (0x03, signature, _) = crate::der::read_tlv(rest).unwrap() else {
                panic!("no signature");
            };
            let signature = EcdsaSig::from_der(&signature[1..]).unwrap();
            let (r, s) = (signature.r(), signature.s());

            let mut ctx = BigNumContext::new().unwrap();
            let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            let (mut p, mut a, mut b, mut n) = (
                BigNum::new().unwrap(),
                BigNum::new().unwrap(),
                BigNum::new().unwrap(),
                BigNum::new().unwrap(),
            );
            curve
                .components_gfp(&mut p, &mut a, &mut b, &mut ctx)
                .unwrap();
            curve.order(&mut n, &mut ctx).unwrap();
            let big = |v: &openssl::bn::BigNumRef| v.to_owned().unwrap();

            // R, the point whose x is r: y = (x³ + ax + b)^((p+1)/4), as p ≡ 3 (mod 4).
            let mut rhs = BigNum::new().unwrap();
            let mut t = BigNum::new().unwrap();
            t.mod_exp(r, &BigNum::from_u32(3).unwrap(), &p, &mut ctx)
                .unwrap();
            let mut ax = BigNum::new().unwrap();
            ax.mod_mul(&a, r, &p, &mut ctx).unwrap();
            rhs.mod_add(&t, &ax, &p, &mut ctx).unwrap();
            let mut sum = BigNum::new().unwrap();
            sum.mod_add(&rhs, &b, &p, &mut ctx).unwrap();
            let mut exponent = BigNum::new().unwrap();
            exponent
                .rshift(&(&p + &BigNum::from_u32(1).unwrap()), 2)
                .unwrap();
            let mut y = BigNum::new().unwrap();
            y.mod_exp(&sum, &exponent, &p, &mut ctx).unwrap();
            let mut point = EcPoint::new(&curve).unwrap();
            point
                .set_affine_coordinates_gfp(&curve, r, &y, &mut ctx)
                .unwrap();

            // G' = k·R with k = s / (h + r·d').
            let h = BigNum::from_slice(&sha256(tbs)).unwrap();
            let mut d = BigNum::new().unwrap();
            n.rand_range(&mut d).unwrap();
            let mut rd = BigNum::new().unwrap();
            rd.mod_mul(r, &d, &n, &mut ctx).unwrap();
            let mut denominator = BigNum::new().unwrap();
            denominator.mod_add(&h, &rd, &n, &mut ctx).unwrap();
            let mut inverse = BigNum::new().unwrap();
            inverse.mod_inverse(&denominator, &n, &mut ctx).unwrap();
            let mut k = BigNum::new().unwrap();
            k.mod_mul(s, &inverse, &n, &mut ctx).unwrap();
            let mut generator = EcPoint::new(&curve).unwrap();
            generator.mul2(&curve, &point, &k, &mut ctx).unwrap();

            let mut forged = EcGroup::from_components(big(&p), big(&a), big(&b), &mut ctx).unwrap();
            let (mut gx, mut gy) = (BigNum::new().unwrap(), BigNum::new().unwrap());
            generator
                .affine_coordinates_gfp(&curve, &mut gx, &mut gy, &mut ctx)
                .unwrap();
            let mut on_forged = EcPoint::new(&forged).unwrap();
            on_forged
                .set_affine_coordinates_gfp(&forged, &gx, &gy, &mut ctx)
                .unwrap();
            forged
                .set_generator(on_forged, big(&n), BigNum::from_u32(1).unwrap())
                .unwrap();
            let mut public = EcPoint::new(&forged).unwrap();
            public.mul_generator2(&forged, &d, &mut ctx).unwrap();
            let key = EcKey::from_private_components(&forged, &d, &public).unwrap();
            let key = PKey::from_ec_key(key).unwrap();
            assert!(
                cert.verify(&key).unwrap(),
                "the forged key verifies the certificate"
            );
            key
        }

        /// A self-signed CA certificate named `cn` for `key`, valid now.
        fn ca_for_key(cn: &str, key: &PKey<Private>) -> X509 {
            ca_for_key_valid(cn, key, (0, 365))
        }

        /// The same, valid between these days from now.
        fn ca_for_key_valid(cn: &str, key: &PKey<Private>, days: (i64, i64)) -> X509 {
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
            let name = name.build();
            let mut builder = X509Builder::new().unwrap();
            builder.set_version(2).unwrap();
            builder.set_subject_name(&name).unwrap();
            builder.set_issuer_name(&name).unwrap();
            builder.set_pubkey(key).unwrap();
            let day = |n: i64| Asn1Time::from_unix(now() + n * DAY).unwrap();
            builder.set_not_before(&day(days.0)).unwrap();
            builder.set_not_after(&day(days.1)).unwrap();
            let constraints = BasicConstraints::new().critical().ca().build().unwrap();
            builder.append_extension(constraints).unwrap();
            builder.sign(key, MessageDigest::sha256()).unwrap();
            builder.build()
        }

        #[test]
        fn test_revocation_issuer_refuses_a_key_made_to_match_the_signature() {
            let pki = pki();
            let key = key_matching_signature_of(&pki.leaf.0);
            let forged = ca_for_key("Test OCSP Intermediate", &key);
            let chain = [
                pki.leaf.0.clone(),
                forged.clone(),
                pki.intermediate.0.clone(),
            ];
            let issuer = revocation_issuer(&pki.leaf.0, &chain).unwrap();
            assert_eq!(
                issuer.to_der().unwrap(),
                pki.intermediate.0.to_der().unwrap()
            );
            assert_eq!(
                revocation_issuer(&pki.leaf.0, &chain[..2]),
                Err(
                    "the issuer in the presented chain has a key on a curve of its own".to_string()
                )
            );
        }

        /// A leaf of `pki`'s intermediate whose CRL is `crl(leaf)`, checked by
        /// CRL with a certificate for a key made to match its signature placed
        /// before the intermediate in the chain.
        fn crl_status_with_a_forged_issuer(
            crl: impl FnOnce(&X509, &Identity, &Identity) -> openssl::x509::X509Crl,
        ) -> Result<RevocationStatus, String> {
            use std::io::{Read, Write};
            let pki = pki();
            let (ca, ca_key) = &pki.intermediate;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/ca.crl", listener.local_addr().unwrap());
            let leaf = super::make_test_leaf_with_crl_dp(ca, ca_key, &url);
            let key = key_matching_signature_of(&leaf);
            let forged = ca_for_key("Test OCSP Intermediate", &key);
            let body = crl(&leaf, &pki.intermediate, &(forged.clone(), key));
            let body = body.to_der().unwrap();
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 4096]);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&[head.as_bytes(), &body].concat());
            });
            crate::crl_revocation(
                &leaf,
                &[leaf.clone(), forged, ca.clone()],
                &crate::RevocationLimits::new(crate::Reach::Loopback),
            )
        }

        /// The same through the CRL check: a CRL signed with the made-up key
        /// must not clear the certificate...
        #[test]
        fn test_crl_signed_with_a_key_made_to_match_the_signature_is_refused() {
            let status = crl_status_with_a_forged_issuer(|_, _, (forged, key)| {
                super::make_test_crl_signed_by(86_400, forged, key)
            });
            assert!(
                status
                    .as_ref()
                    .is_err_and(|e| e.ends_with("CRL is not signed by the certificate's issuer")),
                "{status:?}"
            );
        }

        /// ...and the real one must still count.
        #[test]
        fn test_crl_of_the_real_issuer_counts_behind_a_forged_one() {
            let status = crl_status_with_a_forged_issuer(|leaf, issuer, _| listing(leaf, issuer));
            assert!(
                matches!(status, Ok(RevocationStatus::Revoked(_))),
                "{status:?}"
            );
        }

        /// A current CRL of `issuer` that lists `cert`.
        fn listing(cert: &X509, (issuer, key): &Identity) -> openssl::x509::X509Crl {
            use openssl::x509::extension::AuthorityKeyIdentifier;
            use openssl::x509::{CrlNumber, X509CrlBuilder, X509RevokedBuilder};
            let mut entry = X509RevokedBuilder::new().unwrap();
            entry.set_serial_number(cert.serial_number()).unwrap();
            entry
                .set_revocation_date(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            let mut builder = X509CrlBuilder::new().unwrap();
            builder.set_issuer_name(issuer.subject_name()).unwrap();
            builder
                .set_last_update(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            builder
                .set_next_update(&Asn1Time::days_from_now(7).unwrap())
                .unwrap();
            let dummy = X509Builder::new().unwrap();
            let ctx = dummy.x509v3_context(Some(issuer.as_ref()), None);
            let aki = AuthorityKeyIdentifier::new().issuer(true).build(&ctx);
            builder.append_extension(aki.unwrap()).unwrap();
            let number = CrlNumber::new(BigNum::from_u32(1).unwrap()).unwrap();
            builder.append_extension(number.build().unwrap()).unwrap();
            builder.add_revoked(entry.build()).unwrap();
            builder.sign(key, MessageDigest::sha256()).unwrap();
            builder.build().unwrap()
        }

        /// A store that trusts `pki`'s root.
        fn trusting(root: &X509) -> openssl::x509::store::X509Store {
            let mut store = openssl::x509::store::X509StoreBuilder::new().unwrap();
            store.add_cert(root.clone()).unwrap();
            store.build()
        }

        /// A trusted certificate gets the issuer of the path that trust
        /// validation built, wherever it comes from. The forged issuer of the
        /// attack in #274 has expired, so that path building passes it over
        /// and the certificate is trusted, but it comes first, so that the
        /// presented chain gives it.
        #[test]
        fn test_revocation_anchor_of_a_trusted_certificate_is_from_its_path() {
            let pki = pki();
            let store = trusting(&pki.root.0);
            let key = key_matching_signature_of(&pki.leaf.0);
            let forged = ca_for_key_valid("Test OCSP Intermediate", &key, (-30, -1));
            let chain = [pki.leaf.0.clone(), forged, pki.intermediate.0.clone()];
            let anchor = crate::revocation_anchor_with(Some(&store), &pki.leaf.0, &chain).unwrap();
            assert!(anchor.trusted);
            assert_eq!(
                anchor.issuer.to_der().unwrap(),
                pki.intermediate.0.to_der().unwrap()
            );

            // From the store, when the server does not present it.
            let direct = issue("direct.example.com", Role::Leaf, Some(&pki.root));
            let anchor = crate::revocation_anchor_with(
                Some(&store),
                &direct.0,
                std::slice::from_ref(&direct.0),
            )
            .unwrap();
            assert_eq!(
                anchor.issuer.to_der().unwrap(),
                pki.root.0.to_der().unwrap()
            );
            assert_eq!(
                revocation_issuer(&direct.0, std::slice::from_ref(&direct.0)).map(|_| ()),
                Err("issuer certificate is not in the presented chain".to_string())
            );
        }

        /// Without a path to take it from, the issuer comes from the presented
        /// chain, and the limits of a trusted certificate apply only when
        /// there is no trust store.
        #[test]
        fn test_revocation_anchor_without_a_trusted_path() {
            let pki = pki();
            let chain = [pki.leaf.0.clone(), pki.intermediate.0.clone()];
            let untrusted = trusting(&issue("Another Root", Role::Ca, None).0);
            for (store, trusted) in [(Some(&untrusted), false), (None, true)] {
                let anchor = crate::revocation_anchor_with(store, &pki.leaf.0, &chain).unwrap();
                assert_eq!(anchor.trusted, trusted);
                assert_eq!(
                    anchor.issuer.to_der().unwrap(),
                    pki.intermediate.0.to_der().unwrap()
                );
            }
        }

        /// An issuer from the presented chain must be a CA, as it would have
        /// to be in a path. One valid now is preferred, but an expired copy of
        /// the real issuer, which servers still send, is not refused.
        #[test]
        fn test_revocation_issuer_must_be_a_ca_and_one_valid_now_is_preferred() {
            let pki = pki();
            let (intermediate, key) = &pki.intermediate;
            let reissued = |role: Role, days: (i64, i64)| {
                let mut builder = X509Builder::new().unwrap();
                builder.set_version(2).unwrap();
                builder
                    .set_subject_name(intermediate.subject_name())
                    .unwrap();
                builder
                    .set_issuer_name(intermediate.subject_name())
                    .unwrap();
                builder.set_pubkey(key).unwrap();
                let day = |n: i64| Asn1Time::from_unix(now() + n * DAY).unwrap();
                builder.set_not_before(&day(days.0)).unwrap();
                builder.set_not_after(&day(days.1)).unwrap();
                if let Role::Ca = role {
                    let constraints = BasicConstraints::new().critical().ca().build().unwrap();
                    builder.append_extension(constraints).unwrap();
                } else {
                    let constraints = BasicConstraints::new().critical().build().unwrap();
                    builder.append_extension(constraints).unwrap();
                }
                builder.sign(key, MessageDigest::sha256()).unwrap();
                builder.build()
            };
            let chain = [pki.leaf.0.clone(), reissued(Role::Leaf, (-1, 30))];
            assert_eq!(
                revocation_issuer(&pki.leaf.0, &chain).map(|_| ()),
                Err("the issuer in the presented chain is not a CA".to_string())
            );
            let expired = reissued(Role::Ca, (-30, -1));
            let valid = reissued(Role::Ca, (-1, 30));
            let der = |cert: &X509| cert.to_der().unwrap();
            let chain = [pki.leaf.0.clone(), expired.clone()];
            assert_eq!(
                der(revocation_issuer(&pki.leaf.0, &chain).unwrap()),
                der(&expired)
            );
            let chain = [pki.leaf.0.clone(), expired, valid.clone()];
            assert_eq!(
                der(revocation_issuer(&pki.leaf.0, &chain).unwrap()),
                der(&valid)
            );
        }

        /// A forged issuer that is valid now and comes first makes OpenSSL's
        /// path fail, as it does not try the next candidate: each one is then
        /// tried alone, and the real issuer leads to the trusted root.
        #[test]
        fn test_revocation_anchor_finds_the_path_behind_a_valid_forged_issuer() {
            let pki = pki();
            let store = trusting(&pki.root.0);
            let key = key_matching_signature_of(&pki.leaf.0);
            let forged = ca_for_key("Test OCSP Intermediate", &key);
            let chain = [pki.leaf.0.clone(), forged, pki.intermediate.0.clone()];
            assert!(matches!(
                crate::validate_trust_with_store(&store, &pki.leaf.0, &chain),
                crate::TrustStatus::Untrusted { .. }
            ));
            let anchor = crate::revocation_anchor_with(Some(&store), &pki.leaf.0, &chain).unwrap();
            assert!(anchor.trusted);
            assert_eq!(
                anchor.issuer.to_der().unwrap(),
                pki.intermediate.0.to_der().unwrap()
            );
        }

        /// Certificates with the issuer's name in front of it, as many as the
        /// search used to stop at, do not hide the trusted path: they did not
        /// sign the certificate.
        #[test]
        fn test_revocation_anchor_finds_the_path_behind_many_decoys() {
            let pki = pki();
            let store = trusting(&pki.root.0);
            let other = issue("Other CA", Role::Ca, None);
            let mut chain = vec![pki.leaf.0.clone()];
            let decoy = || issue("Test OCSP Intermediate", Role::Ca, Some(&other)).0;
            chain.extend(std::iter::repeat_with(decoy).take(8));
            let key = key_matching_signature_of(&pki.leaf.0);
            chain.push(ca_for_key("Test OCSP Intermediate", &key));
            chain.push(pki.intermediate.0.clone());
            let anchor = crate::revocation_anchor_with(Some(&store), &pki.leaf.0, &chain).unwrap();
            assert!(anchor.trusted);
            assert_eq!(
                anchor.issuer.to_der().unwrap(),
                pki.intermediate.0.to_der().unwrap()
            );
        }

        /// A certificate with the name of an issuer higher up, in front of
        /// it, breaks OpenSSL's path as one in front of the first issuer does.
        #[test]
        fn test_revocation_anchor_finds_the_path_behind_a_decoy_higher_up() {
            let root = issue("Deep Root", Role::Ca, None);
            let upper = issue("Deep Upper CA", Role::Ca, Some(&root));
            let lower = issue("Deep Lower CA", Role::Ca, Some(&upper));
            let leaf = issue("deep.example", Role::Leaf, Some(&lower));
            let other = issue("Other CA", Role::Ca, None);
            let decoy = issue("Deep Upper CA", Role::Ca, Some(&other)).0;
            let forged = ca_for_key("Deep Lower CA", &key_matching_signature_of(&leaf.0));
            let chain = [
                leaf.0.clone(),
                forged,
                lower.0.clone(),
                decoy,
                upper.0.clone(),
            ];
            let store = trusting(&root.0);
            let anchor = crate::revocation_anchor_with(Some(&store), &leaf.0, &chain).unwrap();
            assert!(anchor.trusted);
            assert_eq!(anchor.issuer.to_der().unwrap(), lower.0.to_der().unwrap());
        }

        /// A chain with more certificates that may have issued one than can be
        /// tried was made so; none of them is taken as the issuer.
        #[test]
        fn test_revocation_anchor_of_a_chain_with_too_many_issuers() {
            let pki = pki();
            let store = trusting(&pki.root.0);
            let mut chain = vec![pki.leaf.0.clone()];
            chain.extend((0..20).map(|_| {
                let key = key_matching_signature_of(&pki.leaf.0);
                ca_for_key("Test OCSP Intermediate", &key)
            }));
            chain.push(pki.intermediate.0.clone());
            assert_eq!(
                crate::revocation_anchor_with(Some(&store), &pki.leaf.0, &chain).map(|_| ()),
                Err(
                    "the presented chain has too many paths through it to try them all".to_string()
                )
            );
        }

        /// Copies of a self-signed root, issued again with the same key, end a
        /// path, as in OpenSSL, rather than being tried in every order.
        #[test]
        fn test_copies_of_an_untrusted_root_do_not_use_the_search_up() {
            let pki = pki();
            let store = trusting(&issue("Other Root", Role::Ca, None).0);
            let mut chain = vec![pki.leaf.0.clone(), pki.intermediate.0.clone()];
            chain.extend(
                (1..=4)
                    .map(|days| ca_for_key_valid("Test OCSP Root", &pki.root.1, (0, 365 + days))),
            );
            let anchor = crate::revocation_anchor_with(Some(&store), &pki.leaf.0, &chain).unwrap();
            assert!(!anchor.trusted);
            assert_eq!(
                anchor.issuer.to_der().unwrap(),
                pki.intermediate.0.to_der().unwrap()
            );
        }

        /// A certificate for `subject`, named as issued by `issuer`, with
        /// `key` and signed with `signer`.
        fn cert_with(
            subject: &str,
            issuer: &str,
            serial: u32,
            key: &PKey<Private>,
            signer: &PKey<Private>,
        ) -> X509 {
            let name = |cn: &str| {
                let mut name = X509NameBuilder::new().unwrap();
                name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
                name.build()
            };
            let mut builder = X509Builder::new().unwrap();
            builder.set_version(2).unwrap();
            let serial = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
            builder.set_serial_number(&serial).unwrap();
            builder.set_subject_name(&name(subject)).unwrap();
            builder.set_issuer_name(&name(issuer)).unwrap();
            builder.set_pubkey(key).unwrap();
            let day = |n: i64| Asn1Time::from_unix(now() + n * DAY).unwrap();
            builder.set_not_before(&day(0)).unwrap();
            builder.set_not_after(&day(365)).unwrap();
            let constraints = BasicConstraints::new().critical().ca().build().unwrap();
            builder.append_extension(constraints).unwrap();
            builder.sign(signer, MessageDigest::sha256()).unwrap();
            builder.build()
        }

        /// A made-up issuer whose key signed many certificates named for its
        /// own issuer does not use the search up before the real issuer, beside
        /// it, is tried.
        #[test]
        fn test_revocation_anchor_tries_every_issuer_before_their_issuers() {
            let pki = pki();
            let store = trusting(&pki.root.0);
            let key = key_matching_signature_of(&pki.leaf.0);
            let forged = cert_with("Test OCSP Intermediate", "Forged Parent", 1, &key, &key);
            let mut chain = vec![pki.leaf.0.clone(), forged];
            chain.extend((2..22).map(|n| cert_with("Forged Parent", "Forged Root", n, &key, &key)));
            chain.push(pki.intermediate.0.clone());
            let anchor = crate::revocation_anchor_with(Some(&store), &pki.leaf.0, &chain).unwrap();
            assert!(anchor.trusted);
            assert_eq!(
                anchor.issuer.to_der().unwrap(),
                pki.intermediate.0.to_der().unwrap()
            );
        }

        /// A trusted path longer than the search goes is not taken for no
        /// path, which would leave the issuer to the presented chain.
        #[test]
        fn test_a_path_longer_than_the_search_goes_is_not_taken_for_none() {
            let root = issue("Long Root", Role::Ca, None);
            let mut issuer = root.clone();
            let mut above = Vec::new();
            for i in 0..=crate::MAX_PATH_LENGTH {
                issuer = issue(&format!("Long CA {i}"), Role::Ca, Some(&issuer));
                above.push(issuer.0.clone());
            }
            let leaf = issue("long.example", Role::Leaf, Some(&issuer));
            let other = issue("Other CA", Role::Ca, None);
            let name = format!("Long CA {}", crate::MAX_PATH_LENGTH);
            let mut chain = vec![leaf.0.clone(), issue(&name, Role::Ca, Some(&other)).0];
            chain.extend(above.into_iter().rev());
            let store = trusting(&root.0);
            assert_eq!(
                crate::revocation_anchor_with(Some(&store), &leaf.0, &chain).map(|_| ()),
                Err(
                    "the presented chain has too many paths through it to try them all".to_string()
                )
            );
        }

        /// An issuer from the trust store, which the server did not present,
        /// signing its response itself with no certificate attached.
        #[test]
        fn test_ocsp_response_of_an_issuer_from_the_store() {
            let pki = pki();
            let direct = issue("direct.example.com", Role::Leaf, Some(&pki.root));
            let der = signed_response(&direct.0, &pki.root.0, &pki.root, Answer::good());
            let status = ocsp_status_from_der(
                &der,
                "http://ocsp.test",
                &direct.0,
                &pki.root.0,
                std::slice::from_ref(&direct.0),
            );
            assert_eq!(status, Ok(RevocationStatus::Good));
        }

        /// A library caller may give only the intermediates.
        #[test]
        fn test_trust_of_a_chain_given_without_its_leaf() {
            let pki = pki();
            let store = trusting(&pki.root.0);
            let intermediates = [pki.intermediate.0.clone()];
            assert_eq!(
                crate::validate_trust_with_store(&store, &pki.leaf.0, &intermediates),
                crate::TrustStatus::Trusted
            );
        }

        fn now() -> i64 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
        }

        // `revocation_issuer` picks the anchor `ocsp_status_from_der` and the
        // CRL check trust, so it must be the certificate that signed the leaf.

        #[test]
        fn test_revocation_issuer_is_the_certificate_that_signed_the_leaf() {
            let pki = pki();
            let chain = [
                pki.leaf.0.clone(),
                pki.intermediate.0.clone(),
                pki.root.0.clone(),
            ];
            let issuer = revocation_issuer(&pki.leaf.0, &chain).unwrap();
            assert_eq!(
                issuer.to_der().unwrap(),
                pki.intermediate.0.to_der().unwrap()
            );
        }

        /// A chain carrying a forged issuer (same name, the forger's key):
        /// were it the anchor, a response or CRL signed with that key would
        /// report a revoked leaf as good.
        #[test]
        fn test_revocation_issuer_rejects_a_forged_issuer() {
            let pki = pki();
            let forged = issue("Test OCSP Intermediate", Role::Ca, None);
            let chain = [pki.leaf.0.clone(), forged.0.clone()];
            assert_eq!(
                revocation_issuer(&pki.leaf.0, &chain),
                Err("the issuer in the presented chain did not sign this certificate".to_string())
            );
        }

        /// The forged certificate comes first, so the name match picks it;
        /// the real issuer behind it is still found.
        #[test]
        fn test_revocation_issuer_finds_the_real_issuer_behind_a_forged_one() {
            let pki = pki();
            let forged = issue("Test OCSP Intermediate", Role::Ca, None);
            let chain = [
                pki.leaf.0.clone(),
                forged.0.clone(),
                pki.intermediate.0.clone(),
            ];
            let issuer = revocation_issuer(&pki.leaf.0, &chain).unwrap();
            assert_eq!(
                issuer.to_der().unwrap(),
                pki.intermediate.0.to_der().unwrap()
            );
        }
    }

    #[test]
    fn test_validate_trust_trusted_when_root_in_store() {
        let (ca, ca_key) = make_test_ca("Test Trust Root");
        let leaf = make_test_x509_signed_by("leaf.example.com", &ca, &ca_key);
        let store = make_store(&[&ca]);

        // The presented chain is [leaf, ca]; the store trusts the root.
        let status = super::validate_trust_with_store(&store, &leaf, &[leaf.clone(), ca.clone()]);
        assert_eq!(status, TrustStatus::Trusted);
    }

    #[test]
    fn test_validate_trust_untrusted_when_root_absent() {
        let (ca, ca_key) = make_test_ca("Test Trust Root");
        let leaf = make_test_x509_signed_by("leaf.example.com", &ca, &ca_key);
        // Store trusts an unrelated root, so the leaf cannot build a path.
        let (other, _) = make_test_ca("Unrelated Root");
        let store = make_store(&[&other]);

        let status = super::validate_trust_with_store(&store, &leaf, std::slice::from_ref(&leaf));
        match status {
            TrustStatus::Untrusted { reason } => {
                assert!(
                    reason.contains("unable to get local issuer"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("expected Untrusted, got {other:?}"),
        }
    }

    /// Without a CA bundle, as on Windows, the store has the roots built into
    /// the binary (#269), rather than not being built.
    #[test]
    fn test_without_a_bundle_the_store_has_the_built_in_roots() {
        let unreadable = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(unreadable.path(), b"not a certificate").unwrap();
        let missing = unreadable.path().with_extension("missing");
        for candidates in [vec![], vec![missing, unreadable.path().to_path_buf()]] {
            let store = super::build_trust_store(&candidates, &[]).unwrap();
            let roots = store.all_certificates().len();
            assert!(
                roots >= webpki_root_certs::TLS_SERVER_ROOT_CERTS.len().min(100),
                "{roots} roots"
            );
        }
    }

    /// A directory of hashed certificates, as `SSL_CERT_DIR` gives it, is used
    /// alone, as a bundle is; one without such a file is not.
    #[test]
    fn test_a_directory_of_hashed_certificates_is_used() {
        let (root, root_key) = make_test_ca("Directory Root");
        let leaf = make_test_x509_signed_by("leaf.example.com", &root, &root_key);
        let dir = tempfile::tempdir().unwrap();
        let empty = tempfile::tempdir().unwrap();
        std::fs::write(empty.path().join("README"), b"no certificates").unwrap();
        let name = format!("{:08x}.0", root.subject_name_hash());
        std::fs::write(dir.path().join(name), root.to_pem().unwrap()).unwrap();

        let dirs = [empty.path().to_path_buf(), dir.path().to_path_buf()];
        let store = super::build_trust_store(&[], &dirs).unwrap();
        let chain = std::slice::from_ref(&leaf);
        assert_eq!(
            super::validate_trust_with_store(&store, &leaf, chain),
            TrustStatus::Trusted
        );
        // The built-in roots were not added beside it.
        assert!(store.all_certificates().len() < 10);
        let store = super::build_trust_store(&[], &dirs[..1]).unwrap();
        assert!(store.all_certificates().len() >= 100);
    }

    /// A bundle or directory set by the user that cannot be used is reported,
    /// rather than other roots taking its place without a word.
    #[test]
    fn test_unusable_trust_settings_are_reported() {
        let unreadable = tempfile::NamedTempFile::new().unwrap();
        let empty = tempfile::tempdir().unwrap();
        let problems = super::trust_configuration_problems(
            Some(unreadable.path()),
            Some(empty.path().as_os_str()),
        );
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].starts_with("SSL_CERT_FILE is set to "));
        assert!(problems[1].starts_with("SSL_CERT_DIR is set to "));
        assert!(super::trust_configuration_problems(None, None).is_empty());
    }

    /// Without a bundle, a certificate among the roots counts as an anchor
    /// even if it is not self-signed, as Windows trusts whatever is in its
    /// root store, such as a CA whose own root is kept offline.
    #[test]
    fn test_a_root_that_is_not_self_signed_is_an_anchor() {
        let (root, root_key) = make_test_ca("Offline Root");
        let (issuing, issuing_key) =
            make_test_cert_with_eku("Issuing CA", (&root, &root_key), true, None);
        let (leaf, _) =
            make_test_cert_with_eku("issued.example", (&issuing, &issuing_key), false, None);
        let der = issuing.to_der().unwrap();
        let store = super::store_of_roots(std::iter::once(der.as_slice())).unwrap();
        assert_eq!(
            super::validate_trust_with_store(&store, &leaf, std::slice::from_ref(&leaf)),
            TrustStatus::Trusted
        );
    }

    /// A CA bundle, as the system or `SSL_CERT_FILE` gives it, is used alone.
    #[test]
    fn test_a_bundle_is_used_alone() {
        let (root, _) = make_test_ca("Bundle Root");
        let bundle = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(bundle.path(), root.to_pem().unwrap()).unwrap();
        let store = super::build_trust_store(&[bundle.path().to_path_buf()], &[]).unwrap();
        let roots = store.all_certificates();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].to_der().unwrap(), root.to_der().unwrap());
    }

    /// The Windows store is read: the test runner's has roots.
    #[cfg(windows)]
    #[test]
    fn test_the_windows_store_is_read() {
        assert!(!super::windows_roots().is_empty());
    }

    /// The roots built into the binary make a public host trusted.
    #[test]
    #[ignore] // network: connects to google.com
    fn test_built_in_roots_trust_a_public_host() {
        let tls = TLS::from("google.com", Some(443), false, false).unwrap();
        let chain = X509::stack_from_pem(tls.certificate.pem.as_bytes()).unwrap();
        let store = super::build_trust_store(&[], &[]).unwrap();
        assert_eq!(
            super::validate_trust_with_store(&store, &chain[0], &chain),
            TrustStatus::Trusted
        );
    }

    /// A certificate for `cn` issued by `issuer`, a CA when `ca` is true,
    /// with `eku` as its extended key usage when there is one.
    fn make_test_cert_with_eku(
        cn: &str,
        issuer: (&X509, &PKey<Private>),
        ca: bool,
        eku: Option<openssl::x509::X509Extension>,
    ) -> (X509, PKey<Private>) {
        use openssl::x509::extension::{BasicConstraints, KeyUsage};
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, cn)
            .unwrap();
        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name.build()).unwrap();
        builder.set_issuer_name(issuer.0.subject_name()).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        if ca {
            let constraints = BasicConstraints::new().critical().ca().build().unwrap();
            builder.append_extension(constraints).unwrap();
            let usage = KeyUsage::new().key_cert_sign().crl_sign().build().unwrap();
            builder.append_extension(usage).unwrap();
        }
        if let Some(eku) = eku {
            builder.append_extension(eku).unwrap();
        }
        builder.sign(issuer.1, MessageDigest::sha256()).unwrap();
        (builder.build(), key)
    }

    /// Trust is for a TLS server, as clients check it (#271): an intermediate
    /// limited to other uses, or a leaf that is, does not make a trusted chain.
    #[test]
    fn test_validate_trust_is_for_a_tls_server() {
        use openssl::x509::extension::ExtendedKeyUsage;
        let (root, root_key) = make_test_ca("Purpose Root");
        let store = make_store(&[&root]);
        let trust = |eku_of_intermediate: Option<openssl::x509::X509Extension>,
                     eku_of_leaf: Option<openssl::x509::X509Extension>| {
            let intermediate = make_test_cert_with_eku(
                "Purpose Intermediate",
                (&root, &root_key),
                true,
                eku_of_intermediate,
            );
            let (leaf, _) = make_test_cert_with_eku(
                "purpose.example",
                (&intermediate.0, &intermediate.1),
                false,
                eku_of_leaf,
            );
            super::validate_trust_with_store(&store, &leaf, &[leaf.clone(), intermediate.0])
        };
        let email = || Some(ExtendedKeyUsage::new().email_protection().build().unwrap());
        let server = || Some(ExtendedKeyUsage::new().server_auth().build().unwrap());
        let client = || Some(ExtendedKeyUsage::new().client_auth().build().unwrap());
        let any = || {
            Some(
                ExtendedKeyUsage::new()
                    .other("2.5.29.37.0")
                    .build()
                    .unwrap(),
            )
        };

        assert_eq!(trust(None, None), TrustStatus::Trusted);
        assert_eq!(trust(server(), server()), TrustStatus::Trusted);
        // Any use, as Chrome and the leaf's misissuance check accept it.
        assert_eq!(trust(any(), any()), TrustStatus::Trusted);
        for (intermediate, leaf) in [(email(), None), (email(), server()), (None, client())] {
            match trust(intermediate, leaf) {
                TrustStatus::Untrusted { reason } => {
                    assert!(reason.contains("purpose"), "unexpected reason: {reason}")
                }
                other => panic!("expected Untrusted, got {other:?}"),
            }
        }
    }

    /// The issuer of an intermediate, looked up for its revocation, is still
    /// found in the trust store: what it may be used for is not a TLS
    /// server's, which only the trust verdict checks.
    #[test]
    fn test_the_revocation_issuer_of_an_intermediate_is_its_trusted_root() {
        let (root, root_key) = make_test_ca("Anchor Root");
        let (intermediate, _) =
            make_test_cert_with_eku("Anchor Intermediate", (&root, &root_key), true, None);
        let store = make_store(&[&root]);
        let chain = [intermediate.clone()];
        let anchor = super::revocation_anchor_with(Some(&store), &intermediate, &chain).unwrap();
        assert!(anchor.trusted);
        assert_eq!(anchor.issuer.to_der().unwrap(), root.to_der().unwrap());
    }

    /// `cert` with its signature algorithm replaced, in both places, by one
    /// OpenSSL does not know.
    fn with_unknown_signature_algorithm(cert: &X509) -> X509 {
        // sha256WithRSAEncryption, and the same arc ending in 127.
        let known = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
        ];
        let mut der = cert.to_der().unwrap();
        let mut replaced = 0;
        let mut i = 0;
        while i + known.len() <= der.len() {
            if der[i..i + known.len()] == known {
                der[i + known.len() - 1] = 0x7f;
                replaced += 1;
            }
            i += 1;
        }
        assert_eq!(replaced, 2);
        X509::from_der(&der).unwrap()
    }

    /// A signature made with an algorithm this build does not know is not
    /// reported, as clients that know it may accept it, nor is the signature
    /// of a root, found as its own issuer, that cannot be checked (#273).
    #[test]
    fn test_analyze_chain_leaves_alone_what_this_build_cannot_check() {
        let (root, root_key) = make_test_ca("Unknown Algorithm Root");
        let leaf = make_test_x509_signed_by("leaf.example.com", &root, &root_key);
        for chain in [
            vec![leaf.clone(), with_unknown_signature_algorithm(&root)],
            vec![with_unknown_signature_algorithm(&leaf), root.clone()],
        ] {
            let warnings = super::analyze_certificate_chain(&chain[0], &chain);
            assert!(
                !warnings
                    .iter()
                    .any(|w| matches!(w, SecurityWarning::InvalidChainSignature(_))),
                "{warnings:?}"
            );
        }
    }

    /// A signature OpenSSL cannot check against the issuer's key, here an
    /// ECDSA signature and an RSA key, is reported like one that does not
    /// match (#273): no client can verify it either.
    #[test]
    fn test_analyze_chain_reports_a_signature_that_cannot_be_verified() {
        use openssl::ec::{EcGroup, EcKey};
        let (ca, _) = make_test_x509("Real CA");
        let group = EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let leaf = make_test_x509_signed_by("leaf.example.com", &ca, &ec_key);
        assert!(leaf.verify(&ca.public_key().unwrap()).is_err());

        let warnings = super::analyze_certificate_chain(&leaf, &[leaf.clone(), ca.clone()]);
        let messages: Vec<&String> = warnings
            .iter()
            .filter_map(|w| match w {
                SecurityWarning::InvalidChainSignature(message) => Some(message),
                _ => None,
            })
            .collect();
        assert_eq!(messages.len(), 1, "got: {warnings:?}");
        assert!(
            messages[0].starts_with(
                "Signature of certificate 'leaf.example.com' by its issuer 'Real CA' \
                 could not be verified: "
            ),
            "{}",
            messages[0]
        );
    }

    /// Creates a certificate signed with a weak algorithm (SHA1).
    fn make_test_x509_weak_sig(
        common_name: &str,
        issuer_cert: &X509,
        issuer_key: &PKey<Private>,
    ) -> X509 {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut subject_name = X509NameBuilder::new().unwrap();
        subject_name
            .append_entry_by_nid(openssl::nid::Nid::COMMONNAME, common_name)
            .unwrap();
        let subject_name = subject_name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&subject_name).unwrap();
        builder.set_issuer_name(issuer_cert.subject_name()).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        // Sign with SHA1 (weak)
        builder.sign(issuer_key, MessageDigest::sha1()).unwrap();

        builder.build()
    }

    #[test]
    fn test_find_issuer_cert_synthetic() {
        let (issuer_cert, issuer_key) = make_test_x509("Test CA");
        let leaf_cert = make_test_x509_signed_by("leaf.example.com", &issuer_cert, &issuer_key);

        let chain = vec![issuer_cert.clone()];
        let result = super::find_issuer_cert(&leaf_cert, &chain);
        assert!(result.is_some(), "Expected to find issuer cert in chain");
    }

    #[test]
    fn test_find_issuer_cert_not_found() {
        let (issuer_cert, issuer_key) = make_test_x509("Test CA");
        let leaf_cert = make_test_x509_signed_by("leaf.example.com", &issuer_cert, &issuer_key);

        // Chain contains an unrelated cert, not the actual issuer
        let (unrelated_cert, _) = make_test_x509("Unrelated CA");
        let chain = vec![unrelated_cert];
        let result = super::find_issuer_cert(&leaf_cert, &chain);
        assert!(
            result.is_none(),
            "Expected issuer not found in unrelated chain"
        );
    }

    #[test]
    fn test_is_self_signed_synthetic() {
        let (self_signed_cert, _) = make_test_x509("Self Signed Cert");
        assert!(
            super::is_self_signed_certificate(&self_signed_cert),
            "Certificate created by make_test_x509 should be self-signed"
        );
    }

    /// Builds a *self-issued* cert (subject == issuer) whose signature was
    /// made by a key other than the one it carries — it looks like a root by
    /// name but its signature does not verify against its own key. Also
    /// returns the private half of the key it carries, so it can still issue
    /// validly-signed children.
    fn make_test_x509_forged_self_issued(common_name: &str) -> (X509, PKey<Private>) {
        let (template, key) = make_test_x509(common_name);
        let (_, other_key) = make_test_x509("Other Key");

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_serial_number(template.serial_number()).unwrap();
        builder.set_subject_name(template.subject_name()).unwrap();
        builder.set_issuer_name(template.subject_name()).unwrap();
        builder.set_pubkey(&template.public_key().unwrap()).unwrap();
        builder.set_not_before(template.not_before()).unwrap();
        builder.set_not_after(template.not_after()).unwrap();
        builder.sign(&other_key, MessageDigest::sha256()).unwrap();
        (builder.build(), key)
    }

    #[test]
    fn test_self_issued_with_bad_signature_is_not_self_signed() {
        let (forged, _) = make_test_x509_forged_self_issued("Forged Root");
        assert!(
            !super::is_self_signed_certificate(&forged),
            "a self-issued cert whose signature does not verify is not self-signed"
        );
    }

    #[test]
    fn test_analyze_chain_flags_forged_self_issued_cert() {
        // A forged "root" used to be skipped as self-signed, so its bad
        // signature was never reported. The leaf is validly signed by the
        // root's key, so the only broken link is the root itself.
        let (forged, root_key) = make_test_x509_forged_self_issued("Forged Root");
        let leaf = make_test_x509_signed_by("leaf.example.com", &forged, &root_key);
        let warnings = super::analyze_certificate_chain(&leaf, &[leaf.clone(), forged]);
        assert!(
            warnings.iter().any(|w| matches!(
                w,
                super::SecurityWarning::InvalidChainSignature(msg)
                    if msg.starts_with("Certificate 'Forged Root'")
            )),
            "expected an InvalidChainSignature warning for the forged root, got {:?}",
            warnings
        );
    }

    #[test]
    fn test_is_not_self_signed_synthetic() {
        let (ca_cert, ca_key) = make_test_x509("Test CA");
        let leaf_cert = make_test_x509_signed_by("leaf.example.com", &ca_cert, &ca_key);
        assert!(
            !super::is_self_signed_certificate(&leaf_cert),
            "CA-signed certificate should not be self-signed"
        );
    }

    #[test]
    fn test_analyze_chain_clean() {
        let (ca_cert, ca_key) = make_test_x509("Clean CA");
        let leaf_cert = make_test_x509_signed_by("leaf.example.com", &ca_cert, &ca_key);

        let chain = vec![ca_cert];
        let warnings = super::analyze_certificate_chain(&leaf_cert, &chain);
        assert!(
            warnings.is_empty(),
            "Clean chain should have no warnings, got: {:?}",
            warnings
        );
    }

    #[test]
    fn test_analyze_chain_signature_verification() {
        let (ca, ca_key) = make_test_x509("Real CA");
        // An impostor CA sharing the *same subject name* but a different key.
        let (_, impostor_key) = make_test_x509("Real CA");

        // Correct chain: leaf genuinely signed by `ca` → no signature warning.
        let good_leaf = make_test_x509_signed_by("leaf.example.com", &ca, &ca_key);
        let good = super::analyze_certificate_chain(&good_leaf, &[good_leaf.clone(), ca.clone()]);
        assert!(
            !good
                .iter()
                .any(|w| matches!(w, SecurityWarning::InvalidChainSignature(_))),
            "validly signed chain should not warn, got: {:?}",
            good
        );

        // Forged chain: the leaf names `ca` as its issuer (so the issuer *is*
        // found in the chain) but was signed by the impostor's key, so the
        // signature does not validate against `ca`'s key.
        let forged_leaf = make_test_x509_signed_by("leaf.example.com", &ca, &impostor_key);
        let bad =
            super::analyze_certificate_chain(&forged_leaf, &[forged_leaf.clone(), ca.clone()]);
        assert!(
            bad.iter()
                .any(|w| matches!(w, SecurityWarning::InvalidChainSignature(_))),
            "a cryptographically invalid signature should warn, got: {:?}",
            bad
        );
    }

    #[test]
    fn test_analyze_chain_misordered_valid_signatures_no_false_positive() {
        // A valid chain presented out of issuer order must NOT be reported as
        // having invalid signatures — only as mis-ordered.
        let (root, root_key) = make_test_x509("Root");
        let intermediate = make_test_x509_signed_by("Intermediate", &root, &root_key);
        // Note: our synthetic intermediate is signed by the root's key, and the
        // leaf below is signed by the root too (make_test_x509_signed_by signs
        // with the passed key); presenting them out of order still yields valid
        // signatures against each cert's real issuer.
        let leaf = make_test_x509_signed_by("leaf.example.com", &root, &root_key);
        // Deliberately mis-ordered: [leaf, root, intermediate].
        let chain = [leaf.clone(), root.clone(), intermediate.clone()];
        let warnings = super::analyze_certificate_chain(&leaf, &chain);
        assert!(
            !warnings
                .iter()
                .any(|w| matches!(w, SecurityWarning::InvalidChainSignature(_))),
            "mis-ordered but validly-signed chain must not warn about signatures, got: {:?}",
            warnings
        );
    }

    /// Builds a certificate for `key`, self-signed when `issuer` is `None`,
    /// otherwise signed by the issuer's key (so keys that cannot sign, or that
    /// OpenSSL would refuse to sign with, can still be put in a certificate).
    fn make_test_cert_with_key(
        common_name: &str,
        key: &PKey<Private>,
        issuer: Option<(&X509, &PKey<Private>)>,
    ) -> X509 {
        make_test_cert_named(
            &[(openssl::nid::Nid::COMMONNAME, common_name)],
            key,
            issuer,
            MessageDigest::sha256(),
        )
    }

    /// Like [`make_test_cert_with_key`], with a caller-chosen subject (in
    /// order) and signature digest.
    fn make_test_cert_named(
        subject: &[(openssl::nid::Nid, &str)],
        key: &PKey<Private>,
        issuer: Option<(&X509, &PKey<Private>)>,
        digest: MessageDigest,
    ) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        for (nid, value) in subject {
            name.append_entry_by_nid(*nid, value).unwrap();
        }
        let name = name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        match issuer {
            Some((issuer_cert, _)) => builder.set_issuer_name(issuer_cert.subject_name()),
            None => builder.set_issuer_name(&name),
        }
        .unwrap();
        builder.set_pubkey(key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        let signing_key = issuer.map_or(key, |(_, issuer_key)| issuer_key);
        builder.sign(signing_key, digest).unwrap();
        builder.build()
    }

    fn rsa_key(bits: u32) -> PKey<Private> {
        PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap()
    }

    fn ec_key(curve: openssl::nid::Nid) -> PKey<Private> {
        let group = openssl::ec::EcGroup::from_curve_name(curve).unwrap();
        PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap()
    }

    fn weak_key_messages(warnings: &[SecurityWarning]) -> Vec<&str> {
        warnings
            .iter()
            .filter(|w| matches!(w, SecurityWarning::WeakKey(_)))
            .map(|w| w.message())
            .collect()
    }

    #[test]
    fn test_weak_key_reason_thresholds() {
        use openssl::nid::Nid;

        let (ca_cert, ca_key) = make_test_ca("Key Size CA");
        let reason = |key: PKey<Private>| {
            let cert = make_test_cert_with_key("key.example.com", &key, Some((&ca_cert, &ca_key)));
            super::weak_key_reason(&cert)
        };

        assert_eq!(
            reason(rsa_key(1024)).as_deref(),
            Some("RSA 1024-bit key (minimum 2048)")
        );
        assert_eq!(
            reason(rsa_key(2047)).as_deref(),
            Some("RSA 2047-bit key (minimum 2048)")
        );
        assert_eq!(reason(rsa_key(2048)), None);

        // RSA-PSS keys (id-RSASSA-PSS) are judged like rsaEncryption ones.
        let rsa_pss_key = |bits: u32| {
            let mut ctx = openssl::pkey_ctx::PkeyCtx::new_id(openssl::pkey::Id::RSA_PSS).unwrap();
            ctx.keygen_init().unwrap();
            ctx.set_rsa_keygen_bits(bits).unwrap();
            ctx.keygen().unwrap()
        };
        let pss_cert = make_test_cert_with_key(
            "pss.example.com",
            &rsa_pss_key(1024),
            Some((&ca_cert, &ca_key)),
        );
        assert_eq!(
            pss_cert.public_key().unwrap().id(),
            openssl::pkey::Id::RSA_PSS,
            "the certificate must carry an RSA-PSS key for this case to mean anything"
        );
        assert_eq!(
            super::weak_key_reason(&pss_cert).as_deref(),
            Some("RSA 1024-bit key (minimum 2048)")
        );
        assert_eq!(reason(rsa_pss_key(2048)), None);

        // DSA is weak at any size (#306).
        for bits in [1024, 2048, 3072] {
            let dsa = PKey::from_dsa(openssl::dsa::Dsa::generate(bits).unwrap()).unwrap();
            assert_eq!(
                reason(dsa).as_deref(),
                Some(&*format!(
                    "DSA {bits}-bit key (DSA is no longer approved for signatures, FIPS 186-5)"
                ))
            );
        }
        assert_eq!(
            reason(ec_key(Nid::X9_62_PRIME192V1)).as_deref(),
            Some("EC 192-bit key (minimum 224)")
        );
        assert_eq!(reason(ec_key(Nid::SECP224R1)), None);
        assert_eq!(reason(ec_key(Nid::X9_62_PRIME256V1)), None);
        // Fixed-strength curves have no size to judge.
        assert_eq!(reason(PKey::generate_ed25519().unwrap()), None);
    }

    #[test]
    fn test_analyze_chain_weak_leaf_key() {
        let (ca_cert, ca_key) = make_test_ca("Strong CA");
        let leaf = make_test_cert_with_key(
            "weak.example.com",
            &rsa_key(1024),
            Some((&ca_cert, &ca_key)),
        );

        let warnings = super::analyze_certificate_chain(&leaf, &[leaf.clone(), ca_cert]);
        assert_eq!(
            weak_key_messages(&warnings),
            ["Certificate uses a weak RSA 1024-bit key (minimum 2048)"],
            "got: {warnings:?}"
        );
    }

    #[test]
    fn test_analyze_chain_weak_intermediate_key() {
        let (root_cert, root_key) = make_test_ca("Strong Root");
        let int_key = rsa_key(1024);
        let int_cert =
            make_test_cert_with_key("Weak Intermediate", &int_key, Some((&root_cert, &root_key)));
        let leaf = make_test_cert_with_key(
            "ok.example.com",
            &rsa_key(2048),
            Some((&int_cert, &int_key)),
        );

        let warnings =
            super::analyze_certificate_chain(&leaf, &[leaf.clone(), int_cert, root_cert]);
        assert_eq!(
            weak_key_messages(&warnings),
            ["Intermediate certificate 'Weak Intermediate' uses a weak RSA 1024-bit key (minimum 2048)"],
            "got: {warnings:?}"
        );
    }

    #[test]
    fn test_analyze_chain_weak_root_key_is_skipped() {
        // Clients use their own copy of a trust anchor, so the key of a root
        // the server happens to send is not reported.
        let root_key = rsa_key(1024);
        let root_cert = make_test_cert_with_key("Weak Root", &root_key, None);
        let leaf = make_test_cert_with_key(
            "ok.example.com",
            &rsa_key(2048),
            Some((&root_cert, &root_key)),
        );

        let warnings = super::analyze_certificate_chain(&leaf, &[leaf.clone(), root_cert]);
        assert!(weak_key_messages(&warnings).is_empty(), "got: {warnings:?}");
    }

    #[test]
    fn test_analyze_chain_weak_self_signed_leaf_reported_once() {
        // A self-signed leaf is both the leaf and a "root": it is reported by
        // the leaf check, and not a second time from the chain.
        let leaf = make_test_cert_with_key("self.example.com", &rsa_key(1024), None);

        let warnings = super::analyze_certificate_chain(&leaf, std::slice::from_ref(&leaf));
        assert_eq!(
            weak_key_messages(&warnings),
            ["Certificate uses a weak RSA 1024-bit key (minimum 2048)"],
            "got: {warnings:?}"
        );
    }

    #[test]
    fn test_analyze_chain_duplicate_intermediate_reported_once() {
        // Servers sometimes send the same intermediate twice; it is one
        // certificate and one finding.
        let (root_cert, root_key) = make_test_ca("Strong Root");
        let int_key = rsa_key(1024);
        let int_cert =
            make_test_cert_with_key("Weak Intermediate", &int_key, Some((&root_cert, &root_key)));
        let leaf = make_test_cert_with_key(
            "ok.example.com",
            &rsa_key(2048),
            Some((&int_cert, &int_key)),
        );

        let warnings = super::analyze_certificate_chain(
            &leaf,
            &[leaf.clone(), int_cert.clone(), int_cert, root_cert],
        );
        assert_eq!(weak_key_messages(&warnings).len(), 1, "got: {warnings:?}");
    }

    #[test]
    fn test_analyze_chain_names_cn_less_intermediate_by_dn() {
        use openssl::nid::Nid;

        // Older CAs, the ones likely to have weak keys, are often named by
        // O/OU only: the message must still say which certificate it is.
        let (root_cert, root_key) = make_test_ca("Strong Root");
        let int_key = rsa_key(1024);
        let int_cert = make_test_cert_named(
            &[
                (Nid::ORGANIZATIONNAME, "Legacy Trust"),
                (Nid::ORGANIZATIONALUNITNAME, "Class 3 CA"),
            ],
            &int_key,
            Some((&root_cert, &root_key)),
            MessageDigest::sha256(),
        );
        let leaf = make_test_cert_with_key(
            "ok.example.com",
            &rsa_key(2048),
            Some((&int_cert, &int_key)),
        );

        let warnings =
            super::analyze_certificate_chain(&leaf, &[leaf.clone(), int_cert, root_cert]);
        assert_eq!(
            weak_key_messages(&warnings),
            [
                "Intermediate certificate 'O=Legacy Trust, OU=Class 3 CA' uses a weak RSA \
              1024-bit key (minimum 2048)"
            ],
            "got: {warnings:?}"
        );
    }

    #[test]
    fn test_subject_display_name() {
        use openssl::nid::Nid;

        let key = rsa_key(2048);
        let name = |subject: &[(Nid, &str)]| {
            super::subject_display_name(&make_test_cert_named(
                subject,
                &key,
                None,
                MessageDigest::sha256(),
            ))
        };
        // The CN wins when there is one...
        assert_eq!(
            name(&[(Nid::ORGANIZATIONNAME, "Org"), (Nid::COMMONNAME, "Some CA")]),
            "Some CA"
        );
        // ...otherwise the whole DN, in order...
        assert_eq!(
            name(&[
                (Nid::COUNTRYNAME, "US"),
                (Nid::ORGANIZATIONNAME, "Org, Inc.")
            ]),
            "C=US, O=Org, Inc."
        );
        // ...and "Unknown" only for an empty subject.
        assert_eq!(name(&[]), "Unknown");
    }

    #[test]
    fn test_analyze_chain_weak_signature_leaf_reported_once() {
        // The presented chain starts with the leaf; a SHA-1 leaf is one
        // finding, not a second one from the chain loop.
        let (ca_cert, ca_key) = make_test_ca("Strong CA");
        let weak_leaf = make_test_x509_weak_sig("weak.example.com", &ca_cert, &ca_key);

        let warnings = super::analyze_certificate_chain(&weak_leaf, &[weak_leaf.clone(), ca_cert]);
        let weak_signatures = warnings
            .iter()
            .filter(|w| matches!(w, SecurityWarning::WeakSignatureAlgorithm(_)))
            .count();
        assert_eq!(weak_signatures, 1, "got: {warnings:?}");
    }

    #[test]
    fn test_analyze_chain_sha1_root_signature_is_skipped() {
        // A root's own signature is never checked by clients, so a SHA-1
        // self-signed root the server sends is not a finding; a SHA-1
        // intermediate still is.
        let root_key = rsa_key(2048);
        let root_cert = make_test_cert_named(
            &[(openssl::nid::Nid::COMMONNAME, "SHA-1 Root")],
            &root_key,
            None,
            MessageDigest::sha1(),
        );
        let leaf = make_test_cert_with_key(
            "ok.example.com",
            &rsa_key(2048),
            Some((&root_cert, &root_key)),
        );
        let warnings = super::analyze_certificate_chain(&leaf, &[leaf.clone(), root_cert.clone()]);
        assert!(
            !warnings
                .iter()
                .any(|w| matches!(w, SecurityWarning::WeakSignatureAlgorithm(_))),
            "got: {warnings:?}"
        );

        let int_key = rsa_key(2048);
        let sha1_int = make_test_cert_named(
            &[(openssl::nid::Nid::COMMONNAME, "SHA-1 Intermediate")],
            &int_key,
            Some((&root_cert, &root_key)),
            MessageDigest::sha1(),
        );
        let leaf = make_test_cert_with_key(
            "ok.example.com",
            &rsa_key(2048),
            Some((&sha1_int, &int_key)),
        );
        let warnings =
            super::analyze_certificate_chain(&leaf, &[leaf.clone(), sha1_int, root_cert]);
        let messages: Vec<&str> = warnings
            .iter()
            .filter(|w| matches!(w, SecurityWarning::WeakSignatureAlgorithm(_)))
            .map(|w| w.message())
            .collect();
        assert_eq!(
            messages,
            [
                "Chain certificate 'SHA-1 Intermediate' uses weak signature algorithm: \
              sha1WithRSAEncryption"
            ],
            "got: {warnings:?}"
        );
    }

    #[test]
    fn test_chain_entry_describes_the_key() {
        use openssl::nid::Nid;

        let (ca_cert, ca_key) = make_test_ca("Key CA");
        let entry = |key: PKey<Private>| {
            super::chain_entry(&make_test_cert_with_key(
                "int.example.com",
                &key,
                Some((&ca_cert, &ca_key)),
            ))
        };

        let rsa = entry(rsa_key(1024));
        assert_eq!((rsa.key_algorithm.as_str(), rsa.key_bits), ("RSA", 1024));
        assert_eq!(rsa.key_label(), "RSA 1024-bit");
        assert_eq!(rsa.subject, "int.example.com");
        assert_eq!(rsa.issuer, "Key CA");

        assert_eq!(
            entry(ec_key(Nid::X9_62_PRIME256V1)).key_label(),
            "EC 256-bit"
        );
        assert_eq!(
            entry(PKey::generate_ed25519().unwrap()).key_algorithm,
            "ED25519"
        );

        // A key that could not be read, e.g. a library result deserialized
        // from before the field existed.
        let unread = Chain {
            key_algorithm: String::new(),
            key_bits: 0,
            ..rsa
        };
        assert_eq!(unread.key_label(), "unknown");
    }

    #[test]
    fn test_key_algorithm_names() {
        use openssl::pkey::Id;

        assert_eq!(super::key_algorithm_name(Id::RSA), "RSA");
        assert_eq!(super::key_algorithm_name(Id::RSA_PSS), "RSA-PSS");
        assert_eq!(super::key_algorithm_name(Id::EC), "EC");
        assert_eq!(super::key_algorithm_name(Id::ED448), "ED448");
        assert_eq!(super::key_algorithm_name(Id::X25519), "Unknown");
    }

    #[test]
    fn test_weak_key_caps_grade_via_build_grading_input() {
        let mut tls = make_test_tls();
        let strong = crate::build_grading_input(&tls.cipher, &tls.certificate, None);
        assert!(!strong.has_weak_key);

        tls.certificate
            .security_warnings
            .push(SecurityWarning::WeakKey(
                "Intermediate certificate 'Weak Intermediate' uses a weak RSA 1024-bit key \
                 (minimum 2048)"
                    .to_string(),
            ));
        let input = crate::build_grading_input(&tls.cipher, &tls.certificate, None);
        assert!(input.has_weak_key);
        let grade = grading::calculate_grade(&input);
        assert!(
            grade.score <= 69,
            "a weak key should cap the grade at C (69), got {} ({})",
            grade.score,
            grade.grade
        );
    }

    #[test]
    fn test_analyze_chain_weak_signature() {
        let (ca_cert, ca_key) = make_test_x509("Weak Sig CA");
        let weak_leaf = make_test_x509_weak_sig("weak.example.com", &ca_cert, &ca_key);

        let chain = vec![ca_cert];
        let warnings = super::analyze_certificate_chain(&weak_leaf, &chain);
        assert!(
            warnings
                .iter()
                .any(|w| matches!(w, super::SecurityWarning::WeakSignatureAlgorithm(_))),
            "Expected WeakSignatureAlgorithm warning for SHA1-signed cert, got: {:?}",
            warnings
        );
    }

    #[test]
    fn test_analyze_chain_incomplete() {
        let (ca_cert, ca_key) = make_test_x509("Real CA");
        let leaf_cert = make_test_x509_signed_by("leaf.example.com", &ca_cert, &ca_key);

        // Chain does NOT contain the issuer — it has an unrelated cert
        let (unrelated_cert, _) = make_test_x509("Unrelated CA");
        let chain = vec![unrelated_cert];
        let warnings = super::analyze_certificate_chain(&leaf_cert, &chain);
        assert!(
            warnings
                .iter()
                .any(|w| matches!(w, super::SecurityWarning::IncompleteChain(_))),
            "Expected IncompleteChain warning when issuer missing from chain, got: {:?}",
            warnings
        );
    }

    /// Creates a self-signed cert with the given Subject Alternative Names.
    fn make_test_x509_with_sans(common_name: &str, dns_names: &[&str]) -> X509 {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, common_name)
            .unwrap();
        let name = name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        if !dns_names.is_empty() {
            let mut san = openssl::x509::extension::SubjectAlternativeName::new();
            for d in dns_names {
                san.dns(d);
            }
            let ext = san.build(&builder.x509v3_context(None, None)).unwrap();
            builder.append_extension(ext).unwrap();
        }
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    /// Creates a cert signed by an issuer that expires in `days` days.
    fn make_test_x509_signed_by_expiring(
        common_name: &str,
        issuer_cert: &X509,
        issuer_key: &PKey<Private>,
        days: u32,
    ) -> X509 {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut subject_name = X509NameBuilder::new().unwrap();
        subject_name
            .append_entry_by_nid(openssl::nid::Nid::COMMONNAME, common_name)
            .unwrap();
        let subject_name = subject_name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&subject_name).unwrap();
        builder.set_issuer_name(issuer_cert.subject_name()).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(days).unwrap())
            .unwrap();
        builder.sign(issuer_key, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    // ── Feature 1: hostname / SAN matching ───────────────────────────

    #[test]
    fn test_matches_dns_name_exact_and_case_insensitive() {
        assert!(super::matches_dns_name("example.com", "example.com"));
        assert!(super::matches_dns_name("EXAMPLE.com", "example.com"));
        assert!(super::matches_dns_name("example.com.", "example.com"));
        assert!(!super::matches_dns_name("example.com", "other.com"));
    }

    #[test]
    fn test_matches_dns_name_wildcard() {
        assert!(super::matches_dns_name("*.example.com", "a.example.com"));
        assert!(super::matches_dns_name("*.example.com", "www.example.com"));
        // Wildcard matches exactly one label.
        assert!(!super::matches_dns_name("*.example.com", "example.com"));
        assert!(!super::matches_dns_name("*.example.com", "a.b.example.com"));
        assert!(!super::matches_dns_name("*.example.com", "a.example.org"));
        // Bare wildcard is not valid.
        assert!(!super::matches_dns_name("*.", "a."));
    }

    #[test]
    fn test_cert_matches_hostname_san() {
        let cert = make_test_x509_with_sans("example.com", &["example.com", "*.example.com"]);
        assert!(super::cert_matches_hostname("example.com", &cert));
        assert!(super::cert_matches_hostname("www.example.com", &cert));
        assert!(!super::cert_matches_hostname("example.org", &cert));
    }

    #[test]
    fn test_cert_matches_hostname_cn_fallback() {
        // No SANs -> falls back to CN.
        let (cert, _) = make_test_x509("fallback.example.com");
        assert!(super::cert_matches_hostname("fallback.example.com", &cert));
        assert!(!super::cert_matches_hostname("other.example.com", &cert));
    }

    #[test]
    fn test_cert_matches_hostname_san_ignores_cn() {
        // When SANs are present, CN is not consulted.
        let cert = make_test_x509_with_sans("cn.example.com", &["san.example.com"]);
        assert!(super::cert_matches_hostname("san.example.com", &cert));
        assert!(!super::cert_matches_hostname("cn.example.com", &cert));
    }

    #[test]
    fn test_cert_matches_hostname_idn() {
        // Certificates carry SANs in A-label (punycode) form; a unicode input
        // hostname must be converted before matching.
        let cert = make_test_x509_with_sans(
            "xn--bcher-kva.example",
            &["xn--bcher-kva.example", "*.xn--bcher-kva.example"],
        );
        assert!(super::cert_matches_hostname("bücher.example", &cert));
        assert!(super::cert_matches_hostname("www.bücher.example", &cert));
        assert!(!super::cert_matches_hostname("bücherei.example", &cert));
        // The A-label form itself still matches, of course.
        assert!(super::cert_matches_hostname("xn--bcher-kva.example", &cert));
    }

    #[test]
    fn test_to_ascii_hostname() {
        assert_eq!(
            super::to_ascii_hostname("bücher.example"),
            "xn--bcher-kva.example"
        );
        // ASCII input passes through unchanged.
        assert_eq!(super::to_ascii_hostname("example.com"), "example.com");
    }

    /// Creates a self-signed cert with the given iPAddress SANs (plus optional
    /// DNS SANs) so IP-address matching can be tested.
    fn make_test_x509_with_ip_sans(common_name: &str, ips: &[&str], dns: &[&str]) -> X509 {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, common_name)
            .unwrap();
        let name = name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        let mut san = openssl::x509::extension::SubjectAlternativeName::new();
        for d in dns {
            san.dns(d);
        }
        for ip in ips {
            san.ip(ip);
        }
        let ext = san.build(&builder.x509v3_context(None, None)).unwrap();
        builder.append_extension(ext).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    #[test]
    fn test_unbracket_host() {
        assert_eq!(super::unbracket_host("[::1]"), "::1");
        assert_eq!(
            super::unbracket_host("[2606:4700:4700::1111]"),
            "2606:4700:4700::1111"
        );
        assert_eq!(super::unbracket_host("example.com"), "example.com");
        assert_eq!(super::unbracket_host("1.1.1.1"), "1.1.1.1");
        // Unbalanced brackets are left untouched.
        assert_eq!(super::unbracket_host("[::1"), "[::1");
    }

    #[test]
    fn test_cert_matches_hostname_ip_san() {
        // A cert valid for 127.0.0.1 (and example.com) must match the IP target.
        let cert = make_test_x509_with_ip_sans("server", &["127.0.0.1"], &["example.com"]);
        assert!(super::cert_matches_hostname("127.0.0.1", &cert));
        // ... but not a different IP.
        assert!(!super::cert_matches_hostname("10.0.0.1", &cert));
        // The DNS SAN still works for its name.
        assert!(super::cert_matches_hostname("example.com", &cert));
    }

    #[test]
    fn test_cert_matches_hostname_ip_v6_san() {
        let cert = make_test_x509_with_ip_sans("server", &["::1"], &[]);
        // Different textual forms of the same address must match (byte compare).
        assert!(super::cert_matches_hostname("::1", &cert));
        assert!(super::cert_matches_hostname("0:0:0:0:0:0:0:1", &cert));
        assert!(!super::cert_matches_hostname("::2", &cert));
    }

    #[test]
    fn test_ip_target_dns_only_cert_is_mismatch() {
        // An IP target against a DNS-only cert is correctly a mismatch (RFC 6125:
        // IPs are not matched against DNS names).
        let cert = make_test_x509_with_sans("example.com", &["example.com"]);
        assert!(!super::cert_matches_hostname("127.0.0.1", &cert));
    }

    #[test]
    fn test_ip_target_cn_fallback_when_no_ip_san() {
        // Self-signed/internal certs sometimes put the IP only in the CN.
        let (cert, _) = make_test_x509("10.0.0.5");
        assert!(super::cert_matches_hostname("10.0.0.5", &cert));
        assert!(!super::cert_matches_hostname("10.0.0.6", &cert));
    }

    #[test]
    fn test_hostname_mismatch_emitted_via_from_is_not_possible_offline() {
        // The HostnameMismatch warning is produced inside TLS::from, which needs
        // a live connection; here we just assert the matching primitive behaves.
        let cert = make_test_x509_with_sans("example.com", &["example.com"]);
        assert!(!super::cert_matches_hostname("evil.com", &cert));
    }

    // ── Feature 2: chain ordering ────────────────────────────────────

    #[test]
    fn test_chain_well_ordered() {
        let (ca_cert, ca_key) = make_test_x509("Order CA");
        let leaf = make_test_x509_signed_by("leaf.example.com", &ca_cert, &ca_key);
        // Correct order: leaf then its issuer.
        let ordered = vec![leaf.clone(), ca_cert.clone()];
        assert!(super::is_chain_well_ordered(&ordered));
        // Single-element and empty chains are trivially ordered.
        assert!(super::is_chain_well_ordered(std::slice::from_ref(&leaf)));
        assert!(super::is_chain_well_ordered(&[]));
    }

    #[test]
    fn test_chain_misordered_detected() {
        let (ca_cert, ca_key) = make_test_x509("Order CA");
        let leaf = make_test_x509_signed_by("leaf.example.com", &ca_cert, &ca_key);
        // Wrong order: CA before the leaf it issued.
        let misordered = vec![ca_cert.clone(), leaf.clone()];
        assert!(!super::is_chain_well_ordered(&misordered));

        let warnings = super::analyze_certificate_chain(&leaf, &misordered);
        assert!(
            warnings
                .iter()
                .any(|w| matches!(w, super::SecurityWarning::InvalidChainOrder(_))),
            "Expected InvalidChainOrder warning, got: {:?}",
            warnings
        );
    }

    // ── Feature 3: intermediate expiry ───────────────────────────────

    #[test]
    fn test_expiring_intermediate_detected() {
        let (root_cert, root_key) = make_test_x509("Expiry Root");
        // Intermediate signed by root, expiring in 10 days (< 30 day threshold).
        let intermediate =
            make_test_x509_signed_by_expiring("Intermediate CA", &root_cert, &root_key, 10);
        let leaf = make_test_x509_signed_by("leaf.example.com", &intermediate, &root_key);

        let chain = vec![leaf.clone(), intermediate.clone()];
        let warnings = super::analyze_certificate_chain(&leaf, &chain);
        assert!(
            warnings
                .iter()
                .any(|w| matches!(w, super::SecurityWarning::ExpiringIntermediate(_))),
            "Expected ExpiringIntermediate warning, got: {:?}",
            warnings
        );
    }

    #[test]
    fn test_expiring_leaf_not_reported_as_intermediate() {
        // The leaf is part of the presented chain; even when it is expiring it
        // must NOT be reported as an ExpiringIntermediate (its expiry is surfaced
        // separately via is_expired).
        let (ca_cert, ca_key) = make_test_x509("Dedup CA");
        let leaf = make_test_x509_signed_by_expiring("leaf.example.com", &ca_cert, &ca_key, 10);

        let chain = vec![leaf.clone(), ca_cert.clone()];
        let warnings = super::analyze_certificate_chain(&leaf, &chain);
        assert!(
            !warnings
                .iter()
                .any(|w| matches!(w, super::SecurityWarning::ExpiringIntermediate(_))),
            "Leaf should not be reported as an expiring intermediate, got: {:?}",
            warnings
        );
    }

    #[test]
    fn test_healthy_intermediate_no_expiry_warning() {
        let (root_cert, root_key) = make_test_x509("Healthy Root");
        // Intermediate valid for a year — no expiry warning expected.
        let intermediate =
            make_test_x509_signed_by_expiring("Healthy Intermediate", &root_cert, &root_key, 365);
        let leaf = make_test_x509_signed_by("leaf.example.com", &intermediate, &root_key);

        let chain = vec![leaf.clone(), intermediate.clone()];
        let warnings = super::analyze_certificate_chain(&leaf, &chain);
        assert!(
            !warnings
                .iter()
                .any(|w| matches!(w, super::SecurityWarning::ExpiringIntermediate(_))),
            "Did not expect ExpiringIntermediate warning, got: {:?}",
            warnings
        );
    }

    // ── Feature 7: fingerprints ──────────────────────────────────────

    #[test]
    fn test_fingerprint_format() {
        let (cert, _) = make_test_x509("fp.example.com");
        let sha256 = super::fingerprint(&cert, MessageDigest::sha256());
        // 32 bytes -> 32 hex pairs joined by 31 colons = 95 chars.
        assert_eq!(sha256.len(), 95, "sha256 fingerprint: {}", sha256);
        assert!(sha256.split(':').all(|p| p.len() == 2));
        assert!(sha256.chars().all(|c| c.is_ascii_hexdigit() || c == ':'));
        // Uppercase hex.
        assert_eq!(sha256, sha256.to_uppercase());

        let sha1 = super::fingerprint(&cert, MessageDigest::sha1());
        // 20 bytes -> 20 pairs + 19 colons = 59 chars.
        assert_eq!(sha1.len(), 59, "sha1 fingerprint: {}", sha1);
    }

    #[test]
    fn test_get_certificate_info_populates_fingerprints() {
        let (cert, _) = make_test_x509("info.example.com");
        let info = super::get_certificate_info(&cert);
        assert!(!info.cert_sha256.is_empty());
        assert!(!info.cert_sha1.is_empty());
        assert_ne!(info.cert_sha256, info.cert_sha1);
    }

    // ── Feature 1 (scan → findings/grade): scan analysis ─────────────

    fn proto(
        version: crate::probe::ProtoVersion,
        supported: bool,
        ciphers: &[&str],
    ) -> crate::probe::ProtocolSupport {
        crate::probe::ProtocolSupport {
            version,
            tested: true,
            supported,
            ciphers: ciphers.iter().map(|s| s.to_string()).collect(),
            ciphers_complete: supported,
            key_exchanges: None,
            key_exchanges_complete: false,
        }
    }

    #[test]
    fn test_is_weak_cipher() {
        assert!(super::is_weak_cipher("RC4-SHA"));
        assert!(super::is_weak_cipher("RC4-MD5"));
        assert!(super::is_weak_cipher("DES-CBC3-SHA")); // 3DES
        assert!(super::is_weak_cipher("DES-CBC-SHA")); // single DES
        assert!(super::is_weak_cipher("ADH-AES128-SHA")); // anonymous
        assert!(super::is_weak_cipher("EXP-RC2-CBC-MD5")); // export
        assert!(super::is_weak_cipher("NULL-SHA"));

        assert!(!super::is_weak_cipher("ECDHE-RSA-AES256-GCM-SHA384"));
        assert!(!super::is_weak_cipher("AES128-GCM-SHA256"));
        assert!(!super::is_weak_cipher("TLS_AES_256_GCM_SHA384"));
    }

    // ── #217: weaknesses of the negotiated connection ───────────────

    fn negotiated_cipher(version: &str, name: &str) -> super::Cipher {
        super::Cipher {
            name: name.to_string(),
            version: version.to_string(),
            bits: 128,
            alpn: None,
            key_exchange: None,
        }
    }

    #[test]
    fn test_analyze_negotiated_flags_old_protocols() {
        for version in ["SSLv3", "TLSv1", "TLSv1.1"] {
            let w = super::analyze_negotiated(&negotiated_cipher(version, "AES128-SHA"));
            assert!(
                matches!(&w[..], [super::SecurityWarning::WeakProtocol(m)] if m.contains(version)),
                "{version}: {w:?}"
            );
        }
    }

    #[test]
    fn test_analyze_negotiated_modern_connection_is_clean() {
        for (version, name) in [
            ("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256"),
            ("TLSv1.3", "TLS_AES_256_GCM_SHA384"),
        ] {
            assert!(super::analyze_negotiated(&negotiated_cipher(version, name)).is_empty());
        }
    }

    #[test]
    fn test_analyze_negotiated_flags_weak_cipher() {
        for name in ["RC4-SHA", "DES-CBC3-SHA"] {
            let w = super::analyze_negotiated(&negotiated_cipher("TLSv1.2", name));
            assert!(
                matches!(&w[..], [super::SecurityWarning::WeakCipher(m)] if m.contains(name)),
                "{name}: {w:?}"
            );
        }
        // Both at once: one warning each.
        let w = super::analyze_negotiated(&negotiated_cipher("TLSv1", "RC4-MD5"));
        assert_eq!(w.len(), 2, "{w:?}");
    }

    fn dhe(bits: u32) -> crate::kex::KeyExchange {
        crate::kex::KeyExchange {
            method: crate::kex::KexMethod::Dhe,
            group: None,
            bits: Some(bits),
            dh_prime: None,
        }
    }

    #[test]
    fn test_analyze_negotiated_flags_weak_key_exchange() {
        let mut cipher = negotiated_cipher("TLSv1.2", "DHE-RSA-AES128-GCM-SHA256");
        cipher.key_exchange = Some(dhe(1024));
        let w = super::analyze_negotiated(&cipher);
        assert!(
            matches!(&w[..], [super::SecurityWarning::WeakKeyExchange(m)]
                if m == "Connection negotiated a weak key exchange: DHE 1024-bit group (minimum 2048)"),
            "{w:?}"
        );
        // A 2048-bit group, or a key exchange that could not be read, is clean.
        cipher.key_exchange = Some(dhe(2048));
        assert!(super::analyze_negotiated(&cipher).is_empty());
        cipher.key_exchange = None;
        assert!(super::analyze_negotiated(&cipher).is_empty());
    }

    #[test]
    fn test_weak_key_exchange_caps_the_grade() {
        let mut tls = make_test_tls();
        tls.cipher.key_exchange = Some(dhe(1024));
        let input = super::build_grading_input(&tls.cipher, &tls.certificate, None);
        assert_eq!(input.key_exchange, Some(dhe(1024)));
        assert_eq!(grading::calculate_grade(&input).grade, "C");
    }

    fn classical_findings(tls: &TLS) -> usize {
        tls.certificate
            .security_warnings
            .iter()
            .filter(|w| matches!(w, SecurityWarning::ClassicalKeyExchange(_)))
            .count()
    }

    fn quantum_findings(tls: &TLS) -> Vec<&str> {
        tls.certificate
            .security_warnings
            .iter()
            .filter(|w| matches!(w, SecurityWarning::QuantumVulnerableKey(_)))
            .map(SecurityWarning::message)
            .collect()
    }

    /// #307: NIST's status for each kind of certificate key.
    #[test]
    fn test_quantum_transition() {
        use openssl::nid::Nid;

        let (ca_cert, ca_key) = make_test_ca("Transition CA");
        let status = |key: PKey<Private>| {
            let cert = make_test_cert_with_key("pq.example.com", &key, Some((&ca_cert, &ca_key)));
            super::quantum_transition(&cert)
        };
        const NOW: &str =
            "key, which NIST deprecates now and disallows for new signatures after 2027-12-31";
        const LATER: &str = "key, which NIST accepts through 2028-12-31, then deprecates, and \
                             plans to disallow after 2032-12-31";
        for (key, name, when) in [
            (ec_key(Nid::SECP224R1), "P-224", NOW),
            (ec_key(Nid::X9_62_PRIME256V1), "P-256", NOW),
            (PKey::generate_ed25519().unwrap(), "Ed25519", NOW),
            (ec_key(Nid::SECP384R1), "P-384", LATER),
            (ec_key(Nid::SECP521R1), "P-521", LATER),
            (PKey::generate_ed448().unwrap(), "Ed448", LATER),
            (rsa_key(2048), "RSA 2048-bit", LATER),
            (rsa_key(3072), "RSA 3072-bit", LATER),
        ] {
            assert_eq!(status(key), Some(format!("{name} {when}")), "{name}");
        }
        // Another curve is named by its size; a key already reported as weak
        // is left to that finding.
        assert_eq!(
            status(ec_key(Nid::SECP256K1)),
            Some(format!("EC 256-bit {NOW}"))
        );
        assert_eq!(status(rsa_key(1024)), None);
        let dsa = PKey::from_dsa(openssl::dsa::Dsa::generate(2048).unwrap()).unwrap();
        assert_eq!(status(dsa), None);
    }

    /// #307: the leaf and each presented intermediate, not the root the server
    /// sends; informational, and once however often it is applied.
    #[test]
    fn test_apply_crypto_transition() {
        use openssl::nid::Nid;

        let (root, root_key) = make_test_ca("Transition Root");
        let intermediate_key = ec_key(Nid::SECP384R1);
        let intermediate =
            make_test_cert_with_key("Transition R1", &intermediate_key, Some((&root, &root_key)));
        let leaf_key = ec_key(Nid::X9_62_PRIME256V1);
        let leaf = make_test_cert_with_key(
            "pq.example.com",
            &leaf_key,
            Some((&intermediate, &intermediate_key)),
        );
        let mut tls = make_test_tls();
        tls.certificate.pem = String::from_utf8(
            [&leaf, &intermediate, &root]
                .iter()
                .flat_map(|c| c.to_pem().unwrap())
                .collect(),
        )
        .unwrap();
        let before = tls.assess(&crate::verdict::VerdictPolicy::default());
        tls.apply_crypto_transition();
        tls.apply_crypto_transition();
        assert_eq!(
            quantum_findings(&tls),
            [
                "Certificate has a quantum-vulnerable P-256 key, which NIST deprecates now and \
                 disallows for new signatures after 2027-12-31",
                "Intermediate certificate 'Transition R1' has a quantum-vulnerable P-384 key, \
                 which NIST accepts through 2028-12-31, then deprecates, and plans to disallow \
                 after 2032-12-31",
            ]
        );
        let after = tls.assess(&crate::verdict::VerdictPolicy::default());
        assert_eq!(after.verdict, before.verdict);
        assert!(after.findings.iter().any(|f| f.code
            == crate::verdict::FindingCode::QuantumVulnerableKey
            && f.severity == crate::verdict::Severity::Info));

        // Without a chain to read, nothing is reported.
        let mut tls = make_test_tls();
        tls.certificate.pem = String::new();
        tls.apply_crypto_transition();
        assert!(quantum_findings(&tls).is_empty());
    }

    #[test]
    fn test_apply_pq_check() {
        // Post-quantum (the test default): nothing to report.
        let mut tls = make_test_tls();
        tls.apply_pq_check();
        assert_eq!(classical_findings(&tls), 0);

        // Unknown: neither post-quantum nor classical, so no finding.
        tls.cipher.key_exchange = None;
        tls.apply_pq_check();
        assert_eq!(classical_findings(&tls), 0);

        // Classical: one Info finding, however often it is applied.
        tls.cipher.key_exchange = Some(crate::kex::KeyExchange {
            method: crate::kex::KexMethod::Ecdhe,
            group: Some("x25519".to_string()),
            bits: Some(253),
            dh_prime: None,
        });
        let before = tls
            .assess(&crate::verdict::VerdictPolicy::default())
            .verdict;
        tls.apply_pq_check();
        tls.apply_pq_check();
        assert_eq!(classical_findings(&tls), 1);
        let message = tls.certificate.security_warnings.last().unwrap().message();
        assert!(
            message.contains("classical key exchange ECDHE x25519"),
            "{message}"
        );
        // Informational: the status is unchanged.
        let after = tls.assess(&crate::verdict::VerdictPolicy::default());
        assert_eq!(after.verdict, before);
        assert!(after.findings.iter().any(|f| f.code
            == crate::verdict::FindingCode::ClassicalKeyExchange
            && f.severity == crate::verdict::Severity::Info));
    }

    #[test]
    fn test_analyze_scan_flags_weaknesses() {
        let scan = crate::probe::TlsScan {
            timed_out: false,
            protocols: vec![
                proto(ProtoVersion::Ssl3, true, &[]),
                proto(ProtoVersion::Tls1_0, false, &[]),
                proto(ProtoVersion::Tls1_1, true, &["ECDHE-RSA-AES128-SHA"]),
                proto(
                    ProtoVersion::Tls1_2,
                    true,
                    &["ECDHE-RSA-AES256-GCM-SHA384", "RC4-SHA", "DES-CBC3-SHA"],
                ),
                proto(ProtoVersion::Tls1_3, true, &["TLS_AES_256_GCM_SHA384"]),
            ],
        };
        let warnings = super::analyze_scan(&scan);

        // Obsolete + deprecated protocols flagged (SSLv3, TLSv1.1); supported
        // modern versions not flagged; unsupported TLSv1.0 not flagged.
        let protos: Vec<&String> = warnings
            .iter()
            .filter_map(|w| match w {
                super::SecurityWarning::WeakProtocol(m) => Some(m),
                _ => None,
            })
            .collect();
        assert!(protos.iter().any(|m| m.contains("SSLv3")));
        assert!(protos.iter().any(|m| m.contains("TLSv1.1")));
        assert!(!protos.iter().any(|m| m.contains("TLSv1.0"))); // not supported
        assert!(!protos.iter().any(|m| m.contains("TLSv1.2")));
        assert!(!protos.iter().any(|m| m.contains("TLSv1.3")));

        // Weak ciphers flagged once each; strong ones not flagged.
        let ciphers: Vec<&String> = warnings
            .iter()
            .filter_map(|w| match w {
                super::SecurityWarning::WeakCipher(m) => Some(m),
                _ => None,
            })
            .collect();
        assert_eq!(
            ciphers.len(),
            2,
            "expected RC4-SHA and DES-CBC3-SHA, got {:?}",
            ciphers
        );
        assert!(ciphers.iter().any(|m| m.contains("RC4-SHA")));
        assert!(ciphers.iter().any(|m| m.contains("DES-CBC3-SHA")));
    }

    fn kex(
        method: crate::kex::KexMethod,
        group: Option<&str>,
        bits: Option<u32>,
    ) -> crate::kex::KeyExchange {
        crate::kex::KeyExchange {
            method,
            group: group.map(str::to_string),
            bits,
            dh_prime: None,
        }
    }

    /// A scan whose only entries are TLS 1.2 and 1.3, accepting `tls12` and
    /// `tls13` key exchanges.
    fn kex_scan(
        tls12: Vec<crate::kex::KeyExchange>,
        tls13: Vec<crate::kex::KeyExchange>,
    ) -> crate::probe::TlsScan {
        let mut v12 = proto(ProtoVersion::Tls1_2, true, &["ECDHE-RSA-AES256-GCM-SHA384"]);
        v12.key_exchanges = Some(tls12);
        v12.key_exchanges_complete = true;
        let mut v13 = proto(ProtoVersion::Tls1_3, true, &["TLS_AES_256_GCM_SHA384"]);
        v13.key_exchanges = Some(tls13);
        v13.key_exchanges_complete = true;
        crate::probe::TlsScan {
            timed_out: false,
            protocols: vec![v12, v13],
        }
    }

    #[test]
    fn test_analyze_scan_flags_weak_key_exchanges() {
        use crate::kex::KexMethod::{Dhe, Ecdhe, MlKem};
        let p192 = kex(Ecdhe, Some("secp192r1"), Some(192));
        let scan = kex_scan(
            vec![
                kex(Ecdhe, Some("x25519"), Some(253)),
                p192.clone(),
                kex(Dhe, None, Some(1024)),
            ],
            // The same weak group at TLS 1.3 is reported once.
            vec![kex(MlKem, Some("X25519MLKEM768"), None), p192],
        );
        let messages: Vec<String> = super::analyze_scan(&scan)
            .iter()
            .filter(|w| matches!(w, SecurityWarning::WeakKeyExchange(_)))
            .map(|w| w.message().to_string())
            .collect();
        assert_eq!(
            messages,
            [
                "Server accepts weak key exchange group secp192r1: ECDHE 192-bit curve (minimum 224)",
                "Server accepts a weak key exchange: DHE 1024-bit group (minimum 2048)",
            ]
        );

        // An unsupported version's list is not read.
        let mut scan = kex_scan(vec![kex(Dhe, None, Some(1024))], vec![]);
        scan.protocols[0].supported = false;
        assert!(super::analyze_scan(&scan).is_empty());
    }

    /// #313: RSA key exchange, negotiated or accepted.
    #[test]
    fn test_rsa_key_exchange_is_a_finding() {
        use crate::kex::KexMethod::{Ecdhe, Rsa};

        let rsa_findings = |warnings: Vec<SecurityWarning>| -> Vec<String> {
            warnings
                .iter()
                .filter(|w| matches!(w, SecurityWarning::RsaKeyExchange(_)))
                .map(|w| w.message().to_string())
                .collect()
        };
        let mut cipher = negotiated_cipher("TLSv1.2", "AES128-GCM-SHA256");
        cipher.key_exchange = Some(kex(Rsa, None, None));
        assert_eq!(
            rsa_findings(super::analyze_negotiated(&cipher)),
            [
                "Connection negotiated RSA key exchange: no forward secrecy, and \
              RSAES-PKCS1-v1_5 key transport, which NIST disallows"
            ]
        );
        cipher.key_exchange = Some(kex(Ecdhe, Some("x25519"), Some(253)));
        assert!(rsa_findings(super::analyze_negotiated(&cipher)).is_empty());
        // Unidentified: not a finding, even with an RSA-looking suite name.
        cipher.key_exchange = None;
        assert!(rsa_findings(super::analyze_negotiated(&cipher)).is_empty());

        let scan = kex_scan(
            vec![kex(Ecdhe, Some("x25519"), Some(253)), kex(Rsa, None, None)],
            vec![],
        );
        assert_eq!(
            rsa_findings(super::analyze_scan(&scan)),
            [
                "Server accepts RSA key exchange: no forward secrecy for the clients that use \
              it, and RSAES-PKCS1-v1_5 key transport, which NIST disallows"
            ]
        );
        let scan = kex_scan(vec![kex(Ecdhe, Some("x25519"), Some(253))], vec![]);
        assert!(rsa_findings(super::analyze_scan(&scan)).is_empty());

        // At a version whose key exchanges are not listed, the suites tell.
        let mut scan = kex_scan(vec![kex(Ecdhe, Some("x25519"), Some(253))], vec![]);
        let mut tls10 = scan.protocols[0].clone();
        tls10.version = crate::probe::ProtoVersion::Tls1_0;
        tls10.key_exchanges = None;
        tls10.ciphers = vec!["ECDHE-RSA-AES128-SHA".to_string()];
        scan.protocols.push(tls10.clone());
        assert!(rsa_findings(super::analyze_scan(&scan)).is_empty());
        tls10.ciphers.push("AES128-SHA".to_string());
        scan.protocols.push(tls10);
        assert_eq!(rsa_findings(super::analyze_scan(&scan)).len(), 1);
    }

    /// #313: a server that only accepts RSA key exchange keeps its grade; the
    /// finding is what says so.
    #[test]
    fn test_scan_rsa_key_exchange_does_not_cap_the_grade() {
        let mut tls = make_test_tls_with_grade();
        assert_eq!(tls.grade.as_ref().unwrap().grade, "A+");
        tls.apply_scan(kex_scan(
            vec![kex(crate::kex::KexMethod::Rsa, None, None)],
            vec![],
        ));
        assert_eq!(tls.grade.as_ref().unwrap().grade, "A+");
        assert!(tls
            .certificate
            .security_warnings
            .iter()
            .any(|w| matches!(w, SecurityWarning::RsaKeyExchange(_))));
        assert_eq!(
            tls.assess(&crate::verdict::VerdictPolicy::default())
                .verdict,
            crate::verdict::Verdict::Warning
        );
    }

    #[test]
    fn test_scan_weak_key_exchange_caps_the_grade() {
        let mut tls = make_test_tls_with_grade();
        assert_eq!(tls.grade.as_ref().unwrap().grade, "A+");
        let strong = kex_scan(
            vec![kex(crate::kex::KexMethod::Dhe, None, Some(2048))],
            vec![],
        );
        let input = super::build_grading_input(&tls.cipher, &tls.certificate, Some(&strong));
        assert!(!input.accepts_weak_key_exchange);

        tls.apply_scan(kex_scan(
            vec![kex(crate::kex::KexMethod::Dhe, None, Some(1024))],
            vec![],
        ));
        assert_eq!(tls.grade.as_ref().unwrap().grade, "C");
    }

    #[test]
    fn test_apply_pq_check_says_tls_1_3_comes_first() {
        let mut tls = make_test_tls();
        tls.cipher.version = "TLSv1.2".to_string();
        tls.cipher.key_exchange =
            Some(kex(crate::kex::KexMethod::Ecdhe, Some("x25519"), Some(253)));
        // A scan cannot add anything once the protocol rules it out.
        tls.scan = Some(kex_scan(
            vec![],
            vec![kex(
                crate::kex::KexMethod::MlKem,
                Some("X25519MLKEM768"),
                None,
            )],
        ));
        tls.apply_pq_check();
        let message = tls.certificate.security_warnings.last().unwrap().message();
        assert!(
            message.ends_with(
                "future quantum computer; post-quantum key exchange needs TLS 1.3, and the connection used TLSv1.2"
            ),
            "{message}"
        );
    }

    #[test]
    fn test_apply_pq_check_names_post_quantum_groups_the_scan_found() {
        use crate::kex::KexMethod::{Ecdhe, MlKem};
        let classical = |scan| {
            let mut tls = make_test_tls();
            tls.cipher.key_exchange = Some(kex(Ecdhe, Some("x25519"), Some(253)));
            tls.scan = Some(scan);
            tls.apply_pq_check();
            tls.certificate
                .security_warnings
                .last()
                .unwrap()
                .message()
                .to_string()
        };

        // The browser group accepted but not chosen: a preference problem.
        let message = classical(kex_scan(
            vec![],
            vec![
                kex(MlKem, Some("X25519MLKEM768"), None),
                kex(MlKem, Some("SecP256r1MLKEM768"), None),
                kex(Ecdhe, Some("x25519"), Some(253)),
            ],
        ));
        assert!(
            message.ends_with(
                "; the server also accepts X25519MLKEM768 but prefers the classical group"
            ),
            "{message}"
        );

        // Only groups browsers do not offer.
        let message = classical(kex_scan(
            vec![],
            vec![
                kex(MlKem, Some("SecP256r1MLKEM768"), None),
                kex(MlKem, Some("SecP384r1MLKEM1024"), None),
            ],
        ));
        assert!(
            message.ends_with(
                "; the server also accepts SecP256r1MLKEM768, SecP384r1MLKEM1024, which browsers do not offer"
            ),
            "{message}"
        );

        // No post-quantum group found: the plain message.
        let message = classical(kex_scan(
            vec![],
            vec![kex(Ecdhe, Some("x25519"), Some(253))],
        ));
        assert!(message.ends_with("future quantum computer"), "{message}");

        // A post-quantum group without a name cannot be named: no hint
        // rather than an empty list.
        let message = classical(kex_scan(vec![], vec![kex(MlKem, None, None)]));
        assert!(message.ends_with("future quantum computer"), "{message}");
    }

    #[test]
    fn test_accepts_post_quantum_counts_the_negotiated_key_exchange() {
        use crate::kex::KexMethod::{Ecdhe, MlKem};
        let both = |tls: &TLS| (tls.accepts_post_quantum(), tls.accepts_browser_pq_group());

        // Negotiated X25519MLKEM768 (the test default) proves both, scan or not,
        // even where the scan missed it.
        let mut tls = make_test_tls();
        assert_eq!(both(&tls), (Some(true), Some(true)));
        tls.scan = Some(kex_scan(
            vec![],
            vec![kex(Ecdhe, Some("x25519"), Some(253))],
        ));
        assert_eq!(both(&tls), (Some(true), Some(true)));

        // A non-browser group proves only the first; the scan answers the other.
        tls.cipher.key_exchange = Some(kex(MlKem, Some("SecP384r1MLKEM1024"), None));
        assert_eq!(
            both(&tls),
            (
                Some(true),
                tls.scan.as_ref().unwrap().browser_pq_group_supported()
            )
        );

        // Classical: the scan alone, and nothing without one.
        tls.cipher.key_exchange = Some(kex(Ecdhe, Some("x25519"), Some(253)));
        tls.scan = Some(kex_scan(
            vec![],
            vec![kex(MlKem, Some("X25519MLKEM768"), None)],
        ));
        assert_eq!(both(&tls), (Some(true), Some(true)));
        tls.scan = None;
        assert_eq!(both(&tls), (None, None));

        // The scan's TLS 1.3 probes got no answer although the connection
        // used TLS 1.3 (the test default): its "no" proves nothing.
        let mut scan = kex_scan(vec![kex(Ecdhe, Some("x25519"), Some(253))], vec![]);
        scan.protocols[1].supported = false;
        scan.protocols[1].key_exchanges = None;
        scan.protocols[1].key_exchanges_complete = false;
        tls.scan = Some(scan.clone());
        assert_eq!(both(&tls), (None, None));
        // Over TLS 1.2 the same scan is a definite no (on a build with ML-KEM).
        tls.cipher.version = "TLSv1.2".to_string();
        let no = cfg!(ossl350).then_some(false);
        assert_eq!(both(&tls), (no, no));
    }

    #[test]
    fn test_analyze_scan_clean_server_no_warnings() {
        let scan = crate::probe::TlsScan {
            timed_out: false,
            protocols: vec![
                proto(ProtoVersion::Ssl3, false, &[]),
                proto(ProtoVersion::Tls1_0, false, &[]),
                proto(ProtoVersion::Tls1_1, false, &[]),
                proto(ProtoVersion::Tls1_2, true, &["ECDHE-RSA-AES256-GCM-SHA384"]),
                proto(ProtoVersion::Tls1_3, true, &["TLS_AES_256_GCM_SHA384"]),
            ],
        };
        assert!(super::analyze_scan(&scan).is_empty());
    }

    #[test]
    fn test_apply_scan_downgrades_grade_and_appends_warnings() {
        let mut tls = make_test_tls_with_grade();
        // Sanity: starts as a strong grade.
        assert!(tls.grade.as_ref().unwrap().score > 50);

        let scan = crate::probe::TlsScan {
            timed_out: false,
            protocols: vec![
                proto(ProtoVersion::Ssl3, true, &[]), // obsolete -> cap at C (69)
                proto(ProtoVersion::Tls1_2, true, &["ECDHE-RSA-AES256-GCM-SHA384"]),
            ],
        };
        tls.apply_scan(scan);

        assert!(tls.scan.is_some());
        assert!(
            tls.certificate
                .security_warnings
                .iter()
                .any(|w| matches!(w, SecurityWarning::WeakProtocol(_))),
            "expected a WeakProtocol warning after apply_scan"
        );
        assert!(
            tls.grade.as_ref().unwrap().score <= 69,
            "expected grade capped at C (69), got {}",
            tls.grade.as_ref().unwrap().score
        );
    }

    #[test]
    fn test_apply_scan_weak_cipher_caps_grade() {
        let mut tls = make_test_tls_with_grade();
        let scan = crate::probe::TlsScan {
            timed_out: false,
            protocols: vec![proto(
                ProtoVersion::Tls1_2,
                true,
                &["ECDHE-RSA-AES256-GCM-SHA384", "RC4-SHA"],
            )],
        };
        tls.apply_scan(scan);
        assert!(
            tls.grade.as_ref().unwrap().score <= 69,
            "weak cipher should cap grade at C (69), got {}",
            tls.grade.as_ref().unwrap().score
        );
        assert!(tls
            .certificate
            .security_warnings
            .iter()
            .any(|w| matches!(w, SecurityWarning::WeakCipher(_))));
    }

    #[test]
    fn test_build_grading_input_flags_negotiated_weak_cipher_without_scan() {
        // Finding 2: the negotiated cipher name alone must set accepts_weak_cipher
        // (no scan), so a server negotiating RC4 can't slip through with a high
        // grade when `--scan` is not used.
        let mut tls = make_test_tls();
        tls.cipher.name = "RC4-SHA".to_string();
        tls.cipher.version = "TLSv1.2".to_string();
        tls.cipher.bits = 128;

        let input = crate::build_grading_input(&tls.cipher, &tls.certificate, None);
        assert!(
            input.accepts_weak_cipher,
            "negotiated RC4 should flag accepts_weak_cipher even without a scan"
        );

        let grade = grading::calculate_grade(&input);
        assert!(
            grade.score <= 69,
            "negotiated weak cipher should cap the grade at C (69), got {}",
            grade.score
        );

        // A strong negotiated cipher must NOT trip the flag.
        let strong = crate::build_grading_input(&make_test_tls().cipher, &tls.certificate, None);
        assert!(!strong.accepts_weak_cipher);
    }

    #[test]
    fn test_invalid_chain_signature_caps_grade_without_trust_store() {
        // Without a trust store the trust verdict is `Unknown`, so the chain
        // analysis is the only thing that saw the forged signature — it must
        // still keep the grade from reading as healthy.
        let mut tls = make_test_tls();
        tls.certificate.trust = TrustStatus::Unknown;
        tls.certificate
            .security_warnings
            .push(SecurityWarning::InvalidChainSignature(
                "Certificate 'test.example.com' is not validly signed by its issuer 'Test CA Root'"
                    .to_string(),
            ));

        let grade = grading::calculate_grade(&crate::build_grading_input(
            &tls.cipher,
            &tls.certificate,
            None,
        ));
        assert!(
            grade.score <= 69,
            "an invalid chain signature should cap the grade at C (69), got {} ({})",
            grade.score,
            grade.grade
        );
    }

    #[test]
    fn test_apply_ct_not_logged_with_embedded_scts_is_unknown() {
        // crt.sh is one aggregator, not the logs: it has answered "Certificate
        // not found" for google.com and letsencrypt.org leaves whose SCTs are
        // valid and whose precertificates the logs prove they include.
        let mut tls = make_test_tls();
        tls.certificate.scts = vec![crate::sct::Sct {
            version: 0,
            log_id: "ab".repeat(32),
            timestamp_ms: 1_789_071_715_432,
            timestamp: "2026-09-10T20:21:55Z".to_string(),
        }];

        tls.apply_ct(crate::ct::CtStatus::NotLogged);

        assert_eq!(tls.ct, Some(crate::ct::CtStatus::Unknown));
        assert!(tls
            .ct_detail
            .as_deref()
            .is_some_and(|d| d.contains("1 embedded SCT")));
        assert!(!tls
            .certificate
            .security_warnings
            .iter()
            .any(|w| matches!(w, SecurityWarning::NotInCertificateTransparency(_))));
    }

    // ── CRL cache and download limits ─────────────────────────────────

    /// Minimal loopback HTTP/1.1 server answering every request with
    /// `status` and `body` after `delay`, counting requests. Each connection
    /// gets its own thread, so concurrent clients really overlap.
    fn spawn_http_server(
        status: u16,
        body: Vec<u8>,
        send_length: bool,
        delay: Duration,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let (counter, body) = (Arc::clone(&hits), Arc::new(body));
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let (counter, body) = (Arc::clone(&counter), Arc::clone(&body));
                std::thread::spawn(move || {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(delay);
                    let length = if send_length {
                        format!("Content-Length: {}\r\n", body.len())
                    } else {
                        String::new()
                    };
                    let head = format!("HTTP/1.1 {status} X\r\n{length}Connection: close\r\n\r\n");
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&body);
                });
            }
        });
        (base, hits)
    }

    /// A CA-issued leaf whose CRL Distribution Point is `url`.
    fn make_test_leaf_with_crl_dp(ca_cert: &X509, ca_key: &PKey<Private>, url: &str) -> X509 {
        make_test_leaf_with_extension(ca_cert, ca_key, "2.5.29.31", &crl_dp_der(&[url]))
    }

    /// A CA-issued leaf with one extension, given its OID and DER value.
    fn make_test_leaf_with_extension(
        ca_cert: &X509,
        ca_key: &PKey<Private>,
        oid: &str,
        value: &[u8],
    ) -> X509 {
        use openssl::asn1::{Asn1Object, Asn1OctetString};
        use openssl::x509::X509Extension;

        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "crl-leaf.example")
            .unwrap();
        let name = name.build();
        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::MAYBE_ZERO, false).unwrap();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(ca_cert.subject_name()).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        let obj = Asn1Object::from_str(oid).unwrap();
        let value = Asn1OctetString::new_from_bytes(value).unwrap();
        builder
            .append_extension(X509Extension::new_from_der(&obj, false, &value).unwrap())
            .unwrap();
        builder.sign(ca_key, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    /// `url` on this machine, for a certificate from no trusted CA.
    fn crl_source(url: &str) -> crate::CrlSource {
        crate::CrlSource {
            url: url.to_string(),
            trusted: false,
            reach: crate::Reach::Loopback,
        }
    }

    /// DER of a fresh CRL from a throwaway CA, for fake downloads.
    fn test_crl_der() -> Vec<u8> {
        make_test_crl(7 * 86_400).to_der().unwrap()
    }

    #[test]
    fn test_crl_cache_downloads_once_for_concurrent_callers() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cache = crate::CrlCache::new(16, 1 << 20, 16 << 20);
        let der = test_crl_der();
        let downloads = AtomicUsize::new(0);

        std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        cache.get(&crl_source("http://ca.example/shared.crl"), |_| {
                            downloads.fetch_add(1, Ordering::SeqCst);
                            // Slow enough that every caller arrives mid-download.
                            std::thread::sleep(Duration::from_millis(150));
                            cache.parse(der.clone(), crate::CRL_MEMORY_WAIT)
                        })
                    })
                })
                .collect();
            for handle in handles {
                assert!(handle.join().unwrap().is_ok());
            }
        });
        assert_eq!(downloads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_crl_cache_reuses_downloads_and_remembers_failures() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cache = crate::CrlCache::new(16, 1 << 20, 16 << 20);
        let der = test_crl_der();
        let downloads = AtomicUsize::new(0);
        let ok = |_: &crate::CrlSource| {
            downloads.fetch_add(1, Ordering::SeqCst);
            cache.parse(der.clone(), crate::CRL_MEMORY_WAIT)
        };
        let failing = |_: &crate::CrlSource| {
            downloads.fetch_add(1, Ordering::SeqCst);
            Err("request failed: operation timed out".to_string())
        };

        assert!(cache
            .get(&crl_source("http://ok.example/a.crl"), ok)
            .is_ok());
        assert!(cache
            .get(&crl_source("http://ok.example/a.crl"), ok)
            .is_ok());
        assert_eq!(downloads.load(Ordering::SeqCst), 1);

        // A hung distribution point costs its timeout once, not once per host.
        for _ in 0..2 {
            assert_eq!(
                cache
                    .get(&crl_source("http://dead.example/a.crl"), failing)
                    .err()
                    .as_deref(),
                Some("request failed: operation timed out")
            );
        }
        assert_eq!(downloads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn test_crl_cache_evicts_least_recently_used() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let der = test_crl_der();
        let downloads = AtomicUsize::new(0);
        // `cache.get`, as a check would call it.
        let get = |cache: &crate::CrlCache, url: &str| {
            cache.get(&crl_source(url), |_| {
                downloads.fetch_add(1, Ordering::SeqCst);
                cache.parse(der.clone(), crate::CRL_MEMORY_WAIT)
            })
        };
        let count = || downloads.load(Ordering::SeqCst);

        // By count: room for two.
        let cache = crate::CrlCache::new(2, 1 << 20, 16 << 20);
        get(&cache, "a").unwrap();
        get(&cache, "b").unwrap();
        get(&cache, "a").unwrap(); // hit; `a` is now the most recent
        get(&cache, "c").unwrap(); // over the bound once `c` is in
        assert_eq!(count(), 3);
        get(&cache, "a").unwrap(); // still cached — `b` was the oldest
        assert_eq!(count(), 3);
        get(&cache, "b").unwrap(); // evicted, so downloaded again
        assert_eq!(count(), 4);

        // By memory: room for one parsed CRL. Failures take none, so they
        // are kept.
        downloads.store(0, Ordering::SeqCst);
        let size = crate::memory::parsed_size(&der).unwrap();
        let cache = crate::CrlCache::new(16, 1 << 20, size);
        assert!(cache
            .get(&crl_source("dead"), |_| Err("refused".to_string()))
            .is_err());
        get(&cache, "x").unwrap();
        get(&cache, "y").unwrap(); // drops `x` to fit
        get(&cache, "y").unwrap();
        assert_eq!(count(), 2);
        get(&cache, "x").unwrap();
        assert_eq!(count(), 3);
        assert_eq!(get(&cache, "dead").err().as_deref(), Some("refused"));
        assert_eq!(count(), 3);
    }

    #[test]
    fn test_crls_in_use_are_never_more_than_memory_allows() {
        let der = test_crl_der();
        let size = crate::memory::parsed_size(&der).unwrap();
        let cache = crate::CrlCache::new(16, 1 << 20, size);

        // Dropped from the cache, a CRL still counts while a check uses it.
        let in_use = cache
            .get(&crl_source("a"), |_| {
                cache.parse(der.clone(), crate::CRL_MEMORY_WAIT)
            })
            .unwrap();
        std::thread::scope(|s| {
            let other = s.spawn(|| {
                cache
                    .get(&crl_source("b"), |_| {
                        cache.parse(der.clone(), crate::CRL_MEMORY_WAIT)
                    })
                    .is_ok()
            });
            std::thread::sleep(Duration::from_millis(300));
            assert!(!other.is_finished(), "parsed without memory for it");
            drop(in_use);
            assert!(other.join().unwrap());
        });
    }

    #[test]
    fn test_fetch_crl_rejects_oversized_bodies() {
        for send_length in [true, false] {
            let (base, hits) = spawn_http_server(200, vec![0u8; 4096], send_length, Duration::ZERO);
            let cache = crate::CrlCache::new(16, 1024, 1 << 20);
            let url = format!("{base}/big.crl");
            let err = crate::fetch_crl(&crl_source(&url), &cache, Duration::from_secs(5)).err();
            assert_eq!(
                err.as_deref(),
                Some("response exceeds the 1 KiB limit"),
                "Content-Length sent: {send_length}"
            );
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn test_fetch_crl_rejects_a_crl_too_large_to_parse() {
        // 60 KB to download, about ten times that once parsed.
        let der = crate::memory::tests::crl_der(2000, &[]);
        let (base, _) = spawn_http_server(200, der, true, Duration::ZERO);
        let cache = crate::CrlCache::new(16, 1 << 20, 256 << 10);
        let url = format!("{base}/huge.crl");
        let err = crate::fetch_crl(&crl_source(&url), &cache, Duration::from_secs(5)).err();
        assert_eq!(
            err.as_deref(),
            Some("CRL would take more than 256 KiB of memory")
        );
    }

    #[test]
    fn test_fetch_crl_accepts_pem() {
        let der = test_crl_der();
        let pem = openssl::x509::X509Crl::from_der(&der).unwrap().to_pem();
        let (base, _) = spawn_http_server(200, pem.unwrap(), true, Duration::ZERO);
        let cache = crate::CrlCache::new(16, 1 << 20, 1 << 20);
        let shared = crate::fetch_crl(&crl_source(&base), &cache, Duration::from_secs(5));
        assert_eq!(shared.ok().unwrap().crl.to_der().unwrap(), der);
    }

    #[test]
    fn test_a_downloaded_crl_is_for_every_certificate() {
        let cache = crate::CrlCache::new(16, 1 << 20, 16 << 20);
        let parse = |_: &crate::CrlSource| cache.parse(test_crl_der(), crate::CRL_MEMORY_WAIT);
        for (url, first) in [("a", true), ("b", false)] {
            let source = |trusted| crate::CrlSource {
                trusted,
                ..crl_source(url)
            };
            let downloaded = cache.get(&source(first), parse).unwrap();
            let again = cache.get(&source(!first), |_| Err("downloaded again".to_string()));
            assert!(std::sync::Arc::ptr_eq(&downloaded, &again.unwrap()));
        }
        // A failure is not: with more memory for the download, it may succeed.
        let failed = cache.get(&crl_source("c"), |_| Err("timed out".to_string()));
        assert!(failed.is_err());
        let trusted = crate::CrlSource {
            trusted: true,
            ..crl_source("c")
        };
        assert_eq!(cache.get(&trusted, parse).err(), None);
    }

    #[test]
    fn test_a_downloaded_crl_is_for_certificates_that_may_reach_it() {
        use crate::Reach::{Internal, Public};
        let cache = crate::CrlCache::new(16, 1 << 20, 16 << 20);
        let source = |url: &str, reach| crate::CrlSource {
            reach,
            ..crl_source(url)
        };
        let parse = |_: &crate::CrlSource| cache.parse(test_crl_der(), crate::CRL_MEMORY_WAIT);
        let refuse = |_: &crate::CrlSource| Err("asked again".to_string());
        assert!(cache.get(&source("a", Public), parse).is_ok());
        assert!(cache.get(&source("a", Internal), refuse).is_ok());
        // Whether a certificate may use a CRL does not depend on who asked
        // for it before.
        assert!(cache.get(&source("b", Internal), parse).is_ok());
        assert!(cache.get(&source("b", Public), refuse).is_err());
    }

    #[test]
    fn test_a_download_does_not_wait_for_memory_with_the_response_half_read() {
        let der = crate::memory::tests::crl_der(20_000, &[]);
        assert!(der.len() > crate::fetch::FREE_BYTES);
        let cache = crate::CrlCache::new(16, der.len(), 16 << 20);
        let time = Duration::from_secs(5);
        let (url, requests) = spawn_http_server(200, der.clone(), true, Duration::ZERO);
        let requests = || requests.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            crate::fetch_crl(&crl_source(&url), &cache, time).err(),
            None
        );
        assert_eq!(requests(), 1);

        let others = cache.downloads.memory.take(der.len(), Duration::ZERO);
        std::thread::scope(|s| {
            let waiting = s.spawn(|| crate::fetch_crl(&crl_source(&url), &cache, time).err());
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(requests(), 2);
            drop(others);
            assert_eq!(waiting.join().unwrap(), None);
            assert_eq!(requests(), 3);
        });
    }

    #[test]
    fn test_a_download_gives_its_memory_back_before_others_give_up() {
        let der = crate::memory::tests::crl_der(20_000, &[]);
        assert!(der.len() > crate::fetch::FREE_BYTES);
        let size = crate::memory::parsed_size(&der).unwrap();
        let mut cache = crate::CrlCache::new(16, der.len(), size);
        for downloads in [&cache.trusted_downloads, &cache.downloads] {
            assert!(downloads.kept < downloads.wait);
        }
        // Also when it is not the server but the memory for parsing it that
        // takes too long.
        cache.downloads.kept = Duration::from_secs(1);
        let _in_use = cache
            .get(&crl_source("in use"), |_| {
                cache.parse(der.clone(), crate::CRL_MEMORY_WAIT)
            })
            .unwrap();
        let (url, _) = spawn_http_server(200, der.clone(), true, Duration::ZERO);
        let start = std::time::Instant::now();
        let result = crate::fetch_crl(&crl_source(&url), &cache, Duration::from_secs(5));
        assert_eq!(result.err().as_deref(), Some(crate::CRL_MEMORY_BUSY));
        assert!(start.elapsed() < Duration::from_secs(10));
        let given_back = cache.downloads.memory.take(der.len(), Duration::ZERO);
        assert!(given_back.is_some());
    }

    #[test]
    fn test_a_stalled_download_does_not_hold_up_others() {
        use crate::fetch::FREE_BYTES;
        use std::io::{Read, Write};
        // Larger than what is free, so that it needs the shared memory.
        let der = crate::memory::tests::crl_der(20_000, &[]);
        assert!(der.len() > FREE_BYTES);
        let (honest, _) = spawn_http_server(200, der, true, Duration::ZERO);

        // Servers that announce the largest size allowed and send nothing
        // hold no memory. Those that send enough to get it hold none of what
        // is for certificates from a trusted CA.
        for (sent, trusted) in [(0, false), (FREE_BYTES + 1, true)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let stalled = format!("http://{}/", listener.local_addr().unwrap());
            std::thread::spawn(move || {
                for mut stream in listener.incoming().flatten() {
                    std::thread::spawn(move || {
                        let _ = stream.read(&mut [0; 4096]);
                        let head =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", 16 << 20);
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&vec![0; sent]);
                        std::thread::sleep(Duration::from_secs(3));
                    });
                }
            });
            let honest = crate::CrlSource {
                trusted,
                ..crl_source(&honest)
            };
            let cache = crate::CrlCache::new(16, 16 << 20, 16 << 20);
            let time = Duration::from_secs(2);
            std::thread::scope(|s| {
                let stalled = s.spawn(|| crate::fetch_crl(&crl_source(&stalled), &cache, time));
                std::thread::sleep(Duration::from_millis(500));
                let result = crate::fetch_crl(&honest, &cache, time);
                assert_eq!(result.err(), None);
                assert!(!stalled.is_finished());
                assert!(stalled.join().unwrap().is_err());
            });
        }
    }

    #[test]
    fn test_a_lack_of_memory_is_not_remembered_as_a_failure() {
        let cache = crate::CrlCache::new(16, 1 << 20, 16 << 20);
        let busy = cache.get(
            &crl_source("a"),
            |_| Err(crate::CRL_MEMORY_BUSY.to_string()),
        );
        assert_eq!(busy.err().as_deref(), Some(crate::CRL_MEMORY_BUSY));
        let retried = cache.get(&crl_source("a"), |_| {
            cache.parse(test_crl_der(), crate::CRL_MEMORY_WAIT)
        });
        assert_eq!(retried.err(), None);
    }

    #[test]
    fn test_many_large_downloads_wait_for_each_other_and_all_finish() {
        // Room for two at a time.
        let der = crate::memory::tests::crl_der(20_000, &[]);
        for send_length in [true, false] {
            let delay = Duration::from_millis(50);
            let (url, _) = spawn_http_server(200, der.clone(), send_length, delay);
            let cache = crate::CrlCache::new(16, der.len(), 16 << 20);
            std::thread::scope(|s| {
                let fetch =
                    || crate::fetch_crl(&crl_source(&url), &cache, Duration::from_secs(20)).err();
                let all: Vec<_> = (0..12).map(|_| s.spawn(fetch)).collect();
                for result in all {
                    assert_eq!(result.join().unwrap(), None);
                }
            });
        }
    }

    // ── What a certificate's URLs can cost (#264, #266) ───────────────

    /// An HTTP server whose responses never end: it sends the headers and
    /// then one byte every 20 ms, for 5 seconds.
    fn spawn_dripping_http_server() -> String {
        use std::io::{Read, Write};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let _ = stream.read(&mut [0; 4096]);
                    let mut bytes = &b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n"[..];
                    for _ in 0..250 {
                        if stream.write_all(bytes).is_err() {
                            break;
                        }
                        bytes = b"x";
                        std::thread::sleep(Duration::from_millis(20));
                    }
                });
            }
        });
        base
    }

    /// A budget for tests: 300 ms per request.
    fn quick_budget() -> crate::RevocationLimits {
        crate::RevocationLimits {
            request: Duration::from_millis(300),
            ..crate::RevocationLimits::new(crate::Reach::Loopback)
        }
    }

    #[test]
    fn test_a_dripping_crl_or_ocsp_response_times_out() {
        let (ca_cert, ca_key) = make_test_ca("Drip CA");
        let url = spawn_dripping_http_server();
        for (oid, value) in [
            ("2.5.29.31", crl_dp_der(&[&url])),
            ("1.3.6.1.5.5.7.1.1", ocsp_aia_der(&[&url])),
        ] {
            let leaf = make_test_leaf_with_extension(&ca_cert, &ca_key, oid, &value);
            let chain = [leaf.clone(), ca_cert.clone()];
            let start = std::time::Instant::now();
            let result = if oid == "2.5.29.31" {
                crate::crl_revocation(&leaf, &chain, &quick_budget())
            } else {
                crate::ocsp_revocation(&leaf, &chain, &quick_budget())
            };
            let reason = result.unwrap_err();
            assert!(reason.contains("timed out"), "{reason}");
            assert!(start.elapsed() < Duration::from_secs(2), "{reason}");
        }
    }

    #[test]
    fn test_only_the_first_urls_of_a_certificate_are_queried() {
        let (ca_cert, ca_key) = make_test_ca("Many URLs CA");
        for ocsp in [false, true] {
            let (base, hits) = spawn_http_server(404, Vec::new(), true, Duration::ZERO);
            // An LDAP URL, as Active Directory CAs list first, does not count.
            let mut urls = vec!["ldap:///CN=CA?certificateRevocationList".to_string()];
            urls.extend((0..7).map(|n| format!("{base}/{n}")));
            let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
            let (oid, value) = if ocsp {
                ("1.3.6.1.5.5.7.1.1", ocsp_aia_der(&urls))
            } else {
                ("2.5.29.31", crl_dp_der(&urls))
            };
            let leaf = make_test_leaf_with_extension(&ca_cert, &ca_key, oid, &value);
            let chain = [leaf.clone(), ca_cert.clone()];
            let result = if ocsp {
                crate::ocsp_revocation(&leaf, &chain, &quick_budget())
            } else {
                crate::crl_revocation(&leaf, &chain, &quick_budget())
            };
            let reason = result.unwrap_err();
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 4);
            assert!(
                reason.starts_with("ldap:///CN=CA?certificateRevocationList: not an HTTP URL; "),
                "{reason}"
            );
            assert!(reason.contains(&format!("{base}/3: HTTP 404")), "{reason}");
            assert!(
                reason.ends_with("; 3 more not tried (limit: 4)"),
                "{reason}"
            );
        }
    }

    // ── Where they may lead (#260, #262) ──────────────────────────────

    #[test]
    fn test_a_checked_host_decides_how_far_its_certificate_may_lead() {
        use openssl::ssl::SslVersion;
        let port = spawn_tls_server(SslVersion::TLS1_2, SslVersion::TLS1_3, "DEFAULT");
        let tls = TLS::from("127.0.0.1", Some(port), false, false).unwrap();
        assert_eq!(tls.revocation_reach, crate::Reach::Loopback);
    }

    #[test]
    fn test_a_certificate_cannot_lead_out_of_reach() {
        use std::sync::atomic::Ordering;
        // Self-signed, so that it is its own issuer: anyone can make one.
        let (url, hits) = spawn_http_server(404, Vec::new(), true, Duration::ZERO);
        let cert = make_test_x509_with_crl_dps(&[&url]);
        let mut tls = make_test_tls();
        tls.certificate.pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();
        for (reach, reason, requests) in [
            (crate::Reach::Public, "127.0.0.1 is this machine", 0),
            (crate::Reach::Internal, "127.0.0.1 is this machine", 0),
            (crate::Reach::Loopback, "HTTP 404", 1),
        ] {
            tls.revocation_reach = reach;
            tls.check_revocation();
            assert_eq!(
                tls.certificate.revocation_status,
                RevocationStatus::Unknown,
                "{reach:?}"
            );
            let detail = tls.certificate.revocation_detail.as_deref().unwrap();
            assert!(detail.contains(reason), "{reach:?}: {detail}");
            assert_eq!(hits.load(Ordering::SeqCst), requests, "{reach:?}");
        }

        // The same for OCSP.
        let (ca_cert, ca_key) = make_test_ca("Reach CA");
        let aia = ocsp_aia_der(&[&url]);
        let leaf = make_test_leaf_with_extension(&ca_cert, &ca_key, "1.3.6.1.5.5.7.1.1", &aia);
        let limits = crate::RevocationLimits::new(crate::Reach::Internal);
        let reason = crate::ocsp_revocation(&leaf, &[leaf.clone(), ca_cert], &limits).unwrap_err();
        assert!(reason.contains("is this machine"), "{reason}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// The intermediates of a chain share one deadline: none asks after it.
    #[test]
    fn test_no_request_starts_after_a_shared_deadline() {
        let limits = crate::RevocationLimits::new(crate::Reach::Loopback)
            .ending_by(std::time::Instant::now());
        let mut queried = 0;
        let result = limits.first_answer(&["http://a/".to_string()], |_| {
            queried += 1;
            Err("refused".to_string())
        });
        assert_eq!(queried, 0);
        assert_eq!(result, Err("1 more not tried (out of time)".to_string()));
    }

    #[test]
    fn test_no_request_starts_after_the_revocation_deadline() {
        let urls = ["http://a/", "http://b/", "http://c/"].map(String::from);
        let limits = crate::RevocationLimits {
            time: Duration::from_millis(100),
            ..crate::RevocationLimits::new(crate::Reach::Loopback)
        };
        let mut queried = Vec::new();
        let result = limits.first_answer(&urls, |url| {
            queried.push(url.to_string());
            std::thread::sleep(Duration::from_millis(150));
            Err("timed out".to_string())
        });
        assert_eq!(queried, ["http://a/"]);
        assert_eq!(
            result,
            Err("http://a/: timed out; 2 more not tried (out of time)".to_string())
        );
        // OCSP responders that use up their time leave the CRL its own.
        assert_eq!(
            limits.first_answer(&urls, |_| Ok(RevocationStatus::Good)),
            Ok(RevocationStatus::Good)
        );
    }

    #[test]
    fn test_a_wait_for_memory_does_not_cost_the_next_url() {
        let urls = ["http://a/", "http://b/", "http://c/"].map(String::from);
        let limits = crate::RevocationLimits {
            time: Duration::from_millis(100),
            ..crate::RevocationLimits::new(crate::Reach::Public)
        };
        let mut queried = 0;
        let result = limits.first_answer(&urls, |_| {
            queried += 1;
            std::thread::sleep(Duration::from_millis(150));
            Err(crate::CRL_MEMORY_BUSY.to_string())
        });
        // Only once, or a certificate could hold up the run with it.
        assert_eq!(queried, 2);
        assert!(result
            .unwrap_err()
            .ends_with("; 1 more not tried (out of time)"));
    }

    #[test]
    fn test_hosts_sharing_a_crl_download_it_once() {
        // End to end through the revocation check and the process-wide cache:
        // eight concurrent checks of certificates from one CA, one download.
        let (ca_cert, ca_key) = make_test_ca("Shared CRL CA");
        let crl = make_test_crl_signed_by(7 * 86_400, &ca_cert, &ca_key);
        let (base, hits) =
            spawn_http_server(200, crl.to_der().unwrap(), true, Duration::from_millis(150));
        let url = format!("{base}/shared.crl");
        let leaves: Vec<X509> = (0..8)
            .map(|_| make_test_leaf_with_crl_dp(&ca_cert, &ca_key, &url))
            .collect();

        std::thread::scope(|s| {
            let handles: Vec<_> = leaves
                .iter()
                .map(|leaf| {
                    let chain = vec![leaf.clone(), ca_cert.clone()];
                    s.spawn(move || {
                        crate::crl_revocation(
                            leaf,
                            &chain,
                            &crate::RevocationLimits::new(crate::Reach::Loopback),
                        )
                    })
                })
                .collect();
            for handle in handles {
                assert_eq!(handle.join().unwrap(), Ok(RevocationStatus::Good));
            }
        });
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn test_revocation_detail_when_issuer_missing() {
        let (ca_cert, ca_key) = make_test_ca("Detail CA");
        let url = format!("http://{}/ca.crl", dead_addr());
        let leaf = make_test_leaf_with_crl_dp(&ca_cert, &ca_key, &url);

        let (status, detail) = crate::revocation_status_with_detail(
            &leaf,
            std::slice::from_ref(&leaf),
            crate::Reach::Loopback,
        );

        assert_eq!(status, RevocationStatus::Unknown);
        assert_eq!(
            detail.as_deref(),
            Some(
                "OCSP: certificate lists no OCSP responder; \
                 CRL: issuer certificate is not in the presented chain"
            )
        );
    }

    #[test]
    fn test_revocation_detail_when_certificate_lists_no_endpoints() {
        let (ca_cert, ca_key) = make_test_x509("Detail CA");
        let leaf = make_test_x509_signed_by("leaf.example.com", &ca_cert, &ca_key);

        let (status, detail) = crate::revocation_status_with_detail(
            &leaf,
            &[leaf.clone(), ca_cert],
            crate::Reach::Loopback,
        );

        assert_eq!(status, RevocationStatus::Unknown);
        assert_eq!(
            detail.as_deref(),
            Some(
                "OCSP: certificate lists no OCSP responder; \
                 CRL: certificate lists no CRL distribution point"
            )
        );
    }

    #[test]
    fn test_revocation_detail_names_unreachable_crl_and_cause() {
        // Loopback with nothing listening: refused immediately, no network.
        let url = format!("http://{}/ca.crl", dead_addr());
        let cert = make_test_x509_with_crl_dps(&[url.as_str()]);

        let (status, detail) = crate::revocation_status_with_detail(
            &cert,
            std::slice::from_ref(&cert),
            crate::Reach::Loopback,
        );

        assert_eq!(status, RevocationStatus::Unknown);
        let detail = detail.expect("an Unknown status carries its reason");
        assert!(
            detail.contains(&format!("CRL: {url}: request failed")),
            "{detail}"
        );
        // The cause from reqwest's source chain, not just "error sending request".
        assert!(detail.to_lowercase().contains("refused"), "{detail}");
    }

    #[test]
    fn test_definitive_revocation_has_no_detail() {
        let tls = make_test_tls();
        assert!(tls.certificate.revocation_detail.is_none());
    }

    #[test]
    fn test_apply_ct_lookup_error_is_unknown_with_reason() {
        let mut tls = make_test_tls();
        tls.apply_ct_lookup(Err(TLSError::Unknown(
            "CT lookup returned HTTP 502 Bad Gateway".to_string(),
        )));

        assert_eq!(tls.ct, Some(crate::ct::CtStatus::Unknown));
        assert_eq!(
            tls.ct_detail.as_deref(),
            Some("CT lookup returned HTTP 502 Bad Gateway")
        );
        assert!(tls.certificate.security_warnings.is_empty());
    }

    #[test]
    fn test_ct_detail_carries_embedded_sct_evidence() {
        let sct = crate::sct::Sct {
            version: 0,
            log_id: "ab".repeat(32),
            timestamp_ms: 0,
            timestamp: "2026-09-10T20:21:55Z".to_string(),
        };
        let evidence = "the certificate carries 1 embedded SCT(s), so it was submitted to CT logs";

        // crt.sh could not be queried: its reason, then the offline evidence.
        let mut failed = make_test_tls();
        failed.certificate.scts = vec![sct.clone()];
        failed.apply_ct_lookup(Err(TLSError::Unknown("timeout".to_string())));
        assert_eq!(failed.ct_detail, Some(format!("timeout; {evidence}")));

        // crt.sh has no record: why that was not read as absence.
        let mut unlisted = make_test_tls();
        unlisted.certificate.scts = vec![sct];
        unlisted.apply_ct(crate::ct::CtStatus::NotLogged);
        assert_eq!(
            unlisted.ct_detail,
            Some(format!(
                "crt.sh has no record of this certificate; {evidence}"
            ))
        );

        // No SCTs: nothing to add.
        let mut plain = make_test_tls();
        plain.apply_ct_lookup(Err(TLSError::Unknown("timeout".to_string())));
        assert_eq!(plain.ct_detail.as_deref(), Some("timeout"));
    }

    #[test]
    fn test_check_revocation_from_pem_uses_the_kept_chain() {
        let (ca_cert, ca_key) = make_test_x509("Kept CA");
        let leaf = make_test_x509_signed_by("leaf.example.com", &ca_cert, &ca_key);
        let pem = [leaf.to_pem().unwrap(), ca_cert.to_pem().unwrap()].concat();

        let (status, detail) = crate::check_revocation_from_pem(
            &String::from_utf8(pem).unwrap(),
            crate::Reach::Loopback,
        );

        // The issuer came from the PEM: the failures are about endpoints, not
        // a missing issuer.
        assert_eq!(status, RevocationStatus::Unknown);
        assert_eq!(
            detail.as_deref(),
            Some(
                "OCSP: certificate lists no OCSP responder; \
                 CRL: certificate lists no CRL distribution point"
            )
        );
    }

    #[test]
    fn test_check_revocation_from_pem_without_chain() {
        let (status, detail) = crate::check_revocation_from_pem("", crate::Reach::Loopback);
        assert_eq!(status, RevocationStatus::Unknown);
        assert_eq!(
            detail.as_deref(),
            Some("no certificate chain was kept for this result")
        );
    }

    #[test]
    fn test_apply_revocation_recomputes_grade() {
        let mut tls = make_test_tls();
        tls.grade = Some(grading::calculate_grade(&crate::build_grading_input(
            &tls.cipher,
            &tls.certificate,
            None,
        )));
        assert!(tls.grade.as_ref().unwrap().score > 0);

        tls.apply_revocation(
            RevocationStatus::Revoked("Revoked via CRL".to_string()),
            None,
        );

        assert_eq!(tls.grade.as_ref().unwrap().grade, "F");
        assert_eq!(
            tls.certificate.revocation_status,
            RevocationStatus::Revoked("Revoked via CRL".to_string())
        );
    }

    #[test]
    fn test_apply_ct_definitive_clears_detail() {
        let mut tls = make_test_tls();
        tls.apply_ct_lookup(Err(TLSError::Unknown("timeout".to_string())));
        tls.apply_ct(crate::ct::CtStatus::Logged {
            crtsh_id: 1,
            crtsh_url: "https://crt.sh/?id=1".to_string(),
        });
        assert!(tls.ct_detail.is_none());
    }

    #[test]
    fn test_apply_ct_not_logged_without_scts_warns() {
        // No embedded SCTs and absent from crt.sh: absence is plausible.
        let mut tls = make_test_tls(); // scts empty
        tls.apply_ct(crate::ct::CtStatus::NotLogged);

        assert_eq!(tls.ct, Some(crate::ct::CtStatus::NotLogged));
        assert!(tls
            .certificate
            .security_warnings
            .iter()
            .any(|w| matches!(w, SecurityWarning::NotInCertificateTransparency(_))));
    }

    #[test]
    fn test_apply_scan_leaves_grade_none_when_not_graded() {
        let mut tls = make_test_tls(); // grade: None
        let scan = crate::probe::TlsScan {
            timed_out: false,
            protocols: vec![proto(ProtoVersion::Ssl3, true, &[])],
        };
        tls.apply_scan(scan);
        assert!(tls.grade.is_none(), "apply_scan must not invent a grade");
        assert!(tls.scan.is_some());
        assert!(tls
            .certificate
            .security_warnings
            .iter()
            .any(|w| matches!(w, SecurityWarning::WeakProtocol(_))));
    }
}
