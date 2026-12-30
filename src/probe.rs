//! TLS protocol version and cipher suite enumeration.
//!
//! Where [`crate::TLS::from`] reports only the *negotiated* protocol and cipher
//! from a single handshake, this module actively probes a server to discover
//! **every** protocol version and cipher suite it will accept. It does this by
//! attempting a series of handshakes, each restricted to a single protocol
//! version and (for cipher enumeration) a single cipher.
//!
//! This is opt-in (`--scan`) because it opens many short-lived connections and
//! is therefore slower than a normal certificate check.
//!
//! At TLS 1.2 and 1.3 it also enumerates the key exchanges the server accepts
//! (see [`ProtocolSupport::key_exchanges`]): whether it takes a post-quantum
//! group it does not prefer, and whether it still takes a weak one (a curve
//! below 224 bits, or 1024-bit DHE) that the negotiated connection never shows.
//!
//! Probes run at OpenSSL security level 0. The default level (2 in OpenSSL
//! 3.2+) refuses TLS 1.0/1.1 outright, so without this a scan could never
//! detect the legacy versions it exists to find — and the result would depend
//! on whatever `openssl.cnf` the host happens to have. A version the linked
//! OpenSSL cannot offer at all (SSLv3, compiled out of the vendored build) is
//! reported as untested rather than unsupported.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use openssl::ssl::{HandshakeError, Ssl, SslContext, SslMethod, SslVerifyMode, SslVersion};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tracing::{instrument, warn};

use crate::deadline::DeadlineStream;
use crate::kex::{self, KexMethod, KeyExchange};
use crate::TLSError;

/// A TLS/SSL protocol version probed by the scanner.
///
/// Carrying a typed value (rather than a display string) lets the analysis in
/// `lib.rs` match on variants instead of re-parsing strings, so [`label`]
/// remains the single source of truth for the version's textual form — used for
/// both display and (de)serialization.
///
/// [`label`]: ProtoVersion::label
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoVersion {
    Ssl3,
    Tls1_0,
    Tls1_1,
    Tls1_2,
    Tls1_3,
}

impl ProtoVersion {
    /// All probed versions, oldest first.
    const ALL: [ProtoVersion; 5] = [
        ProtoVersion::Ssl3,
        ProtoVersion::Tls1_0,
        ProtoVersion::Tls1_1,
        ProtoVersion::Tls1_2,
        ProtoVersion::Tls1_3,
    ];

    /// The canonical display/serialized label (e.g. `"TLSv1.2"`).
    pub fn label(self) -> &'static str {
        match self {
            ProtoVersion::Ssl3 => "SSLv3",
            ProtoVersion::Tls1_0 => "TLSv1.0",
            ProtoVersion::Tls1_1 => "TLSv1.1",
            ProtoVersion::Tls1_2 => "TLSv1.2",
            ProtoVersion::Tls1_3 => "TLSv1.3",
        }
    }
}

impl std::fmt::Display for ProtoVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

// Serialize/Deserialize via the label so the JSON form stays "TLSv1.2" etc. and
// `label()` remains the only place version strings are defined.
impl Serialize for ProtoVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.label())
    }
}

impl<'de> Deserialize<'de> for ProtoVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        ProtoVersion::ALL
            .iter()
            .copied()
            .find(|v| v.label() == s.as_str())
            .ok_or_else(|| serde::de::Error::custom(format!("unknown TLS version label: {s}")))
    }
}

/// Upper bound on the per-handshake timeout while probing. Kept short since a
/// scan performs many connection attempts: honouring a long connect timeout for
/// each of them would make a scan of an unresponsive host take minutes.
///
/// A caller-supplied timeout narrows this (see [`scan_tls_with_timeout`]) but
/// never raises it.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on a whole scan. A scan takes seconds against a server that
/// answers and a few minutes against one that drops every offer it does not
/// accept, each costing [`PROBE_TIMEOUT`]; without a bound, a server that
/// stalls each of its hundred-odd handshakes would hold up a run for far
/// longer.
const SCAN_BUDGET: Duration = Duration::from_secs(300);

/// Candidate cipher suites for TLS 1.2 and below, including a few deliberately
/// weak suites (3DES, RC4) so the scan surfaces them when a server still
/// accepts them. Unknown names are silently skipped by OpenSSL.
const LEGACY_CIPHERS: &[&str] = &[
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "DHE-RSA-AES128-GCM-SHA256",
    "DHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES128-SHA",
    "ECDHE-RSA-AES128-SHA",
    "ECDHE-ECDSA-AES256-SHA",
    "ECDHE-RSA-AES256-SHA",
    "AES128-GCM-SHA256",
    "AES256-GCM-SHA384",
    "AES128-SHA256",
    "AES256-SHA256",
    "AES128-SHA",
    "AES256-SHA",
    "DES-CBC3-SHA", // weak: 3DES
    "RC4-SHA",      // weak: RC4
    "RC4-MD5",      // weak: RC4
];

/// TLS 1.3 cipher suites (configured separately from legacy ciphers in OpenSSL).
const TLS13_CIPHERS: &[&str] = &[
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
];

/// Key exchange groups offered at TLS 1.3, post-quantum first. Every group
/// OpenSSL 3.6 can negotiate in TLS 1.3, spelled as OpenSSL reports the
/// negotiated group, which is how [`enumerate_groups`] knows which one to drop
/// from the next offer.
const TLS13_GROUPS: &[&str] = &[
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
    "x25519",
    "secp256r1",
    "x448",
    "secp384r1",
    "secp521r1",
    "brainpoolP256r1tls13",
    "brainpoolP384r1tls13",
    "brainpoolP512r1tls13",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
    "ffdhe6144",
    "ffdhe8192",
];

/// Elliptic curves offered for ECDHE at TLS 1.2: the modern ones, then every
/// curve RFC 4492 defined, including those below 224 bits, so a server that
/// still takes one is reported. The `sect*` curves are binary-field curves.
const TLS12_CURVES: &[&str] = &[
    "x25519",
    "secp256r1",
    "x448",
    "secp384r1",
    "secp521r1",
    "brainpoolP256r1",
    "brainpoolP384r1",
    "brainpoolP512r1",
    "secp256k1",
    "secp224r1",
    "secp224k1",
    "secp192r1",
    "secp192k1",
    "secp160r1",
    "secp160r2",
    "secp160k1",
    "sect571r1",
    "sect571k1",
    "sect409r1",
    "sect409k1",
    "sect283r1",
    "sect283k1",
    "sect239k1",
    "sect233r1",
    "sect233k1",
    "sect193r2",
    "sect193r1",
    "sect163r2",
    "sect163r1",
    "sect163k1",
];

/// Protocol versions probed, from oldest/weakest to newest. Pairs the OpenSSL
/// version constant used for the handshake with our typed [`ProtoVersion`].
const VERSIONS: &[(SslVersion, ProtoVersion)] = &[
    (SslVersion::SSL3, ProtoVersion::Ssl3),
    (SslVersion::TLS1, ProtoVersion::Tls1_0),
    (SslVersion::TLS1_1, ProtoVersion::Tls1_1),
    (SslVersion::TLS1_2, ProtoVersion::Tls1_2),
    (SslVersion::TLS1_3, ProtoVersion::Tls1_3),
];

/// Result of probing which protocol versions and ciphers a server supports.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct TlsScan {
    /// One entry per probed protocol version (oldest first).
    pub protocols: Vec<ProtocolSupport>,
    /// Whether the scan ran out of time (5 minutes per host) and stopped
    /// early. What it found holds, but versions it did not get to are
    /// `tested: false`, and the ciphers and key exchanges of the last version
    /// it tested may be missing some. `false` in scans serialized before it
    /// existed.
    #[serde(default)]
    pub timed_out: bool,
}

impl TlsScan {
    /// The key exchanges the scan found the server accepting, across
    /// versions (TLS 1.2 first, then TLS 1.3; duplicates kept).
    pub fn accepted_key_exchanges(&self) -> impl Iterator<Item = &KeyExchange> {
        self.accepted_key_exchanges_by_version().map(|(_, k)| k)
    }

    /// [`TlsScan::accepted_key_exchanges`], each with the protocol version
    /// it was accepted at.
    pub fn accepted_key_exchanges_by_version(
        &self,
    ) -> impl Iterator<Item = (ProtoVersion, &KeyExchange)> {
        self.protocols
            .iter()
            .filter(|p| p.supported)
            .filter_map(|p| Some((p.version, p.key_exchanges.as_deref()?)))
            .flat_map(|(version, kexes)| kexes.iter().map(move |k| (version, k)))
    }

    /// Whether the server accepts any post-quantum key exchange: `Some(true)`
    /// if the scan found one, `Some(false)` if TLS 1.3 is unsupported (every
    /// post-quantum group is TLS 1.3 only) or its key exchanges were
    /// enumerated with none post-quantum, and `None` when that could not be
    /// established (TLS 1.3 not probed, or its groups not enumerated, cut
    /// short — [`ProtocolSupport::key_exchanges_complete`] — or none
    /// identified).
    ///
    /// `Some(false)` is only ever answered by a build whose OpenSSL can offer
    /// ML-KEM (3.5 or later, always the case with the vendored one): an
    /// older one skips the post-quantum candidates, so not finding them
    /// proves nothing. The scan must come from this build.
    ///
    /// [`crate::TLS::accepts_post_quantum`] also counts the key exchange the
    /// connection negotiated.
    ///
    /// # Example
    ///
    /// ```
    /// use tlschecker::kex::{KeyExchange, KexMethod};
    /// use tlschecker::probe::{ProtoVersion, ProtocolSupport, TlsScan};
    ///
    /// let scan = TlsScan {
    ///     protocols: vec![ProtocolSupport {
    ///         version: ProtoVersion::Tls1_3,
    ///         tested: true,
    ///         supported: true,
    ///         ciphers: vec![],
    ///         key_exchanges: Some(vec![KeyExchange {
    ///             method: KexMethod::MlKem,
    ///             group: Some("SecP256r1MLKEM768".to_string()),
    ///             bits: None,
    ///         }]),
    ///         key_exchanges_complete: true,
    ///     }],
    ///     timed_out: false,
    /// };
    /// assert_eq!(scan.post_quantum_supported(), Some(true));
    /// // Not X25519MLKEM768: `Some(false)`, or `None` on a build whose
    /// // OpenSSL has no ML-KEM.
    /// assert_ne!(scan.browser_pq_group_supported(), Some(true));
    /// ```
    pub fn post_quantum_supported(&self) -> Option<bool> {
        self.pq_support(|_| true)
    }

    /// Like [`TlsScan::post_quantum_supported`], but only for
    /// [`kex::BROWSER_PQ_GROUP`], the post-quantum group browsers offer.
    pub fn browser_pq_group_supported(&self) -> Option<bool> {
        self.pq_support(|k| k.group.as_deref() == Some(kex::BROWSER_PQ_GROUP))
    }

    /// The tri-state behind the two `*_supported` methods, for the
    /// post-quantum key exchanges `matches` selects. Absence is never claimed
    /// from groups that were not enumerated, or that this OpenSSL could not
    /// offer.
    fn pq_support(&self, matches: impl Fn(&KeyExchange) -> bool) -> Option<bool> {
        if self
            .accepted_key_exchanges()
            .any(|k| k.is_post_quantum() && matches(k))
        {
            return Some(true);
        }
        // Without ML-KEM (OpenSSL < 3.5) neither the TLS 1.3 probes nor the
        // group enumeration offered a post-quantum group.
        if !cfg!(ossl350) {
            return None;
        }
        let tls13 = self
            .protocols
            .iter()
            .find(|p| p.version == ProtoVersion::Tls1_3 && p.tested)?;
        if !tls13.supported {
            return Some(false);
        }
        // Only a complete listing proves a group absent. A TLS 1.3 handshake
        // always agrees on a group, so an empty one is not trusted either.
        tls13
            .key_exchanges
            .as_ref()
            .filter(|groups| tls13.key_exchanges_complete && !groups.is_empty())
            .map(|_| false)
    }
}

/// Support information for a single TLS protocol version.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ProtocolSupport {
    /// The probed protocol version (serializes/displays as e.g. "TLSv1.2").
    pub version: ProtoVersion,
    /// Whether this version was probed at all. `false` means the linked
    /// OpenSSL cannot offer it (SSLv3 is compiled out of the vendored build),
    /// or the scan ran out of time first ([`TlsScan::timed_out`]), so
    /// `supported: false` says nothing about the server.
    #[serde(default = "tested_by_default")]
    pub tested: bool,
    /// Whether the server accepted a handshake at this version.
    pub supported: bool,
    /// Cipher suites the server accepted at this version (negotiated names).
    pub ciphers: Vec<String>,
    /// Key exchanges the server accepted at this version: at TLS 1.3 every
    /// group it takes, at TLS 1.2 every ECDHE curve, then DHE (with the size
    /// of the server's group) and RSA key transport when it takes them.
    ///
    /// `None` when they were not enumerated: other versions, a version the
    /// server does not support, or an OpenSSL older than 3.2, which cannot
    /// name the negotiated group. A group this OpenSSL cannot offer is never
    /// listed, so an absent group is not proof that the server lacks it.
    #[serde(default)]
    pub key_exchanges: Option<Vec<KeyExchange>>,
    /// Whether [`ProtocolSupport::key_exchanges`] is the whole list: every
    /// listing ended on the server refusing the rest of the offer with a TLS
    /// alert (an inconclusive probe is retried once). `false` when a probe
    /// got no answer (timeout, connection closed without an alert) or the
    /// server answered in a way that ends the listing early: the groups
    /// listed are accepted, but one not listed may be too. Always `false`
    /// when nothing was enumerated, and in scans serialized before it existed.
    #[serde(default)]
    pub key_exchanges_complete: bool,
}

/// JSON written before `tested` existed only ever held probed versions.
fn tested_by_default() -> bool {
    true
}

/// What a probe offers beyond its protocol version; `None` leaves OpenSSL's
/// default.
#[derive(Debug, Default, Clone, Copy)]
struct Offer<'a> {
    /// TLS 1.2-and-below cipher list (`set_cipher_list`).
    cipher_list: Option<&'a str>,
    /// TLS 1.3 ciphersuites (`set_ciphersuites`).
    ciphersuites: Option<&'a str>,
    /// Key exchange groups (`set_groups_list`).
    groups: Option<&'a str>,
}

/// Builds a client context pinned to exactly one protocol version, offering
/// what `offer` names, at security level 0 so legacy versions, suites and
/// groups can actually be offered (see the module docs).
///
/// Returns `None` if the linked OpenSSL rejects the version, ciphers or groups.
fn probe_context(version: SslVersion, offer: Offer) -> Option<SslContext> {
    let mut ctx = SslContext::builder(SslMethod::tls()).ok()?;
    ctx.set_verify(SslVerifyMode::empty());
    ctx.set_security_level(0);
    ctx.set_min_proto_version(Some(version)).ok()?;
    ctx.set_max_proto_version(Some(version)).ok()?;
    if let Some(list) = offer.cipher_list {
        ctx.set_cipher_list(list).ok()?;
    }
    if let Some(suites) = offer.ciphersuites {
        ctx.set_ciphersuites(suites).ok()?;
    }
    if let Some(groups) = offer.groups {
        ctx.set_groups_list(groups).ok()?;
    }
    Some(ctx.build())
}

/// A stream that accepts every write and has nothing to read, so a client
/// handshake over it stops right after sending its ClientHello.
struct OfflineStream;

impl Read for OfflineStream {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::WouldBlock.into())
    }
}

impl Write for OfflineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Whether the linked OpenSSL can offer `version` at all, checked offline.
///
/// Setting the version on a context succeeds even when it is compiled out
/// (as SSLv3 is in the vendored build); the failure only shows once a
/// ClientHello is built ("no protocols available"). Starting a handshake over
/// [`OfflineStream`] exposes that without touching the network: a ClientHello
/// that was sent leaves the handshake waiting to read (`WouldBlock`).
fn can_offer(version: SslVersion) -> bool {
    probe_context(version, Offer::default())
        .and_then(|ctx| Ssl::new(&ctx).ok())
        .is_some_and(|ssl| {
            matches!(
                ssl.connect(OfflineStream),
                Err(HandshakeError::WouldBlock(_))
            )
        })
}

/// What a successful probe handshake negotiated.
struct Accepted {
    /// The cipher suite, as OpenSSL names it.
    cipher: String,
    /// The key exchange, when OpenSSL reports enough to tell
    /// ([`kex::negotiated`]).
    key_exchange: Option<KeyExchange>,
}

/// Why a probe handshake did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The server answered the offer with a TLS alert: it does not take it.
    Refused,
    /// Anything else: no connection, a timeout, a connection closed without
    /// an alert, or an offer this OpenSSL could not make. Says nothing about
    /// the server.
    Inconclusive,
}

/// OpenSSL's library code for the SSL routines (`ERR_LIB_SSL`), which
/// `openssl-sys` does not export.
const ERR_LIB_SSL: std::ffi::c_int = 20;

/// Whether the handshake error is a TLS alert the server sent: OpenSSL
/// reports a received alert as an SSL-library reason of
/// `SSL_AD_REASON_OFFSET` plus the alert number (`sslv3 alert handshake
/// failure` is 1040). `close_notify` (alert 0) is a shutdown, not a refusal
/// of the offer, so it does not count.
fn received_alert<S>(error: &HandshakeError<S>) -> bool {
    let HandshakeError::Failure(mid) = error else {
        return false;
    };
    mid.error().ssl_error().is_some_and(|stack| {
        stack.errors().iter().any(|e| {
            e.library_code() == ERR_LIB_SSL
                && (openssl_sys::SSL_AD_REASON_OFFSET + 1..openssl_sys::SSL_AD_REASON_OFFSET + 256)
                    .contains(&e.reason_code())
        })
    })
}

/// The server a scan probes, and how long the probes may take.
struct Target<'a> {
    host: &'a str,
    addr: SocketAddr,
    /// Time for one probe: connecting and the handshake.
    timeout: Duration,
    /// When the scan must stop. Probes are cut short there, and none starts
    /// after it.
    deadline: Instant,
}

impl Target<'_> {
    /// Whether the scan has used up its time.
    fn out_of_time(&self) -> bool {
        Instant::now() >= self.deadline
    }
}

/// Attempts a single handshake restricted to one protocol version, offering
/// what `offer` names.
///
/// Returns what was negotiated, or `None` if the version / ciphers / groups
/// could not be set or the handshake failed for any reason.
fn try_handshake(target: &Target, version: SslVersion, offer: Offer) -> Option<Accepted> {
    handshake_outcome(target, version, offer).ok()
}

/// [`try_handshake`], saying why a handshake failed: only a TLS alert from
/// the server is a [`Failure::Refused`].
fn handshake_outcome(
    target: &Target,
    version: SslVersion,
    offer: Offer,
) -> Result<Accepted, Failure> {
    use Failure::Inconclusive;
    let ctx = probe_context(version, offer).ok_or(Inconclusive)?;
    let mut ssl = Ssl::new(&ctx).map_err(|_| Inconclusive)?;
    ssl.set_hostname(target.host).map_err(|_| Inconclusive)?;

    let now = Instant::now();
    let deadline = target.deadline.min(now + target.timeout);
    let remaining = deadline.saturating_duration_since(now);
    // Fails at once when no time is left: a zero timeout is an error.
    let tcp = TcpStream::connect_timeout(&target.addr, remaining).map_err(|_| Inconclusive)?;

    let stream = ssl
        .connect(DeadlineStream::new(tcp, deadline))
        .map_err(|e| {
            if received_alert(&e) {
                Failure::Refused
            } else {
                Inconclusive
            }
        })?;
    let ssl = stream.ssl();
    let cipher = ssl.current_cipher().ok_or(Inconclusive)?.name().to_string();
    let key_exchange = kex::negotiated(ssl, ssl.version_str(), &cipher);
    Ok(Accepted {
        cipher,
        key_exchange,
    })
}

/// Runs `probe` once more when it was inconclusive: one dropped packet or
/// reset must not end a listing early.
fn with_retry<T>(mut probe: impl FnMut() -> Result<T, Failure>) -> Result<T, Failure> {
    match probe() {
        Err(Failure::Inconclusive) => probe(),
        outcome => outcome,
    }
}

/// What [`enumerate_groups`] found.
#[derive(Debug, PartialEq)]
struct Enumeration {
    /// The key exchanges found, in candidate order.
    found: Vec<KeyExchange>,
    /// Whether the listing ended on a definite answer: every candidate
    /// accepted, or the server refusing the rest with a TLS alert. `false`
    /// when a probe stayed inconclusive after a retry, or the server answered
    /// with a group that ends the elimination (unnamed, not on offer, or
    /// already found), so groups may be missing.
    complete: bool,
}

/// Finds which of `candidates` a server accepts, by elimination: offer them
/// all, record the group the server picks, offer the rest, and so on until a
/// handshake fails. That costs one handshake per accepted group plus one,
/// rather than one per candidate.
///
/// With `keep_found`, the groups already found stay on offer, after the rest.
/// A TLS 1.2 server with an ECDSA certificate needs that: the certificate's
/// curve must be among the client's groups, so dropping it would end the
/// list. A server that follows the client's order still picks a group not yet
/// found while there is one; one that imposes its own order may pick a found
/// group again, which ends the list early.
///
/// `probe` runs one handshake offering the given groups and returns what was
/// negotiated, or why it failed ([`Failure`]; an inconclusive probe is
/// retried once). It stops on a failure, when no group is reported, or when
/// the server picks a group that was already found or never offered, so it
/// always ends; only a refusal (or running out of candidates) makes the
/// listing [`Enumeration::complete`]. The result follows the order of
/// `candidates`, not of discovery.
fn enumerate_groups(
    candidates: &[&str],
    keep_found: bool,
    mut probe: impl FnMut(&[&str]) -> Result<KeyExchange, Failure>,
) -> Enumeration {
    let mut remaining = candidates.to_vec();
    let mut found_names: Vec<&str> = Vec::new();
    let mut found = Vec::new();
    let complete = loop {
        if remaining.is_empty() {
            break true;
        }
        let mut offer = remaining.clone();
        if keep_found {
            offer.extend(&found_names);
        }
        let kex = match with_retry(|| probe(&offer)) {
            Ok(kex) => kex,
            Err(failure) => break failure == Failure::Refused,
        };
        let Some(pos) = kex
            .group
            .as_deref()
            .and_then(|g| remaining.iter().position(|c| c.eq_ignore_ascii_case(g)))
        else {
            break false;
        };
        let name = remaining.remove(pos);
        found_names.push(name);
        let rank = candidates.iter().position(|c| *c == name);
        found.push((rank, kex));
    };
    found.sort_by_key(|(rank, _)| *rank);
    Enumeration {
        found: found.into_iter().map(|(_, kex)| kex).collect(),
        complete,
    }
}

/// A group list for `set_groups_list` in which each group is optional (`?`),
/// so one this OpenSSL lacks is skipped rather than failing the whole list.
fn optional_groups(groups: &[&str]) -> String {
    groups
        .iter()
        .map(|g| format!("?{g}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Enumerates the key exchanges the server accepts at `version` (TLS 1.2 or
/// 1.3; see [`ProtocolSupport::key_exchanges`]), or `None` for another version,
/// when this OpenSSL cannot name the negotiated group (before 3.2), which the
/// elimination needs, or when it refuses the candidate list (no `?` prefix):
/// "not enumerated", never "none accepted".
fn scan_key_exchanges(target: &Target, version: SslVersion) -> Option<Enumeration> {
    let candidates = if version == SslVersion::TLS1_3 {
        TLS13_GROUPS
    } else if version == SslVersion::TLS1_2 {
        TLS12_CURVES
    } else {
        return None;
    };
    let offerable = |list: &str| {
        let offer = Offer {
            groups: Some(list),
            ..Offer::default()
        };
        probe_context(version, offer).is_some()
    };
    if !cfg!(ossl320) || !offerable(&optional_groups(candidates)) {
        return None;
    }
    // A handshake that succeeds without a nameable key exchange cannot be
    // used either: inconclusive, like no answer.
    let handshake = |offer: Offer| {
        handshake_outcome(target, version, offer)?
            .key_exchange
            .ok_or(Failure::Inconclusive)
    };
    let groups = |cipher_list: Option<&str>, keep_found: bool| {
        enumerate_groups(candidates, keep_found, |offered| {
            let groups = optional_groups(offered);
            handshake(Offer {
                cipher_list,
                groups: Some(&groups),
                ..Offer::default()
            })
        })
    };
    // One handshake restricted to the suites of one key exchange method,
    // offering only elliptic curves: no FFDHE group, as a legacy client, so
    // an RFC 7919 server shows the DH group it gives clients that cannot
    // negotiate one, rather than the ffdhe2048 it picks when offered.
    // `Ok(None)` is a definite "not accepted"; `Err` could not tell.
    let only = |cipher_list: &str, method: KexMethod| {
        let outcome = with_retry(|| {
            handshake(Offer {
                cipher_list: Some(cipher_list),
                groups: Some("?x25519:?secp256r1:?secp384r1"),
                ..Offer::default()
            })
        });
        match outcome {
            Ok(kex) if kex.method == method => Ok(Some(kex)),
            Ok(_) => Err(Failure::Inconclusive),
            Err(Failure::Refused) => Ok(None),
            Err(failure) => Err(failure),
        }
    };

    if version == SslVersion::TLS1_3 {
        return Some(groups(None, false));
    }
    // TLS 1.2. Through an RSA certificate the curve is free; an ECDSA
    // certificate's curve must stay on offer (see `enumerate_groups`), so
    // that is only the fallback for a server without an RSA certificate.
    // `kECDHE` covers `kECDHE+aRSA`, so when the first listing found
    // nothing the second one alone says whether it is complete.
    let mut listing = groups(Some("kECDHE+aRSA"), false);
    if listing.found.is_empty() {
        listing = groups(Some("kECDHE"), true);
    }
    for method in [("kDHE", KexMethod::Dhe), ("kRSA", KexMethod::Rsa)] {
        match only(method.0, method.1) {
            Ok(kex) => listing.found.extend(kex),
            Err(_) => listing.complete = false,
        }
    }
    Some(listing)
}

/// Probes a server for supported TLS protocol versions, cipher suites and key
/// exchanges.
///
/// For each protocol version a handshake is attempted; if it succeeds, the
/// individual candidate ciphers are then probed to enumerate what the server
/// accepts at that version, and at TLS 1.2 and 1.3 its key exchanges.
///
/// # Arguments
///
/// * `host` - Hostname to probe
/// * `port` - Port to probe (defaults to 443 when `None`)
///
/// # Returns
///
/// A [`TlsScan`] describing per-version support, [`TLSError::Validation`] if
/// the hostname is empty, or a connection/DNS error when the host does not
/// resolve.
pub fn scan_tls(host: &str, port: Option<u16>) -> Result<TlsScan, TLSError> {
    scan_tls_with_timeout(host, port, PROBE_TIMEOUT)
}

/// [`scan_tls`] with a caller-supplied per-handshake timeout.
///
/// The timeout is capped at [`PROBE_TIMEOUT`]: a scan issues on the order of a
/// hundred handshakes, so a long connect budget that is reasonable for a single
/// check would make a scan of a black-holed host take minutes. Lowering the
/// timeout below the cap does take effect, which is how `--connect-timeout` speeds up
/// scans of hosts known to be fast. The whole scan stops after 5 minutes,
/// keeping what it found until then ([`TlsScan::timed_out`]).
#[instrument]
pub fn scan_tls_with_timeout(
    host: &str,
    port: Option<u16>,
    timeout: Duration,
) -> Result<TlsScan, TLSError> {
    // Strip IPv6 brackets so "[::1]" resolves like the bare "::1", and
    // convert IDN hostnames to their ASCII form for resolution.
    let host = crate::to_ascii_hostname(crate::unbracket_host(host.trim()));
    let host = host.as_str();
    if host.is_empty() {
        return Err(TLSError::Validation("Hostname cannot be empty".to_string()));
    }
    let port = port.unwrap_or(443);
    let timeout = timeout.min(PROBE_TIMEOUT);

    // Resolve and pick a reachable address once up front, then pin it: a scan
    // performs on the order of a hundred handshake attempts, and re-resolving
    // per attempt would both hammer the resolver and risk probing different IPs
    // of a multi-address host, making per-version results incoherent. Picking
    // the address by actually connecting (rather than taking the first DNS
    // answer) means a host whose first address is unreachable still gets
    // scanned on the address that works.
    let addrs = crate::resolve_addrs(host, port)?;
    let addr = crate::connect_first_available(&addrs, timeout)?.peer_addr()?;

    let scan = scan_target(&Target {
        host,
        addr,
        timeout,
        deadline: Instant::now() + SCAN_BUDGET,
    });
    if scan.timed_out {
        warn!(
            "Scan of {host}:{port} stopped after {} seconds: its results are incomplete",
            SCAN_BUDGET.as_secs()
        );
    }
    Ok(scan)
}

/// Probes `target` until everything is known or its time is up.
fn scan_target(target: &Target) -> TlsScan {
    let mut protocols = Vec::with_capacity(VERSIONS.len());
    for &(ssl_version, version) in VERSIONS {
        // A version this build cannot offer is untested, not unsupported, and
        // costs no connection. Neither does one the scan has no time left for.
        let mut tested = !target.out_of_time() && can_offer(ssl_version);
        // Is this version accepted at all (with a default cipher selection)?
        let mut supported =
            tested && try_handshake(target, ssl_version, Offer::default()).is_some();
        // At TLS 1.3, a server can take only groups outside OpenSSL's default
        // offer (SecP384r1MLKEM1024, a pure ML-KEM group, a brainpool curve):
        // retry with every candidate group, as the inspecting handshake does,
        // so it is not reported as lacking TLS 1.3. The cipher probes then
        // offer the groups that worked.
        let all_groups = (ssl_version == SslVersion::TLS1_3).then(|| optional_groups(TLS13_GROUPS));
        let mut groups = None;
        if tested && !supported {
            if let Some(all) = all_groups.as_deref() {
                let offer = Offer {
                    groups: Some(all),
                    ..Offer::default()
                };
                supported = try_handshake(target, ssl_version, offer).is_some();
                groups = supported.then_some(all);
            }
        }
        // Time ran out during the probe, so its failure proves nothing.
        if !supported && target.out_of_time() {
            tested = false;
        }

        let mut ciphers = Vec::new();
        if supported {
            if ssl_version == SslVersion::TLS1_3 {
                for suite in TLS13_CIPHERS {
                    let offer = Offer {
                        ciphersuites: Some(suite),
                        groups,
                        ..Offer::default()
                    };
                    if let Some(a) = try_handshake(target, ssl_version, offer) {
                        if !ciphers.contains(&a.cipher) {
                            ciphers.push(a.cipher);
                        }
                    }
                }
            } else {
                for cipher in LEGACY_CIPHERS {
                    let offer = Offer {
                        cipher_list: Some(cipher),
                        ..Offer::default()
                    };
                    if let Some(a) = try_handshake(target, ssl_version, offer) {
                        if !ciphers.contains(&a.cipher) {
                            ciphers.push(a.cipher);
                        }
                    }
                }
            }
        }

        let listing = if supported {
            scan_key_exchanges(target, ssl_version)
        } else {
            None
        };
        let key_exchanges_complete = listing.as_ref().is_some_and(|l| l.complete);

        protocols.push(ProtocolSupport {
            version,
            tested,
            supported,
            ciphers,
            key_exchanges: listing.map(|l| l.found),
            key_exchanges_complete,
        });
    }

    TlsScan {
        protocols,
        timed_out: target.out_of_time(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(ossl350)]
    use {
        openssl::dh::Dh,
        openssl::ssl::{SslAcceptor, SslAcceptorBuilder},
        std::net::TcpListener,
    };

    fn kex(method: KexMethod, group: &str, bits: Option<u32>) -> KeyExchange {
        KeyExchange {
            method,
            group: Some(group.to_string()),
            bits,
        }
    }

    #[test]
    fn test_enumerate_groups_by_elimination() {
        // A fake server that takes secp256r1 over x25519 and nothing else.
        let server = ["secp256r1", "x25519"];
        let mut offers = Vec::new();
        let found = enumerate_groups(TLS13_GROUPS, false, |offered| {
            offers.push(offered.len());
            let group = server
                .iter()
                .find(|g| offered.contains(g))
                .ok_or(Failure::Refused)?;
            Ok(kex(KexMethod::Ecdhe, group, None))
        });
        // One handshake per accepted group, plus the one the server refuses,
        // which makes the list complete.
        assert_eq!(offers, [19, 18, 17]);
        assert!(found.complete);
        // Listed in candidate order, not in the server's.
        let groups: Vec<_> = found
            .found
            .iter()
            .map(|k| k.group.as_deref().unwrap())
            .collect();
        assert_eq!(groups, ["x25519", "secp256r1"]);
    }

    #[test]
    fn test_enumerate_groups_always_ends() {
        // A group that is not on offer, or none at all, stops the elimination
        // rather than offering the same list again.
        let mut calls = 0;
        let found = enumerate_groups(TLS12_CURVES, false, |_| {
            calls += 1;
            Ok(kex(KexMethod::Ecdhe, "curve-not-offered", None))
        });
        assert_eq!(
            found,
            Enumeration {
                found: vec![],
                complete: false
            }
        );
        assert_eq!(calls, 1);

        let mut calls = 0;
        let found = enumerate_groups(TLS12_CURVES, false, |_| {
            calls += 1;
            Ok(KeyExchange {
                method: KexMethod::Ecdhe,
                group: None,
                bits: Some(256),
            })
        });
        assert_eq!(
            found,
            Enumeration {
                found: vec![],
                complete: false
            }
        );
        assert_eq!(calls, 1);
    }

    #[test]
    fn test_enumerate_groups_keeping_found_groups_on_offer() {
        // A fake ECDSA P-256 server: refuses an offer without P-256, follows
        // the client's order, and takes x25519, P-256 and P-192.
        let accepted = ["x25519", "secp256r1", "secp192r1"];
        let found = enumerate_groups(TLS12_CURVES, true, |offered| {
            if !offered.contains(&"secp256r1") {
                return Err(Failure::Refused);
            }
            let group = offered
                .iter()
                .find(|g| accepted.contains(g))
                .ok_or(Failure::Refused)?;
            Ok(kex(KexMethod::Ecdhe, group, None))
        });
        let groups: Vec<_> = found
            .found
            .iter()
            .map(|k| k.group.as_deref().unwrap())
            .collect();
        assert_eq!(groups, ["x25519", "secp256r1", "secp192r1"]);
        // It ends on the server picking a found group again, which a server
        // imposing its own order does early: not a proof that none is left.
        assert!(!found.complete);

        // Without keeping them, the list ends once P-256 is found.
        let found = enumerate_groups(TLS12_CURVES, false, |offered| {
            if !offered.contains(&"secp256r1") {
                return Err(Failure::Refused);
            }
            let group = offered
                .iter()
                .find(|g| accepted.contains(g))
                .ok_or(Failure::Refused)?;
            Ok(kex(KexMethod::Ecdhe, group, None))
        });
        assert_eq!(found.found.len(), 2);
    }

    #[test]
    fn test_enumerate_groups_retries_an_inconclusive_probe_once() {
        // The server takes secp256r1 and x25519; the second handshake times
        // out once. The retry recovers it, so nothing is lost.
        let server = ["secp256r1", "x25519"];
        let mut calls = 0;
        let found = enumerate_groups(TLS13_GROUPS, false, |offered| {
            calls += 1;
            if calls == 2 {
                return Err(Failure::Inconclusive);
            }
            let group = server
                .iter()
                .find(|g| offered.contains(g))
                .ok_or(Failure::Refused)?;
            Ok(kex(KexMethod::Ecdhe, group, None))
        });
        assert_eq!(calls, 4);
        assert_eq!(found.found.len(), 2);
        assert!(found.complete);
    }

    #[test]
    fn test_enumerate_groups_cut_short_is_incomplete() {
        // After x25519, every probe gets no answer: X25519MLKEM768 is never
        // found, and the listing must not pass for the whole truth.
        let mut calls = 0;
        let found = enumerate_groups(TLS13_GROUPS, false, |offered| {
            calls += 1;
            if offered.contains(&"x25519") {
                Ok(kex(KexMethod::Ecdhe, "x25519", Some(253)))
            } else {
                Err(Failure::Inconclusive)
            }
        });
        // One success, then the inconclusive probe and its one retry.
        assert_eq!(calls, 3);
        assert_eq!(found.found.len(), 1);
        assert!(!found.complete);
    }

    /// A scan with TLS 1.2 (ECDHE x25519) and TLS 1.3 holding `tls13`.
    fn scan_with_tls13(tls13: Option<Vec<KeyExchange>>) -> TlsScan {
        let entry = |version, key_exchanges| ProtocolSupport {
            version,
            tested: true,
            supported: true,
            ciphers: vec![],
            key_exchanges,
            key_exchanges_complete: true,
        };
        TlsScan {
            timed_out: false,
            protocols: vec![
                entry(
                    ProtoVersion::Tls1_2,
                    Some(vec![kex(KexMethod::Ecdhe, "x25519", Some(253))]),
                ),
                entry(ProtoVersion::Tls1_3, tls13),
            ],
        }
    }

    /// `Some(false)` on a build that can offer ML-KEM, `None` on one that
    /// cannot (its scan never offered a post-quantum group).
    fn definite_no() -> Option<bool> {
        cfg!(ossl350).then_some(false)
    }

    #[test]
    fn test_accepted_key_exchanges_by_version() {
        let mut scan = scan_with_tls13(Some(vec![
            kex(KexMethod::MlKem, "X25519MLKEM768", None),
            kex(KexMethod::Ecdhe, "x25519", Some(253)),
        ]));
        let labels = |scan: &TlsScan| -> Vec<(ProtoVersion, String)> {
            scan.accepted_key_exchanges_by_version()
                .map(|(v, k)| (v, k.label()))
                .collect()
        };
        assert_eq!(
            labels(&scan),
            [
                (ProtoVersion::Tls1_2, "ECDHE x25519".to_string()),
                (
                    ProtoVersion::Tls1_3,
                    "X25519MLKEM768 (post-quantum)".to_string()
                ),
                (ProtoVersion::Tls1_3, "ECDHE x25519".to_string()),
            ]
        );
        assert_eq!(scan.accepted_key_exchanges().count(), 3);
        // An unsupported version contributes nothing, whatever it holds.
        scan.protocols[1].supported = false;
        assert_eq!(labels(&scan).len(), 1);
    }

    #[test]
    fn test_post_quantum_support_tri_state() {
        let pq = |group| kex(KexMethod::MlKem, group, None);
        let x25519 = || kex(KexMethod::Ecdhe, "x25519", Some(253));
        let both = |scan: &TlsScan| {
            (
                scan.post_quantum_supported(),
                scan.browser_pq_group_supported(),
            )
        };

        let scan = scan_with_tls13(Some(vec![x25519(), pq("X25519MLKEM768")]));
        assert_eq!(both(&scan), (Some(true), Some(true)));
        let scan = scan_with_tls13(Some(vec![pq("SecP256r1MLKEM768")]));
        assert_eq!(both(&scan), (Some(true), definite_no()));
        let scan = scan_with_tls13(Some(vec![x25519()]));
        assert_eq!(both(&scan), (definite_no(), definite_no()));

        // TLS 1.3 refused even with every candidate group: no post-quantum.
        let mut scan = scan_with_tls13(None);
        scan.protocols[1].supported = false;
        assert_eq!(both(&scan), (definite_no(), definite_no()));

        // Never claimed from what was not enumerated: groups not listed, an
        // empty list (a TLS 1.3 handshake always agrees on one, so the
        // enumeration failed), TLS 1.3 untested or absent.
        let scan = scan_with_tls13(None);
        assert_eq!(both(&scan), (None, None));
        let scan = scan_with_tls13(Some(vec![]));
        assert_eq!(both(&scan), (None, None));
        // A listing cut short (a probe got no answer) proves nothing absent,
        // but what it did find still counts.
        let mut scan = scan_with_tls13(Some(vec![x25519()]));
        scan.protocols[1].key_exchanges_complete = false;
        assert_eq!(both(&scan), (None, None));
        let mut scan = scan_with_tls13(Some(vec![pq("SecP256r1MLKEM768")]));
        scan.protocols[1].key_exchanges_complete = false;
        assert_eq!(both(&scan), (Some(true), None));
        let mut scan = scan_with_tls13(None);
        scan.protocols[1].tested = false;
        scan.protocols[1].supported = false;
        assert_eq!(both(&scan), (None, None));
        let mut scan = scan_with_tls13(None);
        scan.protocols.pop();
        assert_eq!(both(&scan), (None, None));
    }

    #[test]
    fn test_optional_groups() {
        assert_eq!(
            optional_groups(&["x25519", "MLKEM512"]),
            "?x25519:?MLKEM512"
        );
    }

    #[test]
    #[cfg(ossl350)] // the ML-KEM groups need OpenSSL 3.5 (vendored: 3.6)
    fn test_candidate_groups_are_known_to_this_openssl() {
        // A misspelt candidate would be skipped silently (`?`), and its group
        // never reported. Every one must be accepted on its own.
        for group in TLS13_GROUPS.iter().chain(TLS12_CURVES) {
            let offer = Offer {
                groups: Some(group),
                ..Offer::default()
            };
            assert!(
                probe_context(SslVersion::TLS1_2, offer).is_some(),
                "{group}"
            );
        }
    }

    /// A loopback server, set up by `configure`, that serves every probe.
    #[cfg(ossl350)]
    fn spawn(configure: impl FnOnce(&mut SslAcceptorBuilder)) -> u16 {
        let (cert, key) = crate::kex::tests::server_identity();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        configure(&mut acceptor);
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = acceptor.accept(stream);
            }
        });
        port
    }

    /// The scan's entry for `version`.
    #[cfg(ossl350)]
    fn scanned_protocol(port: u16, version: ProtoVersion) -> ProtocolSupport {
        let scan = scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_secs(5)).unwrap();
        scan.protocols
            .into_iter()
            .find(|p| p.version == version)
            .unwrap()
    }

    /// The labels of the key exchanges scanned at `version`, from a listing
    /// that must be complete: the loopback server refuses with an alert, so
    /// an incomplete one means a refusal was misread as no answer.
    #[cfg(ossl350)]
    fn scanned(port: u16, version: ProtoVersion) -> Option<Vec<String>> {
        let proto = scanned_protocol(port, version);
        assert_eq!(
            proto.key_exchanges_complete,
            proto.key_exchanges.is_some(),
            "{version}"
        );
        proto
            .key_exchanges
            .as_ref()
            .map(|k| k.iter().map(KeyExchange::label).collect())
    }

    #[test]
    #[cfg(ossl350)]
    fn test_scan_lists_key_exchanges_of_a_modern_server() {
        // Groups set explicitly, so an OpenSSL update that changes the
        // server's defaults does not change the answer.
        let port = spawn(|a| {
            a.set_groups_list("X25519MLKEM768:x25519:secp384r1:ffdhe3072")
                .unwrap()
        });
        assert_eq!(
            scanned(port, ProtoVersion::Tls1_3).unwrap(),
            [
                "X25519MLKEM768 (post-quantum)",
                "ECDHE x25519",
                "ECDHE secp384r1",
                "DHE ffdhe3072",
            ]
        );
        // TLS 1.2 ECDHE takes the curves; DHE uses the server's own group,
        // the 2048-bit one `mozilla_intermediate_v5` sets.
        assert_eq!(
            scanned(port, ProtoVersion::Tls1_2).unwrap(),
            ["ECDHE x25519", "ECDHE secp384r1", "DHE 2048-bit"]
        );
        // Not supported, so not enumerated.
        assert_eq!(scanned(port, ProtoVersion::Tls1_1), None);
    }

    #[test]
    #[cfg(ossl350)]
    fn test_scan_finds_tls13_behind_groups_outside_the_defaults() {
        // OpenSSL's default offer has no SecP384r1MLKEM1024: a server that
        // takes TLS 1.3 only with it must not read as lacking TLS 1.3, or as
        // lacking post-quantum key exchange.
        let port = spawn(|a| a.set_groups_list("SecP384r1MLKEM1024").unwrap());
        let scan = scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_secs(5)).unwrap();
        let tls13 = scan
            .protocols
            .iter()
            .find(|p| p.version == ProtoVersion::Tls1_3)
            .unwrap();
        assert!(tls13.supported);
        assert!(!tls13.ciphers.is_empty());
        assert_eq!(
            scanned(port, ProtoVersion::Tls1_3).unwrap(),
            ["SecP384r1MLKEM1024 (post-quantum)"]
        );
        assert_eq!(scan.post_quantum_supported(), Some(true));
        assert_eq!(scan.browser_pq_group_supported(), Some(false));
    }

    /// A self-signed certificate on a P-256 key, for an ECDSA-only server.
    #[cfg(ossl350)]
    fn ecdsa_identity() -> (
        openssl::x509::X509,
        openssl::pkey::PKey<openssl::pkey::Private>,
    ) {
        use openssl::ec::{EcGroup, EcKey};
        use openssl::nid::Nid;
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = openssl::pkey::PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "ecdsa probe test").unwrap();
        let name = name.build();
        let mut builder = openssl::x509::X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        (builder.build(), key)
    }

    #[test]
    #[cfg(ossl350)]
    fn test_scan_lists_every_tls12_curve_behind_an_ecdsa_certificate() {
        // In TLS 1.2 the certificate's curve must be among the offered
        // groups, so dropping P-256 from the offer must not end the list.
        let (cert, key) = ecdsa_identity();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_security_level(0);
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        acceptor
            .set_groups_list("x25519:secp256r1:secp384r1:secp192r1")
            .unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = acceptor.accept(stream);
            }
        });
        let tls12 = scanned_protocol(port, ProtoVersion::Tls1_2);
        let labels: Vec<_> = tls12
            .key_exchanges
            .unwrap()
            .iter()
            .map(KeyExchange::label)
            .collect();
        assert_eq!(
            labels,
            [
                "ECDHE x25519",
                "ECDHE secp256r1",
                "ECDHE secp384r1",
                "ECDHE secp192r1"
            ]
        );
        // Keeping P-256 on offer, the listing ends on the server choosing a
        // found curve again, not on a refusal (see `enumerate_groups`).
        assert!(!tls12.key_exchanges_complete);
    }

    #[test]
    #[cfg(ossl350)]
    fn test_scan_finds_weak_key_exchanges_the_connection_does_not_use() {
        // Prefers P-256, still takes P-192, 1024-bit DHE and RSA key
        // transport; TLS 1.2 only.
        let port = spawn(|a| {
            a.set_security_level(0);
            a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
            a.set_groups_list("secp256r1:secp192r1").unwrap();
            a.set_cipher_list(
                "ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256",
            )
            .unwrap();
            a.set_tmp_dh(&Dh::get_1024_160().unwrap()).unwrap();
        });
        let scan = scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_secs(5)).unwrap();
        let tls12 = scan
            .protocols
            .iter()
            .find(|p| p.version == ProtoVersion::Tls1_2)
            .unwrap();
        let kexes = tls12.key_exchanges.as_ref().unwrap();
        let labels: Vec<_> = kexes.iter().map(KeyExchange::label).collect();
        assert_eq!(
            labels,
            [
                "ECDHE secp256r1",
                "ECDHE secp192r1",
                "DHE 1024-bit",
                "RSA (no forward secrecy)",
            ]
        );
        let weak: Vec<_> = kexes.iter().filter_map(KeyExchange::weakness).collect();
        assert_eq!(
            weak,
            [
                "ECDHE 192-bit curve (minimum 224)",
                "DHE 1024-bit group (minimum 2048)",
            ]
        );
        assert_eq!(scanned(port, ProtoVersion::Tls1_3), None);
    }

    #[test]
    #[cfg(ossl350)]
    fn test_scan_out_of_time_keeps_what_it_found() {
        // Takes TLS 1.2 only, answers the first six probes (TLS 1.0, 1.1 and
        // 1.2, then three ciphers) and stalls every later one.
        let (cert, key) = crate::kex::tests::server_identity();
        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for (n, stream) in listener.incoming().flatten().enumerate() {
                if n < 6 {
                    let _ = acceptor.accept(stream);
                } else {
                    let lasting = Duration::from_secs(20);
                    std::thread::spawn(move || crate::deadline::tests::drip(stream, lasting));
                }
            }
        });

        let start = Instant::now();
        let scan = scan_target(&Target {
            host: "localhost",
            addr,
            timeout: Duration::from_secs(10),
            deadline: start + Duration::from_secs(2),
        });
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(scan.timed_out);
        let [_, tls10, tls11, tls12, tls13] = &scan.protocols[..] else {
            panic!("one entry per version: {scan:?}");
        };
        for refused in [tls10, tls11] {
            assert!(refused.tested && !refused.supported, "{refused:?}");
        }
        assert!(tls12.supported);
        assert!(!tls12.ciphers.is_empty());
        assert!(!tls12.key_exchanges_complete);
        // Not reached: not tested, rather than not supported.
        assert!(!tls13.tested && !tls13.supported, "{tls13:?}");
        assert_eq!(scan.post_quantum_supported(), None);
    }

    #[test]
    fn test_scan_out_of_time_during_a_first_probe_does_not_judge_the_version() {
        let port = crate::deadline::tests::spawn_dripping_server(Duration::from_secs(5));
        let scan = scan_target(&Target {
            host: "localhost",
            addr: ([127, 0, 0, 1], port).into(),
            timeout: Duration::from_secs(10),
            deadline: Instant::now() + Duration::from_millis(300),
        });
        assert!(scan.timed_out);
        assert!(scan.protocols.iter().all(|p| !p.tested), "{scan:?}");
    }

    #[test]
    fn test_can_offer_legacy_tls_versions() {
        // Security level 0 is what makes TLS 1.0/1.1 offerable at all; at the
        // default level OpenSSL refuses to build a ClientHello for them.
        for version in [
            SslVersion::TLS1,
            SslVersion::TLS1_1,
            SslVersion::TLS1_2,
            SslVersion::TLS1_3,
        ] {
            assert!(can_offer(version), "{version:?} should be offerable");
        }
    }

    #[test]
    fn test_can_offer_rejects_compiled_out_sslv3() {
        // The vendored OpenSSL is built with `no-ssl3` (openssl-src's `ssl3`
        // feature is off), so SSLv3 must be reported untested rather than
        // probed and reported unsupported.
        assert!(!can_offer(SslVersion::SSL3));
    }

    #[test]
    fn test_protocol_support_without_tested_deserializes_as_tested() {
        let json = r#"{"version":"TLSv1.2","supported":true,"ciphers":[]}"#;
        let p: ProtocolSupport = serde_json::from_str(json).unwrap();
        assert!(p.tested);
    }

    #[test]
    fn test_scan_empty_hostname_errors() {
        let result = scan_tls("", None);
        assert!(matches!(result, Err(TLSError::Validation(_))));
    }

    #[test]
    #[ignore] // requires network: connects to google.com
    fn test_scan_google_supports_modern_tls() {
        let scan = scan_tls("google.com", None).unwrap();
        // Modern servers must support TLS 1.2 and 1.3 ...
        let tls12 = scan
            .protocols
            .iter()
            .find(|p| p.version == ProtoVersion::Tls1_2)
            .unwrap();
        let tls13 = scan
            .protocols
            .iter()
            .find(|p| p.version == ProtoVersion::Tls1_3)
            .unwrap();
        assert!(tls12.supported, "expected TLS 1.2 support");
        assert!(tls13.supported, "expected TLS 1.3 support");
        assert!(
            !tls12.ciphers.is_empty(),
            "expected enumerated TLS 1.2 ciphers"
        );
        assert!(
            !tls13.ciphers.is_empty(),
            "expected enumerated TLS 1.3 ciphers"
        );
        // ... and must NOT support SSLv3.
        let sslv3 = scan
            .protocols
            .iter()
            .find(|p| p.version == ProtoVersion::Ssl3)
            .unwrap();
        assert!(!sslv3.supported, "SSLv3 should not be supported");
    }
}
