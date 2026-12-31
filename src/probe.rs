//! TLS protocol version and cipher suite enumeration.
//!
//! Where [`crate::TLS::from`] reports only the *negotiated* protocol and cipher
//! from a single handshake, this module actively probes a server to discover
//! **every** protocol version and cipher suite it will accept. It does this by
//! attempting a series of handshakes, each restricted to a single protocol
//! version, and lists the suites by elimination: it offers every candidate,
//! drops the one the server picks and offers the rest again. The weak suites,
//! which the linked OpenSSL mostly cannot offer, are offered in a ClientHello
//! built by hand.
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

use std::cell::Cell;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use openssl::ssl::{
    HandshakeError, Ssl, SslCipherRef, SslContext, SslMethod, SslOptions, SslVerifyMode, SslVersion,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tracing::{instrument, warn};

use crate::deadline::DeadlineStream;
use crate::hello::{self, Answer};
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

/// Candidate cipher suites for TLS 1.2 and below offered through OpenSSL: the
/// common ones, then every other one it has, except those offered by hand
/// ([`WEAK_SUITES`] and [`OTHER_SUITES`]) and those that need a pre-shared key
/// or a password. One it cannot offer at a version (a TLS 1.2 suite at TLS
/// 1.0) is left out there.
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
    "DHE-DSS-AES256-GCM-SHA384",
    "DHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-AES256-CCM",
    "DHE-RSA-AES256-CCM",
    "ECDHE-ECDSA-ARIA256-GCM-SHA384",
    "ECDHE-ARIA256-GCM-SHA384",
    "DHE-DSS-ARIA256-GCM-SHA384",
    "DHE-RSA-ARIA256-GCM-SHA384",
    "DHE-DSS-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES128-CCM",
    "DHE-RSA-AES128-CCM",
    "ECDHE-ECDSA-ARIA128-GCM-SHA256",
    "ECDHE-ARIA128-GCM-SHA256",
    "DHE-DSS-ARIA128-GCM-SHA256",
    "DHE-RSA-ARIA128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-CCM8",
    "ECDHE-ECDSA-AES128-CCM8",
    "DHE-RSA-AES256-CCM8",
    "DHE-RSA-AES128-CCM8",
    "ECDHE-ECDSA-AES256-SHA384",
    "ECDHE-RSA-AES256-SHA384",
    "DHE-RSA-AES256-SHA256",
    "DHE-DSS-AES256-SHA256",
    "ECDHE-ECDSA-AES128-SHA256",
    "ECDHE-RSA-AES128-SHA256",
    "DHE-RSA-AES128-SHA256",
    "DHE-DSS-AES128-SHA256",
    "DHE-RSA-AES256-SHA",
    "DHE-DSS-AES256-SHA",
    "DHE-RSA-AES128-SHA",
    "DHE-DSS-AES128-SHA",
    "AES256-CCM",
    "ARIA256-GCM-SHA384",
    "AES128-CCM",
    "ARIA128-GCM-SHA256",
    "AES256-CCM8",
    "AES128-CCM8",
];

/// Weak cipher suites, by IANA number and OpenSSL name, offered at TLS 1.0 to
/// 1.2 in a ClientHello built by hand ([`crate::hello`]): the vendored OpenSSL
/// is built without RC4 and 3DES, and no OpenSSL since 1.1.0 has single DES
/// or the EXPORT suites, so a scan through it never saw a server take them
/// (#268). Every RC4, 3DES, single DES, EXPORT, NULL and anonymous suite that
/// OpenSSL has or had, except those that need a pre-shared key, a password
/// (SRP) or Kerberos, named as OpenSSL names them, so that `is_weak_cipher`
/// sees what they are.
const WEAK_SUITES: &[(u16, &str)] = &[
    (0x000a, "DES-CBC3-SHA"),
    (0x0016, "DHE-RSA-DES-CBC3-SHA"),
    (0x0013, "DHE-DSS-DES-CBC3-SHA"),
    (0xc012, "ECDHE-RSA-DES-CBC3-SHA"),
    (0xc008, "ECDHE-ECDSA-DES-CBC3-SHA"),
    (0x0010, "DH-RSA-DES-CBC3-SHA"),
    (0x000d, "DH-DSS-DES-CBC3-SHA"),
    (0xc00d, "ECDH-RSA-DES-CBC3-SHA"),
    (0xc003, "ECDH-ECDSA-DES-CBC3-SHA"),
    (0x0005, "RC4-SHA"),
    (0x0004, "RC4-MD5"),
    (0x0066, "DHE-DSS-RC4-SHA"),
    (0xc011, "ECDHE-RSA-RC4-SHA"),
    (0xc007, "ECDHE-ECDSA-RC4-SHA"),
    (0xc00c, "ECDH-RSA-RC4-SHA"),
    (0xc002, "ECDH-ECDSA-RC4-SHA"),
    (0x0009, "DES-CBC-SHA"),
    (0x0015, "DHE-RSA-DES-CBC-SHA"),
    (0x0012, "DHE-DSS-DES-CBC-SHA"),
    (0x000f, "DH-RSA-DES-CBC-SHA"),
    (0x000c, "DH-DSS-DES-CBC-SHA"),
    (0x0003, "EXP-RC4-MD5"),
    (0x0006, "EXP-RC2-CBC-MD5"),
    (0x0008, "EXP-DES-CBC-SHA"),
    (0x0014, "EXP-DHE-RSA-DES-CBC-SHA"),
    (0x0011, "EXP-DHE-DSS-DES-CBC-SHA"),
    (0x000e, "EXP-DH-RSA-DES-CBC-SHA"),
    (0x000b, "EXP-DH-DSS-DES-CBC-SHA"),
    (0x0060, "EXP1024-RC4-MD5"),
    (0x0061, "EXP1024-RC2-CBC-MD5"),
    (0x0062, "EXP1024-DES-CBC-SHA"),
    (0x0063, "EXP1024-DHE-DSS-DES-CBC-SHA"),
    (0x0064, "EXP1024-RC4-SHA"),
    (0x0065, "EXP1024-DHE-DSS-RC4-SHA"),
    (0x0002, "NULL-SHA"),
    (0x0001, "NULL-MD5"),
    (0x003b, "NULL-SHA256"),
    (0xc010, "ECDHE-RSA-NULL-SHA"),
    (0xc006, "ECDHE-ECDSA-NULL-SHA"),
    (0xc00b, "ECDH-RSA-NULL-SHA"),
    (0xc001, "ECDH-ECDSA-NULL-SHA"),
    (0x0034, "ADH-AES128-SHA"),
    (0x003a, "ADH-AES256-SHA"),
    (0x006c, "ADH-AES128-SHA256"),
    (0x006d, "ADH-AES256-SHA256"),
    (0x00a6, "ADH-AES128-GCM-SHA256"),
    (0x00a7, "ADH-AES256-GCM-SHA384"),
    (0x0046, "ADH-CAMELLIA128-SHA"),
    (0x0089, "ADH-CAMELLIA256-SHA"),
    (0x00bf, "ADH-CAMELLIA128-SHA256"),
    (0x00c5, "ADH-CAMELLIA256-SHA256"),
    (0xc05a, "ADH-ARIA128-GCM-SHA256"),
    (0xc05b, "ADH-ARIA256-GCM-SHA384"),
    (0x009b, "ADH-SEED-SHA"),
    (0x001b, "ADH-DES-CBC3-SHA"),
    (0x0018, "ADH-RC4-MD5"),
    (0x001a, "ADH-DES-CBC-SHA"),
    (0x0017, "EXP-ADH-RC4-MD5"),
    (0x0019, "EXP-ADH-DES-CBC-SHA"),
    (0xc018, "AECDH-AES128-SHA"),
    (0xc019, "AECDH-AES256-SHA"),
    (0xc017, "AECDH-DES-CBC3-SHA"),
    (0xc016, "AECDH-RC4-SHA"),
    (0xc015, "AECDH-NULL-SHA"),
];

/// The suites that are not weak but that OpenSSL may be built without, as the
/// vendored one is: CAMELLIA, SEED and IDEA. Offered by hand like
/// [`WEAK_SUITES`], and named and chosen the same way.
const OTHER_SUITES: &[(u16, &str)] = &[
    (0xc072, "ECDHE-ECDSA-CAMELLIA128-SHA256"),
    (0xc073, "ECDHE-ECDSA-CAMELLIA256-SHA384"),
    (0xc076, "ECDHE-RSA-CAMELLIA128-SHA256"),
    (0xc077, "ECDHE-RSA-CAMELLIA256-SHA384"),
    (0xc074, "ECDH-ECDSA-CAMELLIA128-SHA256"),
    (0xc075, "ECDH-ECDSA-CAMELLIA256-SHA384"),
    (0xc078, "ECDH-RSA-CAMELLIA128-SHA256"),
    (0xc079, "ECDH-RSA-CAMELLIA256-SHA384"),
    (0x00be, "DHE-RSA-CAMELLIA128-SHA256"),
    (0x00c4, "DHE-RSA-CAMELLIA256-SHA256"),
    (0x00bd, "DHE-DSS-CAMELLIA128-SHA256"),
    (0x00c3, "DHE-DSS-CAMELLIA256-SHA256"),
    (0x00bc, "DH-RSA-CAMELLIA128-SHA256"),
    (0x00c2, "DH-RSA-CAMELLIA256-SHA256"),
    (0x00bb, "DH-DSS-CAMELLIA128-SHA256"),
    (0x00c1, "DH-DSS-CAMELLIA256-SHA256"),
    (0x00ba, "CAMELLIA128-SHA256"),
    (0x00c0, "CAMELLIA256-SHA256"),
    (0x0045, "DHE-RSA-CAMELLIA128-SHA"),
    (0x0088, "DHE-RSA-CAMELLIA256-SHA"),
    (0x0044, "DHE-DSS-CAMELLIA128-SHA"),
    (0x0087, "DHE-DSS-CAMELLIA256-SHA"),
    (0x0043, "DH-RSA-CAMELLIA128-SHA"),
    (0x0086, "DH-RSA-CAMELLIA256-SHA"),
    (0x0042, "DH-DSS-CAMELLIA128-SHA"),
    (0x0085, "DH-DSS-CAMELLIA256-SHA"),
    (0x0041, "CAMELLIA128-SHA"),
    (0x0084, "CAMELLIA256-SHA"),
    (0x009a, "DHE-RSA-SEED-SHA"),
    (0x0099, "DHE-DSS-SEED-SHA"),
    (0x0098, "DH-RSA-SEED-SHA"),
    (0x0097, "DH-DSS-SEED-SHA"),
    (0x0096, "SEED-SHA"),
    (0x0007, "IDEA-CBC-SHA"),
];

/// Every suite offered by hand.
fn suites_by_hand() -> Vec<(u16, &'static str)> {
    [OTHER_SUITES, WEAK_SUITES].concat()
}

/// How many tiers [`tier`] sorts the suites offered by hand into.
const TIERS: usize = 3;

/// When a suite is offered by hand, by its OpenSSL name: those with a cipher
/// and a certificate first (RC4, 3DES, DES and [`OTHER_SUITES`]), then the
/// NULL and anonymous ones, then EXPORT. No ordinary client offers the later
/// ones, so something between here and the server may refuse or block whoever
/// does: they go in offers of their own, so that they do not hide the others,
/// and after everything else.
fn tier(name: &str) -> usize {
    if name.contains("EXP") {
        2
    } else if name.contains("NULL") || name.contains("ADH") || name.contains("AECDH") {
        1
    } else {
        0
    }
}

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

    /// Whether the scan found the server accepting RSA key exchange at some
    /// version (#313): among the key exchanges listed at TLS 1.2, or among
    /// the cipher suites accepted below TLS 1.3, since key exchanges are not
    /// listed at TLS 1.0 and 1.1, nor at TLS 1.2 when no handshake there
    /// finished through OpenSSL.
    pub fn accepts_rsa_key_exchange(&self) -> bool {
        self.accepted_key_exchanges()
            .any(|kex| kex.method == KexMethod::Rsa)
            || self
                .protocols
                .iter()
                .filter(|p| p.supported && p.version != ProtoVersion::Tls1_3)
                .flat_map(|p| &p.ciphers)
                .any(|suite| kex::is_rsa_key_transport_suite(suite))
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
    ///         ciphers_complete: false,
    ///         key_exchanges: Some(vec![KeyExchange {
    ///             method: KexMethod::MlKem,
    ///             group: Some("SecP256r1MLKEM768".to_string()),
    ///             bits: None,
    ///             dh_prime: None,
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
    /// Cipher suites the server accepted at this version, as OpenSSL names
    /// them, in the order of the candidates: those offered through OpenSSL,
    /// then the weak ones offered by hand.
    pub ciphers: Vec<String>,
    /// Whether [`ProtocolSupport::ciphers`] is the whole list for the suites
    /// the scan offers: every listing ended on the server refusing the rest
    /// with a TLS alert (a probe without an answer is retried once). `false`
    /// when a probe got no answer, or the server refused a ClientHello built
    /// by hand even with a suite it takes: the suites listed are accepted,
    /// but one not listed may be too. Always `false` for a version that is
    /// not supported, and in scans serialized before it existed.
    #[serde(default)]
    pub ciphers_complete: bool,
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
    /// Whether to test a DH modulus the server sends (`kex::dh_prime`). Only
    /// the probe that lists DHE does: the server chooses the modulus, and
    /// testing it on every handshake would let it cost the scan seconds.
    check_dh_prime: bool,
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
    // Among others, pads a ClientHello of 256 to 511 bytes, a length at which
    // some old servers hang.
    ctx.set_options(SslOptions::ALL);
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

/// Whether the linked OpenSSL can offer `version` with `offer`, checked
/// offline.
///
/// Setting the version on a context succeeds even when it is compiled out
/// (as SSLv3 is in the vendored build), and so does a cipher list holding
/// only suites the version does not have (a TLS 1.2 suite at TLS 1.0); the
/// failure only shows once a ClientHello is built ("no protocols available",
/// "no ciphers available"). Starting a handshake over [`OfflineStream`]
/// exposes that without touching the network: a ClientHello that was sent
/// leaves the handshake waiting to read (`WouldBlock`).
fn can_offer(version: SslVersion, offer: Offer) -> bool {
    probe_context(version, offer)
        .and_then(|ctx| Ssl::new(&ctx).ok())
        .is_some_and(|ssl| {
            matches!(
                ssl.connect(OfflineStream),
                Err(HandshakeError::WouldBlock(_))
            )
        })
}

/// The cipher suite a server chose in its ServerHello.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Suite {
    /// As OpenSSL names it.
    name: String,
    /// Its IANA number, when this OpenSSL can tell.
    number: Option<u16>,
}

impl Suite {
    fn new(cipher: &SslCipherRef) -> Self {
        Suite {
            name: cipher.name().to_string(),
            #[cfg(ossl300)]
            number: Some(u16::from_be_bytes(cipher.protocol_id())),
            #[cfg(not(ossl300))]
            number: None,
        }
    }
}

/// What a successful probe handshake negotiated.
struct Accepted {
    suite: Suite,
    /// The key exchange, when OpenSSL reports enough to tell
    /// ([`kex::negotiated`]).
    key_exchange: Option<KeyExchange>,
}

/// A probe handshake that did not finish.
struct Unfinished {
    failure: Failure,
    /// The suite the server had chosen by then, if it got that far.
    suite: Option<Suite>,
}

impl From<Failure> for Unfinished {
    fn from(failure: Failure) -> Self {
        Unfinished {
            failure,
            suite: None,
        }
    }
}

/// Why a probe handshake did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The server answered the offer with a TLS alert: it does not take it.
    /// Not so for an alert after its ServerHello, since it had taken the offer
    /// and wanted something else, such as a client certificate, or for
    /// one of [`NO_ANSWER`].
    Refused,
    /// Anything else: no connection, a timeout, a connection closed without
    /// an alert, or an offer this OpenSSL could not make. Says nothing about
    /// the server.
    Inconclusive,
}

/// OpenSSL's library code for the SSL routines (`ERR_LIB_SSL`), which
/// `openssl-sys` does not export.
const ERR_LIB_SSL: std::ffi::c_int = 20;

/// The alerts that are no answer about the offer: close_notify, which only
/// ends the connection, and internal_error, with which a server says that
/// something went wrong on its side. Any other is: servers do not agree on the
/// alert for an offer they cannot take (handshake_failure for most, but
/// unexpected_message or illegal_parameter in Java for a group).
const NO_ANSWER: [u8; 2] = [0, 80];

/// Whether the handshake error is an alert from the server that rejects the
/// offer: OpenSSL reports a received alert as an SSL-library reason of
/// `SSL_AD_REASON_OFFSET` plus the alert number (`sslv3 alert handshake
/// failure` is 1040).
fn received_rejection<S>(error: &HandshakeError<S>) -> bool {
    let HandshakeError::Failure(mid) = error else {
        return false;
    };
    let alerts = openssl_sys::SSL_AD_REASON_OFFSET..openssl_sys::SSL_AD_REASON_OFFSET + 256;
    mid.error().ssl_error().is_some_and(|stack| {
        stack.errors().iter().any(|e| {
            let reason = e.reason_code();
            e.library_code() == ERR_LIB_SSL
                && alerts.contains(&reason)
                && !NO_ANSWER
                    .map(|a| alerts.start + i32::from(a))
                    .contains(&reason)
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
    /// [`QUICK`], or half the probe timeout if that is shorter, since a probe
    /// that ran into its timeout is never quick.
    fn quick(&self) -> Duration {
        QUICK.min(self.timeout / 2)
    }

    /// Whether the scan has used up its time.
    fn out_of_time(&self) -> bool {
        Instant::now() >= self.deadline
    }
}

/// The suite the server chose in a handshake that then failed: OpenSSL keeps
/// it as pending from the ServerHello until the handshake is over.
#[cfg(ossl300)]
fn pending_suite<S>(error: &HandshakeError<S>) -> Option<Suite> {
    use foreign_types::ForeignTypeRef;

    // Not declared by `openssl-sys`.
    extern "C" {
        fn SSL_get_pending_cipher(ssl: *const openssl_sys::SSL) -> *const openssl_sys::SSL_CIPHER;
    }

    let HandshakeError::Failure(mid) = error else {
        return None;
    };
    // SAFETY: the handle is live for the duration of the borrow.
    let cipher = unsafe { SSL_get_pending_cipher(mid.ssl().as_ptr()) };
    // SAFETY: checked non-NULL; it points into OpenSSL's static cipher table.
    (!cipher.is_null()).then(|| Suite::new(unsafe { SslCipherRef::from_ptr(cipher.cast_mut()) }))
}

/// Not read before OpenSSL 3.0.
#[cfg(not(ossl300))]
fn pending_suite<S>(_error: &HandshakeError<S>) -> Option<Suite> {
    None
}

/// Attempts a single handshake restricted to one protocol version, offering
/// what `offer` names, and returns what was negotiated or how far it got.
fn handshake(target: &Target, version: SslVersion, offer: Offer) -> Result<Accepted, Unfinished> {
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
            let suite = pending_suite(&e);
            let failure = if suite.is_none() && received_rejection(&e) {
                Failure::Refused
            } else {
                Inconclusive
            };
            Unfinished { failure, suite }
        })?;
    let ssl = stream.ssl();
    let suite = Suite::new(ssl.current_cipher().ok_or(Inconclusive)?);
    let key_exchange = kex::negotiated(ssl, ssl.version_str(), &suite.name, offer.check_dh_prime);
    Ok(Accepted {
        suite,
        key_exchange,
    })
}

/// [`handshake`] for a caller that needs it finished: what was negotiated, or
/// why it failed. Only a TLS alert from the server, before it took the offer,
/// is a [`Failure::Refused`].
fn handshake_outcome(
    target: &Target,
    version: SslVersion,
    offer: Offer,
) -> Result<Accepted, Failure> {
    handshake(target, version, offer).map_err(|unfinished| unfinished.failure)
}

/// The suite a server took from an offer.
#[derive(Debug, PartialEq, Eq)]
struct Taken {
    suite: Suite,
    /// Whether the handshake finished.
    finished: bool,
}

/// [`handshake`] for a caller that only asks which suite the server takes:
/// its ServerHello says so, whether or not the handshake then finishes. It
/// does not when the server wants a client certificate, or when it sends
/// something this OpenSSL refuses, such as a DH group that is too small.
fn taken_suite(target: &Target, version: SslVersion, offer: Offer) -> Result<Taken, Failure> {
    match handshake(target, version, offer) {
        Ok(accepted) => Ok(Taken {
            suite: accepted.suite,
            finished: true,
        }),
        Err(Unfinished {
            suite: Some(suite), ..
        }) => Ok(Taken {
            suite,
            finished: false,
        }),
        Err(unfinished) => Err(unfinished.failure),
    }
}

/// Runs `probe` once more when it was inconclusive: one dropped packet or
/// reset must not end a listing early.
fn with_retry<T>(mut probe: impl FnMut() -> Result<T, Failure>) -> Result<T, Failure> {
    match probe() {
        Err(Failure::Inconclusive) => probe(),
        outcome => outcome,
    }
}

/// What [`enumerate_groups`] or [`eliminate`] found.
#[derive(Debug, PartialEq)]
struct Enumeration<T = KeyExchange> {
    /// The key exchanges or suites found, in candidate order.
    found: Vec<T>,
    /// Whether the listing ended on a definite answer: every candidate
    /// accepted, or the server refusing the rest with a TLS alert. `false`
    /// when a probe stayed inconclusive after a retry, or the server answered
    /// with a group that ends the elimination (unnamed, not on offer, or
    /// already found), so groups may be missing.
    complete: bool,
}

impl<T: PartialEq> Enumeration<T> {
    /// Both listings as one, in the order of `candidates`.
    fn and(mut self, other: Self, candidates: &[T]) -> Self {
        self.found.extend(other.found);
        self.found
            .sort_by_key(|f| candidates.iter().position(|c| c == f));
        self.complete &= other.complete;
        self
    }
}

/// Finds which of `candidates` a server accepts, by elimination: `probe`
/// offers the remaining ones and returns the one the server picked, they are
/// offered again without it, and so on until a probe fails. That costs one
/// handshake per accepted candidate plus one, rather than one per candidate,
/// so an inconclusive probe can be retried once at little cost.
///
/// The listing is [`Enumeration::complete`] when it ran out of candidates or
/// ended on a refusal; a probe still inconclusive after its retry, or a pick
/// that was not on offer, ends it incomplete. The result follows the order
/// of `candidates`.
fn eliminate<T: Copy + PartialEq>(
    candidates: &[T],
    mut probe: impl FnMut(&[T]) -> Result<T, Failure>,
) -> Enumeration<T> {
    let mut remaining = candidates.to_vec();
    let mut found = Vec::new();
    let complete = loop {
        if remaining.is_empty() {
            break true;
        }
        match with_retry(|| probe(&remaining)) {
            Ok(pick) => match remaining.iter().position(|c| *c == pick) {
                Some(i) => found.push(remaining.remove(i)),
                None => break false,
            },
            Err(Failure::Refused) => break true,
            Err(Failure::Inconclusive) => break false,
        }
    };
    found.sort_by_key(|f| candidates.iter().position(|c| c == f));
    Enumeration { found, complete }
}

/// How a suite exchanges keys, by its OpenSSL name.
fn key_exchange_family(name: &str) -> &str {
    let name = name
        .trim_start_matches("EXP-")
        .trim_start_matches("EXP1024-");
    ["ECDHE-", "ECDH-", "DHE-", "DH-", "AECDH-", "ADH-"]
        .into_iter()
        .find(|family| name.starts_with(family))
        .unwrap_or("RSA")
}

/// How soon a probe without an answer must have failed for more to be sent
/// ([`Target::quick`]): a server that closes the connection does so at once,
/// while each offer to one that stays silent costs the whole probe timeout.
const QUICK: Duration = Duration::from_secs(2);

/// What the probes at a version so far say about reaching the server.
#[derive(Debug, Default)]
struct Contact {
    /// Whether it answered any: it took the offer, or refused it.
    answered: Cell<bool>,
    /// Whether it took any offer.
    took: Cell<bool>,
    /// Whether the last one got no answer, and took its time over it
    /// ([`Target::quick`]).
    stalled: Cell<bool>,
}

impl Contact {
    /// Runs a probe and notes how it went.
    fn note<T>(
        &self,
        quick: Duration,
        probe: impl FnOnce() -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let start = Instant::now();
        let outcome = probe();
        let silent = matches!(outcome, Err(Failure::Inconclusive));
        self.stalled.set(silent && start.elapsed() >= quick);
        self.answered.set(self.answered.get() || !silent);
        self.took.set(self.took.get() || outcome.is_ok());
        outcome
    }
}

/// [`eliminate`] for suites, which `name` names. When it ends because a probe
/// got no answer, from a server that has answered before, what is left is
/// offered again by key exchange, so that a server closing the connection
/// over one, such as a broken DHE setup, does not hide the suites of the
/// others. Not when the probe stalled, since each further one could too.
///
/// A server that sends an alert instead looks like one that refuses all that
/// is left, which is how every listing ends. So once it has taken something,
/// what is left of each common key exchange is offered on its own then too.
/// The static and anonymous ones are not, to save connections.
fn eliminate_suites<T: Copy + PartialEq>(
    candidates: &[T],
    name: impl Fn(&T) -> &'static str,
    contact: &Contact,
    quick: Duration,
    mut probe: impl FnMut(&[T]) -> Result<T, Failure>,
) -> Enumeration<T> {
    let mut probe = |offer: &[T]| contact.note(quick, || probe(offer));
    let mut listing = eliminate(candidates, &mut probe);
    let mut families: Vec<(&str, Vec<T>)> = Vec::new();
    for candidate in candidates.iter().filter(|c| !listing.found.contains(c)) {
        let family = key_exchange_family(name(candidate));
        match families.iter_mut().find(|(f, _)| *f == family) {
            Some((_, suites)) => suites.push(*candidate),
            None => families.push((family, vec![*candidate])),
        }
    }
    if families.len() < 2 || !contact.answered.get() {
        return listing;
    }
    if listing.complete {
        if !contact.took.get() {
            return listing;
        }
        families.retain(|(family, _)| ["ECDHE-", "DHE-", "RSA"].contains(family));
    }
    listing.complete = true;
    for (_, suites) in families {
        if contact.stalled.get() {
            listing.complete = false;
            break;
        }
        listing = listing.and(eliminate(&suites, &mut probe), candidates);
    }
    listing
}

/// Whether a suite needs an ECDSA certificate, by its OpenSSL name.
fn needs_ecdsa_certificate(name: &str) -> bool {
    name.contains("ECDSA")
}

/// The suites of [`LEGACY_CIPHERS`] (or, at TLS 1.3, [`TLS13_CIPHERS`]) a
/// server accepts at `version`, offered through OpenSSL with `groups`, and
/// whether any handshake finished. Suites it cannot offer at that version are
/// left out.
///
/// Those that need an ECDSA certificate are offered apart from the rest: a
/// server with an RSA certificate too may choose its certificate first, by
/// whether any ECDSA suite is on offer (HAProxy does), and then refuse an
/// offer holding suites it takes with the other one.
fn scan_ciphers(
    target: &Target,
    version: SslVersion,
    groups: Option<&str>,
    contact: &Contact,
) -> (Enumeration<&'static str>, bool) {
    let tls13 = version == SslVersion::TLS1_3;
    fn offering<'a>(tls13: bool, list: &'a str, groups: Option<&'a str>) -> Offer<'a> {
        let (ciphersuites, cipher_list) = if tls13 {
            (Some(list), None)
        } else {
            (None, Some(list))
        };
        Offer {
            cipher_list,
            ciphersuites,
            groups,
            check_dh_prime: false,
        }
    }
    let candidates: Vec<&'static str> = if tls13 { TLS13_CIPHERS } else { LEGACY_CIPHERS }
        .iter()
        .copied()
        .filter(|suite| can_offer(version, offering(tls13, suite, groups)))
        .collect();
    let (ecdsa, other): (Vec<_>, Vec<_>) = candidates
        .iter()
        .partition(|suite| needs_ecdsa_certificate(suite));
    let mut finished = false;
    let mut probe = |remaining: &[&'static str]| {
        let list = remaining.join(":");
        let taken = taken_suite(target, version, offering(tls13, &list, groups))?;
        finished |= taken.finished;
        // A name that is not a candidate ends the listing.
        Ok(remaining
            .iter()
            .copied()
            .find(|suite| *suite == taken.suite.name)
            .unwrap_or(""))
    };
    let name = |suite: &&'static str| *suite;
    let quick = target.quick();
    let listing = eliminate_suites(&other, name, contact, quick, &mut probe).and(
        eliminate_suites(&ecdsa, name, contact, quick, &mut probe),
        &candidates,
    );
    (listing, finished)
}

/// The protocol version number a ClientHello built by hand carries for
/// `version`; `None` for TLS 1.3, which has no weak suites.
fn wire_version(version: SslVersion) -> Option<u16> {
    [
        (SslVersion::SSL3, 0x0300),
        (SslVersion::TLS1, 0x0301),
        (SslVersion::TLS1_1, 0x0302),
        (SslVersion::TLS1_2, 0x0303),
    ]
    .into_iter()
    .find_map(|(v, wire)| (v == version).then_some(wire))
}

/// The suites offered by hand of `wanted` ([`tier`]) a server accepts at
/// `version`, those that need an ECDSA certificate apart from the rest (see
/// [`scan_ciphers`]), and before it if `ecdsa_first`. When an offer stalls
/// the other half is not made, because against a server that is silent about
/// what it does not take, or no longer answers, each costs twice the probe
/// timeout.
fn scan_by_hand(
    target: &Target,
    version: u16,
    wanted: usize,
    ecdsa_first: bool,
    contact: &Contact,
) -> Enumeration<(u16, &'static str)> {
    let candidates = suites_by_hand();
    let (first, second): (Vec<_>, Vec<_>) = candidates
        .iter()
        .filter(|(_, name)| tier(name) == wanted)
        .partition(|(_, name)| needs_ecdsa_certificate(name) == ecdsa_first);
    let list = |suites: &[(u16, &'static str)]| {
        let name = |&(_, name): &(u16, &'static str)| name;
        eliminate_suites(suites, name, contact, target.quick(), |remaining| {
            let numbers: Vec<u16> = remaining.iter().map(|&(suite, _)| suite).collect();
            let pick = hello_outcome(target, version, &numbers)?;
            Ok(remaining
                .iter()
                .copied()
                .find(|&(suite, _)| suite == pick)
                .unwrap_or((pick, "")))
        })
    };
    let mut listing = list(&first);
    if contact.stalled.get() {
        listing.complete &= second.is_empty();
        return listing;
    }
    listing.and(list(&second), &candidates)
}

/// Whether a server that refused every suite offered by hand refused the suites:
/// `control`, one it took through OpenSSL at this version, is offered in a
/// ClientHello built the same way. When it refuses that too, it refused the
/// ClientHello for something else than its suites.
fn refusal_holds(target: &Target, version: u16, control: u16) -> bool {
    with_retry(|| hello_outcome(target, version, &[control])) == Ok(control)
}

/// Offers `suites` at `version` in a ClientHello built by hand and returns
/// the one the server picked, or why it did not ([`Failure`]).
fn hello_outcome(target: &Target, version: u16, suites: &[u16]) -> Result<u16, Failure> {
    use Failure::Inconclusive;
    let now = Instant::now();
    let deadline = target.deadline.min(now + target.timeout);
    let remaining = deadline.saturating_duration_since(now);
    let tcp = TcpStream::connect_timeout(&target.addr, remaining).map_err(|_| Inconclusive)?;
    let mut stream = DeadlineStream::new(tcp, deadline);
    stream
        .write_all(&hello::client_hello(version, suites, target.host))
        .map_err(|_| Inconclusive)?;
    match hello::read_answer(&mut stream, version) {
        Answer::Chose(suite) => Ok(suite),
        Answer::Refused(alert) if !NO_ANSWER.contains(&alert) => Err(Failure::Refused),
        Answer::Refused(_) | Answer::Other => Err(Inconclusive),
    }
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
                check_dh_prime: method == KexMethod::Dhe,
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
    // nothing the second one alone says whether it is complete. NULL and
    // anonymous suites are left to the scan by hand, which offers them last.
    let mut listing = groups(Some("kECDHE+aRSA:!eNULL"), false);
    if listing.found.is_empty() {
        listing = groups(Some("kECDHE:!aNULL:!eNULL"), true);
    }
    for (suites, method) in [
        ("kDHE:!aNULL:!eNULL", KexMethod::Dhe),
        ("kRSA:!eNULL", KexMethod::Rsa),
    ] {
        match only(suites, method) {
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
/// The timeout is capped at 10 seconds: a scan issues on the order of a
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
    } else {
        let partial: Vec<&str> = scan
            .protocols
            .iter()
            .filter(|p| p.supported && !p.ciphers_complete)
            .map(|p| p.version.label())
            .collect();
        if !partial.is_empty() {
            warn!(
                "Scan of {host}:{port}: some cipher suite probes at {} got no answer: \
                 the suites listed are accepted, others may be too",
                partial.join(", ")
            );
        }
    }
    Ok(scan)
}

/// What the scan has learned about one protocol version.
struct VersionScan {
    ssl_version: SslVersion,
    version: ProtoVersion,
    tested: bool,
    /// The suite taken from the first offer, a broad one, or why none was.
    first: Result<Taken, Failure>,
    /// The groups the probes offer, if not OpenSSL's default ones.
    groups: Option<String>,
    /// The suites accepted through OpenSSL, once listed.
    strong: Option<Enumeration<&'static str>>,
    /// The suites accepted when offered by hand, of the tiers so far.
    by_hand: Enumeration<(u16, &'static str)>,
    key_exchanges: Option<Enumeration>,
    contact: Contact,
    /// Whether an offer by hand stalled, so that no other is made.
    stalled: bool,
    /// Whether the scan ran out of time before it was done here.
    cut: bool,
}

impl VersionScan {
    /// Offers the version broadly and, if the server takes it, lists its
    /// suites and key exchanges.
    fn start(target: &Target, ssl_version: SslVersion, version: ProtoVersion) -> Self {
        // A version this build cannot offer is untested, not unsupported, and
        // costs no connection. Neither does one the scan has no time left for.
        let tested = !target.out_of_time() && can_offer(ssl_version, Offer::default());
        // Every curve, or a server that has only another one than OpenSSL
        // offers by default reads as refusing the ECDHE suites. If OpenSSL
        // does not take the list (no `?` before 3.3), its default will do.
        let curves = || {
            Some(optional_groups(TLS12_CURVES)).filter(|curves| {
                let offer = Offer {
                    groups: Some(curves),
                    ..Offer::default()
                };
                can_offer(ssl_version, offer)
            })
        };
        let groups = (tested && ssl_version != SslVersion::TLS1_3)
            .then(curves)
            .flatten();
        let mut scan = VersionScan {
            ssl_version,
            version,
            tested,
            first: Err(Failure::Inconclusive),
            groups,
            strong: None,
            by_hand: Enumeration {
                found: Vec::new(),
                complete: true,
            },
            key_exchanges: None,
            contact: Contact::default(),
            stalled: false,
            cut: false,
        };
        if tested {
            scan.offer(target);
            scan.list(target);
        }
        scan
    }

    fn supported(&self) -> bool {
        self.first.is_ok() || !self.by_hand.found.is_empty()
    }

    /// Whether the version is accepted at all, with a default cipher
    /// selection.
    fn offer(&mut self, target: &Target) {
        // Below TLS 1.3, OpenSSL's default suites and then the DSS ones they
        // leave out, as the inspecting handshake's retry offers them, or a
        // server with only a DSA certificate reads as supporting no version
        // (#306).
        let cipher_list = (self.ssl_version != SslVersion::TLS1_3)
            .then_some(crate::LEGACY_CIPHER_LIST)
            .filter(|list| {
                let offer = Offer {
                    cipher_list: Some(list),
                    ..Offer::default()
                };
                can_offer(self.ssl_version, offer)
            });
        let taken = |groups: Option<&str>| {
            let offer = Offer {
                cipher_list,
                groups,
                ..Offer::default()
            };
            self.contact.note(target.quick(), || {
                taken_suite(target, self.ssl_version, offer)
            })
        };
        self.first = taken(self.groups.as_deref());
        // At TLS 1.3, a server can take only groups outside OpenSSL's default
        // offer (SecP384r1MLKEM1024, a pure ML-KEM group, a brainpool curve):
        // retry with every candidate group, as the inspecting handshake does,
        // or a post-quantum server reads as lacking TLS 1.3. Later probes then
        // offer the groups that worked.
        if self.first.is_err() && self.ssl_version == SslVersion::TLS1_3 {
            let all = optional_groups(TLS13_GROUPS);
            self.first = taken(Some(&all));
            self.groups = self.first.is_ok().then_some(all);
        }
        self.cut |= target.out_of_time();
    }

    /// Lists the suites and key exchanges, unless done already, once the
    /// server is known to take the version.
    fn list(&mut self, target: &Target) {
        if !self.supported() || self.strong.is_some() {
            return;
        }
        let groups = self.groups.as_deref();
        let (strong, finished) = scan_ciphers(target, self.ssl_version, groups, &self.contact);
        self.strong = Some(strong);
        // Once a handshake through OpenSSL finished, it can list them.
        if finished || self.first.as_ref().is_ok_and(|taken| taken.finished) {
            self.key_exchanges = scan_key_exchanges(target, self.ssl_version);
        }
    }

    /// Offers the suites of `tier` by hand, below TLS 1.3. A server that takes
    /// nothing else at a version supports it all the same. `blocked` is set
    /// when an offer of a later tier stalls at any version: something may have
    /// shut the scan out over it, and then no other gets an answer.
    fn offer_by_hand(&mut self, target: &Target, tier: usize, blocked: &mut bool) {
        let Some(wire) = wire_version(self.ssl_version).filter(|_| self.tested) else {
            return;
        };
        if self.stalled || *blocked {
            self.by_hand.complete = false;
            return;
        }
        let ecdsa_only = self.strong.as_ref().is_some_and(|strong| {
            !strong.found.is_empty() && strong.found.iter().all(|s| needs_ecdsa_certificate(s))
        });
        let listing = scan_by_hand(target, wire, tier, ecdsa_only, &self.contact);
        self.stalled = self.contact.stalled.get();
        *blocked = tier > 0 && self.stalled;
        self.by_hand.complete &= listing.complete;
        self.by_hand.found.extend(listing.found);
        // The server is there after all, so ask again.
        if self.first == Err(Failure::Inconclusive) && self.contact.answered.get() {
            self.offer(target);
        }
        let control = self.first.as_ref().ok().and_then(|t| t.suite.number);
        if let (0, true, true, Some(control)) = (
            tier,
            self.by_hand.complete,
            self.by_hand.found.is_empty(),
            control,
        ) {
            self.by_hand.complete = refusal_holds(target, wire, control);
        }
        self.list(target);
        self.cut |= target.out_of_time();
    }

    /// Adds what the suites taken by hand say about the key exchanges listed
    /// through OpenSSL, which cannot offer those suites: RSA is accepted if
    /// one of them uses it. Of another key exchange that is not listed they do
    /// not tell the group, so the listing is not complete.
    fn add_key_exchanges_by_hand(&mut self) {
        let Some(listing) = &mut self.key_exchanges else {
            return;
        };
        for (_, name) in &self.by_hand.found {
            let method = match key_exchange_family(name) {
                // EXPORT suites use keys of their own, of 512 or 1024 bits.
                _ if name.starts_with("EXP") => None,
                "RSA" => Some(KexMethod::Rsa),
                "ECDHE-" | "AECDH-" => Some(KexMethod::Ecdhe),
                "DHE-" | "ADH-" => Some(KexMethod::Dhe),
                _ => None,
            };
            if listing.found.iter().any(|kex| Some(kex.method) == method) {
                continue;
            }
            if method == Some(KexMethod::Rsa) {
                listing.found.push(KeyExchange {
                    method: KexMethod::Rsa,
                    group: None,
                    bits: None,
                    dh_prime: None,
                });
            } else {
                listing.complete = false;
            }
        }
    }

    fn finish(mut self) -> ProtocolSupport {
        self.add_key_exchanges_by_hand();
        let supported = self.supported();
        let mut ciphers: Vec<String> = Vec::new();
        let mut ciphers_complete = false;
        if let Some(strong) = &self.strong {
            ciphers_complete = strong.complete && self.by_hand.complete;
            ciphers.extend(strong.found.iter().map(|suite| suite.to_string()));
        }
        ciphers.extend(self.by_hand.found.iter().map(|(_, name)| name.to_string()));
        // The first offer may have found one that is in neither list. If it is
        // refused now, so may others be that the server takes, as when two
        // servers set up differently share the address.
        if let Ok(taken) = self.first {
            if !ciphers.contains(&taken.suite.name) {
                ciphers.push(taken.suite.name);
                ciphers_complete = false;
            }
        }
        let key_exchanges_complete = self.key_exchanges.as_ref().is_some_and(|l| l.complete);
        ProtocolSupport {
            version: self.version,
            // Time ran out during its probes, so their failure proves nothing.
            tested: self.tested && (supported || !self.cut),
            supported,
            ciphers,
            ciphers_complete,
            key_exchanges: self.key_exchanges.map(|l| l.found),
            key_exchanges_complete,
        }
    }
}

/// The scan itself: every version through OpenSSL first, then the suites
/// offered by hand, tier by tier ([`tier`]) over the versions, so that
/// whatever they set off cannot spoil what comes before.
fn scan_target(target: &Target) -> TlsScan {
    let mut versions: Vec<VersionScan> = VERSIONS
        .iter()
        .map(|&(ssl_version, version)| VersionScan::start(target, ssl_version, version))
        .collect();
    let mut blocked = false;
    for tier in 0..TIERS {
        for version in &mut versions {
            version.offer_by_hand(target, tier, &mut blocked);
        }
    }
    TlsScan {
        protocols: versions.into_iter().map(VersionScan::finish).collect(),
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
            dh_prime: None,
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
                dh_prime: None,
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
            ciphers_complete: true,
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

    /// A fake server taking only `accepted` (by preference) at TLS 1.2,
    /// refusing everything else with an alert, as a server whose OpenSSL
    /// still has RC4 and 3DES would.
    fn spawn_weak_server(accepted: &'static [u16]) -> u16 {
        use crate::hello::tests::{alert_record, server_hello_record, spawn_fake_server, Reply};
        spawn_fake_server(move |offered| {
            if offered.tls13() || offered.version != 0x0303 {
                return Reply::Send(alert_record(2, 70)); // protocol_version
            }
            match accepted.iter().find(|s| offered.suites.contains(s)) {
                Some(&suite) => Reply::Send(server_hello_record(0x0303, suite)),
                None => Reply::Send(alert_record(2, 40)), // handshake_failure
            }
        })
    }

    /// Suites the linked OpenSSL cannot offer, such as 3DES and RC4, are
    /// still asked for (#268): before, the scan never offered them, so a
    /// server taking them read as clean, here as not even speaking TLS 1.2.
    #[test]
    fn test_scan_finds_suites_this_openssl_cannot_offer() {
        let port = spawn_weak_server(&[0x0005, 0x000a]);
        let scan = scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_secs(5)).unwrap();
        let version = |v| scan.protocols.iter().find(|p| p.version == v).unwrap();
        let tls12 = version(ProtoVersion::Tls1_2);
        assert!(tls12.tested && tls12.supported, "{tls12:?}");
        assert_eq!(tls12.ciphers, ["DES-CBC3-SHA", "RC4-SHA"]);
        assert!(tls12.ciphers_complete);
        // What the library could not finish a handshake with is no key
        // exchange listing.
        assert_eq!(tls12.key_exchanges, None);
        for older in [ProtoVersion::Tls1_0, ProtoVersion::Tls1_1] {
            let proto = version(older);
            assert!(proto.tested && !proto.supported, "{proto:?}");
        }
    }

    /// NULL and anonymous suites, which OpenSSL can offer, are asked for too.
    #[test]
    #[cfg(ossl350)]
    fn test_scan_lists_null_and_anonymous_suites() {
        let port = spawn(|a| {
            a.set_security_level(0);
            a.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256:NULL-SHA:ADH-AES128-SHA")
                .unwrap();
        });
        let tls12 = scanned_protocol(port, ProtoVersion::Tls1_2);
        for suite in ["ECDHE-RSA-AES128-GCM-SHA256", "NULL-SHA", "ADH-AES128-SHA"] {
            assert!(
                tls12.ciphers.iter().any(|c| c == suite),
                "{suite}: {tls12:?}"
            );
        }
        assert!(tls12.ciphers_complete);
    }

    /// A probe that gets no answer, even when tried again, leaves the list
    /// incomplete rather than reading as a refusal (#268).
    #[test]
    fn test_an_unanswered_probe_leaves_the_cipher_list_incomplete() {
        use crate::hello::tests::{server_hello_record, spawn_fake_server, Reply};
        let port = spawn_fake_server(|offered| {
            if !offered.tls13() && offered.version == 0x0303 && offered.suites.contains(&0x000a) {
                Reply::Send(server_hello_record(0x0303, 0x000a))
            } else {
                Reply::Close
            }
        });
        let scan = scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_secs(5)).unwrap();
        let tls12 = &scan.protocols[3];
        assert_eq!(tls12.version, ProtoVersion::Tls1_2);
        assert!(tls12.supported, "{tls12:?}");
        assert_eq!(tls12.ciphers, ["DES-CBC3-SHA"]);
        assert!(!tls12.ciphers_complete);
    }

    /// A target on the loopback `port`, with time for each probe.
    fn loopback_target(port: u16) -> Target<'static> {
        Target {
            host: "localhost",
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            timeout: Duration::from_secs(5),
            deadline: Instant::now() + Duration::from_secs(60),
        }
    }

    /// When a server refuses every weak suite, the suite it took through
    /// OpenSSL is offered in a ClientHello built the same way: if it refuses
    /// that too, it refused the ClientHello rather than its suites.
    #[test]
    fn test_a_refused_hand_built_hello_proves_nothing() {
        use crate::hello::tests::{alert_record, server_hello_record, spawn_fake_server, Reply};
        let picky = spawn_fake_server(|_| Reply::Send(alert_record(2, 40)));
        let fair = spawn_fake_server(|offered| match offered.suites.contains(&0xc02f) {
            true => Reply::Send(server_hello_record(0x0303, 0xc02f)),
            false => Reply::Send(alert_record(2, 40)),
        });
        for port in [picky, fair] {
            let listing = scan_by_hand(
                &loopback_target(port),
                0x0303,
                0,
                false,
                &Contact::default(),
            );
            assert!(listing.found.is_empty() && listing.complete, "{listing:?}");
        }
        assert!(!refusal_holds(&loopback_target(picky), 0x0303, 0xc02f));
        assert!(refusal_holds(&loopback_target(fair), 0x0303, 0xc02f));
    }

    /// A server with an ECDSA and an RSA certificate may choose between them
    /// by whether an ECDSA suite is on offer, as HAProxy does, and refuse an
    /// offer holding suites it takes with the other one. Both are still found.
    #[test]
    #[cfg(ossl350)]
    fn test_scan_lists_the_suites_of_both_certificates() {
        // Each side also has a weak suite.
        const ECDSA_KNOWN: [u16; 11] = [
            0xc02b, 0xc02c, 0xcca9, 0xc009, 0xc00a, 0xc023, 0xc024, 0xc006, 0xc007, 0xc008, 0xc001,
        ];
        let (cert, key) = crate::kex::tests::server_identity();
        let (ec_cert, ec_key) = ecdsa_identity();
        let context = |cert: &_, key: &_| {
            let mut context = SslContext::builder(SslMethod::tls_server()).unwrap();
            context.set_security_level(0);
            context.set_certificate(cert).unwrap();
            context.set_private_key(key).unwrap();
            context
                .set_cipher_list(
                    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:\
                     ECDHE-ECDSA-NULL-SHA:NULL-SHA",
                )
                .unwrap();
            context.build()
        };
        let (ecdsa, rsa) = (context(&ec_cert, &ec_key), context(&cert, &key));
        let port = spawn(move |a| {
            a.set_security_level(0);
            a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
            a.set_client_hello_callback(move |ssl, _| {
                let offered = ssl.client_hello_ciphers().unwrap_or_default().to_vec();
                let (offered, _) = offered.as_chunks::<2>();
                let any = offered
                    .iter()
                    .any(|c| ECDSA_KNOWN.contains(&u16::from_be_bytes(*c)));
                ssl.set_ssl_context(if any { &ecdsa } else { &rsa })?;
                Ok(openssl::ssl::ClientHelloResponse::SUCCESS)
            });
        });
        let tls12 = scanned_protocol(port, ProtoVersion::Tls1_2);
        assert_eq!(
            tls12.ciphers,
            [
                "ECDHE-ECDSA-AES128-GCM-SHA256",
                "ECDHE-RSA-AES128-GCM-SHA256",
                "AES128-SHA",
                "NULL-SHA",
                "ECDHE-ECDSA-NULL-SHA",
            ]
        );
        assert!(tls12.ciphers_complete);
    }

    /// A TLS 1.2 server that requires a client certificate ends every
    /// handshake with an alert, after its ServerHello: it still supports the
    /// version and the suites it chose.
    #[test]
    #[cfg(ossl350)]
    fn test_scan_lists_the_suites_of_a_server_wanting_a_client_certificate() {
        let port = spawn(|a| {
            a.set_security_level(0);
            a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
            a.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:NULL-SHA")
                .unwrap();
            a.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        });
        let tls12 = scanned_protocol(port, ProtoVersion::Tls1_2);
        assert!(tls12.tested && tls12.supported, "{tls12:?}");
        assert_eq!(
            tls12.ciphers,
            ["ECDHE-RSA-AES128-GCM-SHA256", "AES128-SHA", "NULL-SHA"]
        );
        assert!(tls12.ciphers_complete);
        // No handshake finished, so there is no key exchange to list.
        assert_eq!(tls12.key_exchanges, None);
    }

    /// A suite the server chooses but this client cannot finish a handshake
    /// with, here because the server says no more, does not hide the others.
    #[test]
    #[cfg(ossl300)]
    fn test_an_unfinished_handshake_does_not_end_the_cipher_list() {
        let port = spawn_weak_server(&[0x009e, 0xc02f, 0x000a, 0x002f]);
        let scan = scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_secs(5)).unwrap();
        let tls12 = &scan.protocols[3];
        assert_eq!(tls12.version, ProtoVersion::Tls1_2);
        assert_eq!(
            tls12.ciphers,
            [
                "ECDHE-RSA-AES128-GCM-SHA256",
                "DHE-RSA-AES128-GCM-SHA256",
                "AES128-SHA",
                "DES-CBC3-SHA",
            ]
        );
        assert!(tls12.ciphers_complete);
        assert_eq!(tls12.key_exchanges, None);
    }

    /// Key exchanges are listed when any handshake at the version finished,
    /// even if the first one did not.
    #[test]
    #[cfg(ossl350)]
    fn test_key_exchanges_are_listed_when_only_the_first_handshake_fails() {
        let port = spawn(|a| {
            a.set_security_level(0);
            a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
            a.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256:NULL-SHA")
                .unwrap();
            let refused = std::sync::atomic::AtomicBool::new(false);
            a.set_client_hello_callback(move |ssl, alert| {
                let tls12 = ssl.client_hello_legacy_version() == Some(SslVersion::TLS1_2);
                if tls12 && !refused.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    *alert = openssl::ssl::SslAlert::HANDSHAKE_FAILURE;
                    return Err(openssl::error::ErrorStack::get());
                }
                Ok(openssl::ssl::ClientHelloResponse::SUCCESS)
            });
        });
        let tls12 = scanned_protocol(port, ProtoVersion::Tls1_2);
        assert_eq!(tls12.ciphers, ["ECDHE-RSA-AES128-GCM-SHA256", "NULL-SHA"]);
        assert!(
            tls12
                .key_exchanges
                .as_ref()
                .is_some_and(|k| k.iter().any(|k| k.method == KexMethod::Ecdhe)),
            "{tls12:?}"
        );
    }

    /// A server picks its certificate by the signature algorithms on offer:
    /// one with only an Ed25519 certificate must not refuse the hand-built
    /// ClientHello for lack of them.
    #[test]
    #[cfg(ossl350)]
    fn test_scan_finds_weak_suites_behind_an_ed25519_certificate() {
        let key = openssl::pkey::PKey::generate_ed25519().unwrap();
        // Ed25519 signs without a digest of its own.
        let cert = crate::kex::tests::self_signed(&key, openssl::hash::MessageDigest::null());
        let port = spawn(|a| {
            a.set_security_level(0);
            a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
            a.set_certificate(&cert).unwrap();
            a.set_private_key(&key).unwrap();
            a.set_cipher_list("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-NULL-SHA")
                .unwrap();
        });
        let tls12 = scanned_protocol(port, ProtoVersion::Tls1_2);
        assert_eq!(
            tls12.ciphers,
            ["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-NULL-SHA"]
        );
        assert!(tls12.ciphers_complete);
    }

    /// A TLS 1.2 fake server that hands every ClientHello to `answer`, which
    /// returns the suite to choose, an alert to send, or nothing to close.
    #[cfg(ossl300)]
    fn spawn_tls12_server(
        answer: impl Fn(&[u16]) -> Option<Result<u16, u8>> + Send + Sync + 'static,
    ) -> u16 {
        use crate::hello::tests::{alert_record, server_hello_record, spawn_fake_server, Reply};
        spawn_fake_server(move |offered| {
            if offered.tls13() || offered.version != 0x0303 {
                return Reply::Send(alert_record(2, 70));
            }
            match answer(&offered.suites) {
                Some(Ok(suite)) => Reply::Send(server_hello_record(0x0303, suite)),
                Some(Err(alert)) => Reply::Send(alert_record(2, alert)),
                None => Reply::Close,
            }
        })
    }

    /// The TLS 1.2 entry of a scan of the loopback `port`.
    #[cfg(ossl300)]
    fn scanned_tls12(port: u16) -> ProtocolSupport {
        let scan = scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_secs(5)).unwrap();
        let tls12 = scan.protocols.into_iter().nth(3).unwrap();
        assert_eq!(tls12.version, ProtoVersion::Tls1_2);
        tls12
    }

    /// The suite the first offer took is listed even when no later offer
    /// finds it, as when two servers share the address, and then the list is
    /// not complete, whatever else was found.
    #[test]
    #[cfg(ossl300)]
    fn test_the_first_suite_taken_is_listed() {
        for others in [&[][..], &["AES128-SHA", "DES-CBC3-SHA"]] {
            let first = std::sync::atomic::AtomicBool::new(true);
            let port = spawn_tls12_server(move |offered| {
                if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
                    return Some(Ok(0xc028));
                }
                let accepted = [0x002f, 0x000a].into_iter().take(others.len());
                Some(accepted.into_iter().find(|s| offered.contains(s)).ok_or(40))
            });
            let tls12 = scanned_tls12(port);
            assert_eq!(
                tls12.ciphers,
                [others, &["ECDHE-RSA-AES256-SHA384"]].concat()
            );
            assert!(!tls12.ciphers_complete, "{others:?}");
        }
    }

    /// An alert that says something went wrong, or that only ends the
    /// connection, is no refusal: the offer is made again.
    #[test]
    #[cfg(ossl300)]
    fn test_an_alert_that_is_no_answer_is_not_a_refusal() {
        use std::sync::atomic::{AtomicBool, Ordering};
        for alert in NO_ANSWER {
            // Once through OpenSSL and once by hand, after one suite each. All
            // use ECDHE: RSA suites are offered again after a refusal.
            let failed = [AtomicBool::new(false), AtomicBool::new(false)];
            let port = spawn_tls12_server(move |offered| {
                let strong = offered.contains(&0xc030) && !offered.contains(&0xc02f);
                let by_hand = offered.contains(&0xc011) && !offered.contains(&0xc012);
                for (now, failed) in [strong, by_hand].into_iter().zip(&failed) {
                    if now && !failed.swap(true, Ordering::Relaxed) {
                        return Some(Err(alert));
                    }
                }
                let accepted = [0xc02f, 0xc030, 0xc012, 0xc011];
                Some(accepted.into_iter().find(|s| offered.contains(s)).ok_or(40))
            });
            let tls12 = scanned_tls12(port);
            let all = [
                "ECDHE-RSA-AES128-GCM-SHA256",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "ECDHE-RSA-DES-CBC3-SHA",
                "ECDHE-RSA-RC4-SHA",
            ];
            assert_eq!(tls12.ciphers, all, "{alert}");
            assert!(tls12.ciphers_complete, "{alert}");
        }
    }

    /// A server that closes the connection or sends an alert whenever it
    /// would use one key exchange, DHE or ECDHE, still has the suites it
    /// ranks after those listed.
    #[test]
    #[cfg(ossl300)]
    fn test_a_broken_key_exchange_does_not_hide_the_others() {
        const DHE: &[u16] = &[0x009e, 0x0033, 0x0016];
        const ECDHE: &[u16] = &[0xc030, 0xc013, 0xc012];
        // ECDHE and RSA behind DHE, then DHE and RSA behind ECDHE, each with
        // a suite offered by hand.
        let behind_dhe = [0xc013, 0x002f, 0xc011, 0x000a];
        let behind_ecdhe = [0x0033, 0x002f, 0x0016, 0x000a];
        for (first, broken, behind, names) in [
            (
                0xc02f,
                DHE,
                behind_dhe,
                [
                    "ECDHE-RSA-AES128-GCM-SHA256",
                    "ECDHE-RSA-AES128-SHA",
                    "AES128-SHA",
                    "DES-CBC3-SHA",
                    "ECDHE-RSA-RC4-SHA",
                ],
            ),
            (
                0x009c,
                ECDHE,
                behind_ecdhe,
                [
                    "AES128-GCM-SHA256",
                    "AES128-SHA",
                    "DHE-RSA-AES128-SHA",
                    "DES-CBC3-SHA",
                    "DHE-RSA-DES-CBC3-SHA",
                ],
            ),
        ] {
            for (reply, complete) in [(None, false), (Some(Err(40)), true)] {
                let port = spawn_tls12_server(move |offered| {
                    let ranked = [&[first], broken, &behind].concat();
                    let pick = ranked.into_iter().find(|s| offered.contains(s));
                    match pick {
                        Some(suite) if broken.contains(&suite) => reply,
                        pick => Some(pick.ok_or(40)),
                    }
                });
                let tls12 = scanned_tls12(port);
                assert_eq!(tls12.ciphers, names, "{reply:?}");
                assert_eq!(tls12.ciphers_complete, complete, "{reply:?}");
            }
        }
    }

    /// Something that refuses whoever offers EXPORT suites hides no other
    /// weak suite, and those are only offered once all else is done.
    #[test]
    #[cfg(ossl300)]
    fn test_export_suites_are_offered_apart_and_last() {
        use crate::hello::tests::{alert_record, server_hello_record, spawn_fake_server, Reply};
        let (sender, seen) = std::sync::mpsc::channel();
        let sender = std::sync::Mutex::new(sender);
        let port = spawn_fake_server(move |offered| {
            let tier = offered
                .suites
                .iter()
                .filter_map(|s| suites_by_hand().into_iter().find(|(number, _)| number == s))
                .map(|(_, name)| tier(name))
                .max();
            sender.lock().unwrap().send(tier).unwrap();
            if offered.tls13() || offered.version != 0x0303 || tier == Some(2) {
                return Reply::Send(alert_record(2, 40));
            }
            match [0x002f, 0x000a, 0x0034]
                .into_iter()
                .find(|s| offered.suites.contains(s))
            {
                Some(suite) => Reply::Send(server_hello_record(0x0303, suite)),
                None => Reply::Send(alert_record(2, 40)),
            }
        });
        let tls12 = scanned_tls12(port);
        assert_eq!(
            tls12.ciphers,
            ["AES128-SHA", "DES-CBC3-SHA", "ADH-AES128-SHA"]
        );
        // Through OpenSSL, then RC4 and 3DES, then NULL and anonymous.
        let order: Vec<Option<usize>> = seen.try_iter().collect();
        assert!(order.is_sorted(), "{order:?}");
        assert_eq!(order.last(), Some(&Some(2)));
    }

    /// The same order holds where handshakes finish, so that key exchanges
    /// are listed too.
    #[test]
    #[cfg(ossl350)]
    fn test_no_probe_offers_null_or_anonymous_suites_early() {
        let (sender, seen) = std::sync::mpsc::channel();
        let sender = std::sync::Mutex::new(sender);
        let port = spawn(move |a| {
            a.set_client_hello_callback(move |ssl, _| {
                let offered = ssl.client_hello_ciphers().unwrap_or_default().to_vec();
                let (offered, _) = offered.as_chunks::<2>();
                let latest = suites_by_hand()
                    .iter()
                    .filter(|(number, _)| offered.contains(&number.to_be_bytes()))
                    .map(|(_, name)| tier(name))
                    .max();
                sender.lock().unwrap().send(latest).unwrap();
                Ok(openssl::ssl::ClientHelloResponse::SUCCESS)
            });
        });
        let tls12 = scanned_protocol(port, ProtoVersion::Tls1_2);
        assert!(!tls12.key_exchanges.unwrap().is_empty());
        // Offers without any suite of ours count as the first tier: one is
        // made after it, to check the ClientHello built by hand.
        let order: Vec<usize> = seen.try_iter().map(Option::unwrap_or_default).collect();
        assert!(order.is_sorted(), "{order:?}");
        assert_eq!(order.last(), Some(&2));
    }

    /// Once an offer of the later suites is met with silence, as from a
    /// firewall that shuts the scan out over it, no more are made, and what
    /// was found before stays.
    #[test]
    #[cfg(ossl300)]
    fn test_a_firewall_that_shuts_the_scan_out_costs_little() {
        use crate::hello::tests::{alert_record, server_hello_record, spawn_fake_server, Reply};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let ignored = std::sync::Arc::new(AtomicUsize::new(0));
        let count = ignored.clone();
        let port = spawn_fake_server(move |offered| {
            let suspicious = suites_by_hand()
                .iter()
                .any(|(number, name)| tier(name) > 0 && offered.suites.contains(number));
            if suspicious || count.load(Ordering::Relaxed) > 0 {
                count.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_secs(2));
                return Reply::Close;
            }
            let accepted = [0x002f, 0x000a].into_iter();
            match accepted.into_iter().find(|s| offered.suites.contains(s)) {
                Some(suite) if !offered.tls13() => {
                    Reply::Send(server_hello_record(offered.version, suite))
                }
                _ => Reply::Send(alert_record(2, 40)),
            }
        });
        let scan =
            scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_millis(400)).unwrap();
        for protocol in &scan.protocols[1..4] {
            assert_eq!(protocol.ciphers, ["AES128-SHA", "DES-CBC3-SHA"]);
            assert!(!protocol.ciphers_complete);
        }
        assert_eq!(ignored.load(Ordering::Relaxed), 2);
    }

    /// A server that closes the connection over what it does not take, with
    /// no alert, is still asked for every suite: closing is quick.
    #[test]
    #[cfg(ossl300)]
    fn test_a_server_that_closes_is_asked_for_every_suite() {
        use crate::hello::tests::{server_hello_record, spawn_fake_server, Reply};
        // ECDHE-ECDSA-DES-CBC3-SHA at TLS 1.0, EXP-RC4-MD5 at TLS 1.1.
        let port = spawn_fake_server(|offered| match offered.version {
            0x0301 if offered.suites.contains(&0xc008) => {
                Reply::Send(server_hello_record(0x0301, 0xc008))
            }
            0x0302 if offered.suites.contains(&0x0003) => {
                Reply::Send(server_hello_record(0x0302, 0x0003))
            }
            _ => Reply::Close,
        });
        let scan = scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_secs(5)).unwrap();
        assert_eq!(scan.protocols[1].ciphers, ["ECDHE-ECDSA-DES-CBC3-SHA"]);
        assert_eq!(scan.protocols[2].ciphers, ["EXP-RC4-MD5"]);
        assert!(!scan.protocols[3].supported);
    }

    /// A server that answers one of the offers by hand is there, whatever
    /// became of the others, so the version is tried again.
    #[test]
    #[cfg(ossl300)]
    fn test_one_answer_by_hand_has_the_version_tried_again() {
        let first = std::sync::atomic::AtomicBool::new(true);
        let port = spawn_tls12_server(move |offered| {
            if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
                return None;
            }
            // Offers of ECDSA suites only are never answered.
            let known = |s: &u16| suites_by_hand().iter().any(|(n, _)| n == s);
            let ecdsa_only = offered.contains(&0xc008) && !offered.contains(&0x000a);
            if ecdsa_only && offered.iter().any(known) {
                return None;
            }
            Some(if offered.contains(&0x002f) {
                Ok(0x002f)
            } else {
                Err(40)
            })
        });
        assert_eq!(scanned_tls12(port).ciphers, ["AES128-SHA"]);
    }

    /// Any alert but internal_error is a refusal: Java answers an offer it
    /// cannot take with unexpected_message.
    #[test]
    #[cfg(ossl300)]
    fn test_an_unusual_alert_is_a_refusal() {
        let port = spawn_tls12_server(|offered| {
            Some(if offered.contains(&0x002f) {
                Ok(0x002f)
            } else {
                Err(10)
            })
        });
        let tls12 = scanned_tls12(port);
        assert_eq!(tls12.ciphers, ["AES128-SHA"]);
        assert!(tls12.ciphers_complete);
    }

    /// CAMELLIA suites, which the vendored OpenSSL does not have, are found
    /// and are not weak.
    #[test]
    #[cfg(ossl300)]
    fn test_scan_finds_suites_openssl_was_built_without() {
        let port = spawn_tls12_server(|offered| {
            let accepted = [0x002f, 0x0084, 0x0007];
            Some(accepted.into_iter().find(|s| offered.contains(s)).ok_or(40))
        });
        let tls12 = scanned_tls12(port);
        assert_eq!(
            tls12.ciphers,
            ["AES128-SHA", "CAMELLIA256-SHA", "IDEA-CBC-SHA"]
        );
        assert!(tls12.ciphers_complete);
    }

    /// The key exchanges of suites only taken by hand count: RSA is listed,
    /// and a DHE group nobody has seen leaves the list incomplete.
    #[test]
    #[cfg(ossl350)]
    fn test_suites_taken_by_hand_count_for_the_key_exchanges() {
        for (suites, complete) in [
            ("ECDHE-RSA-AES128-GCM-SHA256:NULL-SHA", true),
            ("ECDHE-RSA-AES128-GCM-SHA256:NULL-SHA:ADH-AES128-SHA", false),
        ] {
            let port = spawn(|a| {
                a.set_security_level(0);
                a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
                a.set_cipher_list(suites).unwrap();
            });
            let tls12 = scanned_protocol(port, ProtoVersion::Tls1_2);
            assert_eq!(tls12.ciphers.join(":"), suites);
            let methods: Vec<KexMethod> = tls12
                .key_exchanges
                .unwrap()
                .iter()
                .map(|kex| kex.method)
                .collect();
            assert_eq!(methods.first(), Some(&KexMethod::Ecdhe), "{suites}");
            assert_eq!(methods.last(), Some(&KexMethod::Rsa), "{suites}");
            assert!(!methods.contains(&KexMethod::Dhe), "{suites}");
            assert_eq!(tls12.key_exchanges_complete, complete, "{suites}");
        }
    }

    /// No offer through OpenSSL has a length at which old servers hang, 256
    /// to 511 bytes, whatever the hostname's.
    #[test]
    fn test_offers_are_padded_past_the_length_old_servers_hang_at() {
        struct Sent(Vec<u8>);
        impl Read for Sent {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::WouldBlock.into())
            }
        }
        impl Write for Sent {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut lengths = Vec::new();
        for suites in [1, 20, LEGACY_CIPHERS.len()] {
            let list = LEGACY_CIPHERS[..suites].join(":");
            let offer = Offer {
                cipher_list: Some(&list),
                ..Offer::default()
            };
            let context = probe_context(SslVersion::TLS1_2, offer).unwrap();
            for hostname in 1..=60 {
                let mut ssl = Ssl::new(&context).unwrap();
                ssl.set_hostname(&"a".repeat(hostname)).unwrap();
                let Err(HandshakeError::WouldBlock(sent)) = ssl.connect(Sent(Vec::new())) else {
                    panic!("no ClientHello was sent");
                };
                let record = &sent.get_ref().0;
                lengths.push(u16::from_be_bytes([record[3], record[4]]));
            }
        }
        assert!(
            !lengths.iter().any(|l| (256..512).contains(l)),
            "{lengths:?}"
        );
        // Both sides of the gap were reached, so something was padded.
        assert!(lengths.iter().any(|l| *l < 256) && lengths.contains(&512));
    }

    /// ECDHE suites, weak or not, are found on a server whose only curve is
    /// not one of the common ones, and so is the version when it has no
    /// others.
    #[test]
    #[cfg(ossl350)]
    fn test_scan_finds_suites_behind_an_uncommon_curve() {
        for suites in [
            "ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:ECDHE-RSA-NULL-SHA",
            "ECDHE-RSA-AES128-GCM-SHA256",
        ] {
            let port = spawn(|a| {
                a.set_security_level(0);
                a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
                a.set_groups_list("brainpoolP256r1").unwrap();
                a.set_cipher_list(suites).unwrap();
            });
            let tls12 = scanned_protocol(port, ProtoVersion::Tls1_2);
            assert_eq!(tls12.ciphers.join(":"), suites);
            assert!(tls12.ciphers_complete);
        }
    }

    /// Every weak suite is listed once and reads as weak, so that finding it
    /// is a finding; none of the others does.
    #[test]
    fn test_weak_suites_are_weak() {
        let by_hand = suites_by_hand();
        for (i, (number, name)) in by_hand.iter().enumerate() {
            let weak = WEAK_SUITES.contains(&(*number, *name));
            assert_eq!(crate::is_weak_cipher(name), weak, "{name}");
            for (other, other_name) in &by_hand[..i] {
                assert!(number != other && name != other_name, "{name}");
            }
        }
        for name in LEGACY_CIPHERS.iter().chain(TLS13_CIPHERS) {
            assert!(!crate::is_weak_cipher(name), "{name}");
            assert!(by_hand.iter().all(|(_, other)| name != other), "{name}");
        }
    }

    /// The ClientHello built by hand is one real servers answer: badssl.com
    /// keeps hosts that take only RC4, 3DES or NULL suites, which no
    /// handshake through this OpenSSL could reach.
    #[test]
    #[ignore] // network: connects to *.badssl.com
    fn test_hand_built_hello_finds_weak_suites_on_badssl() {
        for (host, suite) in [
            ("rc4.badssl.com", "RC4-SHA"),
            ("rc4-md5.badssl.com", "RC4-MD5"),
            ("3des.badssl.com", "DES-CBC3-SHA"),
            ("null.badssl.com", "NULL-SHA"),
        ] {
            let addrs = crate::resolve_addrs(host, 443).unwrap();
            let addr = crate::connect_first_available(&addrs, PROBE_TIMEOUT)
                .unwrap()
                .peer_addr()
                .unwrap();
            let target = Target {
                host,
                addr,
                timeout: PROBE_TIMEOUT,
                deadline: Instant::now() + SCAN_BUDGET,
            };
            let list = || scan_by_hand(&target, 0x0303, tier(suite), false, &Contact::default());
            // badssl.com is slow to accept connections when it gets many.
            let mut listing = list();
            for _ in 0..2 {
                if !listing.complete {
                    listing = list();
                }
            }
            let names: Vec<&str> = listing.found.iter().map(|&(_, name)| name).collect();
            assert!(names.contains(&suite), "{host}: {listing:?}");
            assert!(listing.complete, "{host}: {listing:?}");
        }
    }

    #[test]
    fn test_eliminate_lists_in_candidate_order() {
        // The server prefers c, then a; it refuses b.
        let listing = eliminate(&["a", "b", "c"], |offer| {
            ["c", "a"]
                .into_iter()
                .find(|s| offer.contains(s))
                .ok_or(Failure::Refused)
        });
        assert_eq!(
            listing,
            Enumeration {
                found: vec!["a", "c"],
                complete: true
            }
        );
        // Every candidate taken: complete without a refusal.
        let listing = eliminate(&["a", "b"], |offer| Ok(offer[0]));
        assert_eq!(
            listing,
            Enumeration {
                found: vec!["a", "b"],
                complete: true
            }
        );
    }

    #[test]
    fn test_eliminate_retries_once_and_stops_on_what_it_cannot_tell() {
        // One probe without an answer is tried again.
        let mut calls = 0;
        let listing = eliminate(&["a", "b"], |offer| {
            calls += 1;
            match calls {
                1 => Err(Failure::Inconclusive),
                2 => Ok(offer[0]),
                _ => Err(Failure::Refused),
            }
        });
        assert_eq!(
            listing,
            Enumeration {
                found: vec!["a"],
                complete: true
            }
        );
        // Two are not: what was found holds, the rest is unknown.
        let mut calls = 0;
        let listing = eliminate(&["a", "b"], |offer| {
            calls += 1;
            match calls {
                1 => Ok(offer[0]),
                _ => Err(Failure::Inconclusive),
            }
        });
        assert_eq!(
            listing,
            Enumeration {
                found: vec!["a"],
                complete: false
            }
        );
        assert_eq!(calls, 3);
        // Nor is a pick that was not on offer.
        let listing = eliminate(&["a", "b"], |_| Ok("z"));
        assert_eq!(
            listing,
            Enumeration {
                found: vec![],
                complete: false
            }
        );
    }

    /// A suite a version does not have (GCM before TLS 1.2) is not offered
    /// there, so it neither fails a probe nor leaves the list incomplete.
    #[test]
    #[cfg(ossl350)]
    fn test_scan_leaves_out_suites_a_version_does_not_have() {
        let port = spawn(|a| {
            a.set_security_level(0);
            a.clear_options(
                openssl::ssl::SslOptions::NO_TLSV1 | openssl::ssl::SslOptions::NO_TLSV1_1,
            );
            a.set_min_proto_version(Some(SslVersion::TLS1)).unwrap();
            a.set_cipher_list("ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256")
                .unwrap();
        });
        let scan = scan_tls_with_timeout("127.0.0.1", Some(port), Duration::from_secs(5)).unwrap();
        let tls10 = &scan.protocols[1];
        assert_eq!(tls10.version, ProtoVersion::Tls1_0);
        assert_eq!(tls10.ciphers, ["ECDHE-RSA-AES128-SHA"], "{tls10:?}");
        assert!(tls10.ciphers_complete, "{tls10:?}");
        let tls12 = &scan.protocols[3];
        assert_eq!(
            tls12.ciphers,
            ["ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA"]
        );
        assert!(tls12.ciphers_complete, "{tls12:?}");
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
        let cert = crate::kex::tests::self_signed(&key, openssl::hash::MessageDigest::sha256());
        (cert, key)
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
        // Takes TLS 1.2 only, answers the first four probes (TLS 1.0, 1.1 and
        // 1.2, then one cipher) and stalls every later one.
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
                if n < 4 {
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
        // Refused before time ran out, but not asked for the weak suites.
        for unsure in [tls10, tls11] {
            assert!(!unsure.tested && !unsure.supported, "{unsure:?}");
        }
        assert!(tls12.supported);
        assert!(!tls12.ciphers.is_empty());
        assert!(!tls12.ciphers_complete);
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
            assert!(
                can_offer(version, Offer::default()),
                "{version:?} should be offerable"
            );
        }
    }

    #[test]
    fn test_can_offer_rejects_compiled_out_sslv3() {
        // The vendored OpenSSL is built with `no-ssl3` (openssl-src's `ssl3`
        // feature is off), so SSLv3 must be reported untested rather than
        // probed and reported unsupported.
        assert!(!can_offer(SslVersion::SSL3, Offer::default()));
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
