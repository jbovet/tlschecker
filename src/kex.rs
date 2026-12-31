//! The key exchange a connection negotiated, and whether it is post-quantum.
//!
//! The cipher suite name is a poor guide to the key exchange: a TLS 1.3 suite
//! (`TLS_AES_256_GCM_SHA384`) does not name it at all, and a TLS 1.2 `DHE-`
//! suite does not say how large the group is. So it is read from the live
//! connection instead, from two OpenSSL accessors:
//!
//! - the negotiated group (`SSL_get0_group_name`, OpenSSL 3.2+): for example
//!   `X25519MLKEM768`, `x25519`, `secp384r1` or `ffdhe2048`. OpenSSL reports
//!   none for a TLS 1.2 `DHE` exchange, whose parameters the server picks, or
//!   for RSA key transport;
//! - the server's ephemeral key (`SSL_get_peer_tmp_key`), which gives the size
//!   of the DH modulus or of the curve. OpenSSL cannot read it for a hybrid
//!   post-quantum group, and there is none for RSA key transport.
//!
//! `classify` turns those into a [`KeyExchange`]. When they do not settle the
//! method, the result is `None`: an unknown key exchange is never a finding.
//!
//! ## Post-quantum
//!
//! A group that includes ML-KEM (FIPS 203) is post-quantum: the hybrid
//! `X25519MLKEM768` that browsers and large sites deploy, the
//! `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` hybrids, or a pure `MLKEM*`
//! group. It protects the session key against "harvest now, decrypt later":
//! traffic recorded today stays confidential once a quantum computer can break
//! elliptic-curve or finite-field Diffie-Hellman. Every other method is
//! classical.
//!
//! This covers the key exchange only. Certificate signatures are still
//! classical everywhere, but a signature is checked when the connection is
//! made, so recording traffic today gains an attacker nothing against it.
//!
//! The result describes what *this client* negotiated. tlschecker offers the
//! vendored OpenSSL's default groups, `X25519MLKEM768` first, as current
//! browsers do, so a server that supports it is reported as post-quantum. A
//! server that also takes a classical group, and supports post-quantum only
//! through a group browsers do not offer, is reported as classical: that is
//! what browsers get. One that takes nothing else is still checked, because
//! the legacy retry offers every group.
//!
//! Both accessors need OpenSSL 3 (the group name 3.2). `build.rs` leaves them
//! out of a build against an older system OpenSSL (`OPENSSL_NO_VENDOR`); RSA
//! key transport is then still recognized, and everything else is unknown.

#[cfg(ossl300)]
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
#[cfg(ossl300)]
use openssl::dh::Dh;
use openssl::ssl::SslRef;
use serde::{Deserialize, Serialize};

use crate::MIN_EC_KEY_BITS;

/// The smallest finite-field Diffie-Hellman group, in bits, that is not
/// reported as a weak key exchange. 1024-bit groups are within reach of a
/// nation-state precomputation (Logjam), and NIST has disallowed them since
/// 2014.
pub const MIN_DHE_BITS: u32 = 2048;

/// The largest finite-field modulus, in bits, whose primality is checked
/// ([`DhPrime`]). Testing one takes up to 16 modular exponentiations, which
/// grow with the cube of the size, and the modulus is the server's choice,
/// a new one on every connection if it likes: about 0.2 s at 4096 bits, 1.5 s
/// at 8192. Larger groups are rare outside TLS 1.3, whose named ones are not
/// tested.
pub const MAX_DH_PRIME_CHECK_BITS: i32 = 4096;

/// The post-quantum group browsers offer (Chrome, Firefox, Safari), and the
/// first one tlschecker offers. A server that accepts post-quantum key
/// exchange only through another group is classical to a browser.
pub const BROWSER_PQ_GROUP: &str = "X25519MLKEM768";

/// How the session key was agreed.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KexMethod {
    /// A group that includes ML-KEM, alone or in a hybrid with an elliptic
    /// curve (`X25519MLKEM768`): post-quantum.
    MlKem,
    /// Ephemeral elliptic-curve Diffie-Hellman (X25519, P-256, …).
    Ecdhe,
    /// Ephemeral finite-field Diffie-Hellman.
    Dhe,
    /// RSA key transport (TLS 1.2 and earlier): the client encrypts the
    /// session secret to the certificate key, so there is no forward secrecy.
    Rsa,
}

impl KexMethod {
    /// Display name: `"ML-KEM"`, `"ECDHE"`, `"DHE"` or `"RSA"`.
    pub fn label(self) -> &'static str {
        match self {
            KexMethod::MlKem => "ML-KEM",
            KexMethod::Ecdhe => "ECDHE",
            KexMethod::Dhe => "DHE",
            KexMethod::Rsa => "RSA",
        }
    }

    /// Machine spelling, as in the JSON output: `"ml_kem"`, `"ecdhe"`, `"dhe"`
    /// or `"rsa"`.
    pub fn as_str(self) -> &'static str {
        match self {
            KexMethod::MlKem => "ml_kem",
            KexMethod::Ecdhe => "ecdhe",
            KexMethod::Dhe => "dhe",
            KexMethod::Rsa => "rsa",
        }
    }
}

/// What the modulus of a finite-field Diffie-Hellman group is, beyond its
/// size (#305).
///
/// The groups TLS clients should accept are safe primes, `p = 2q + 1` with
/// `q` prime: those of RFC 7919 (`ffdhe2048`, …) and RFC 3526, and what
/// `openssl dhparam` makes. A group with FIPS 186-type parameters instead,
/// such as those of RFC 5114 or of `openssl dhparam -dsaparam`, has a small
/// prime-order subgroup, which NIST no longer allows for key establishment and
/// the USG's 2026 statement on post-quantum cryptography lists among the
/// algorithms to replace first. Its subgroup also exposes a server that reuses
/// its exponent to small-subgroup attacks (CVE-2016-0701).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DhPrime {
    /// A safe prime (probably: see [`dh_prime`]).
    Safe,
    /// One of the three groups of RFC 5114, named by its IKE group number:
    /// 22 (1024-bit, 160-bit subgroup), 23 (2048-bit, 224-bit subgroup) or 24
    /// (2048-bit, 256-bit subgroup).
    Rfc5114 {
        /// IKE group number.
        ike_group: u8,
    },
    /// A prime, but not a safe one.
    NotSafe,
    /// Not a prime at all.
    NotPrime,
}

/// What the modulus `p` of a Diffie-Hellman group is, or `None` above
/// [`MAX_DH_PRIME_CHECK_BITS`] or if OpenSSL fails.
///
/// The RFC 5114 groups are recognized by their modulus. Any other is put
/// through [`MILLER_RABIN_ROUNDS`] rounds of Miller-Rabin, on `p` and then on
/// `q = (p - 1) / 2`: to base 2, then to random bases, so that a server cannot
/// choose a composite that passes. A number that fails is certainly
/// composite, so `NotPrime` and `NotSafe` are never wrong; one that passes is
/// composite with a probability below 4⁻⁸ and is reported `Safe`, no finding.
/// OpenSSL's own test is not used, because it insists on 64 to 128 rounds:
/// 3 seconds for a 4096-bit group, 23 for 8192. Results are kept for the
/// last [`DH_PRIME_CACHE_SIZE`] moduli, since the check and the scan of a host
/// read the same one, and hosts behind one server software share theirs.
///
/// Needs OpenSSL 3, like reading the server's group.
#[cfg(ossl300)]
pub fn dh_prime(p: &BigNumRef) -> Option<DhPrime> {
    use std::sync::Mutex;

    static CACHE: Mutex<Vec<(Vec<u8>, DhPrime)>> = Mutex::new(Vec::new());

    for ike_group in [22, 23, 24] {
        let group = match ike_group {
            22 => Dh::get_1024_160(),
            23 => Dh::get_2048_224(),
            _ => Dh::get_2048_256(),
        };
        // A group OpenSSL cannot build is skipped: the test below still
        // judges the modulus.
        if group.is_ok_and(|group| group.prime_p() == p) {
            return Some(DhPrime::Rfc5114 { ike_group });
        }
    }
    if p.num_bits() > MAX_DH_PRIME_CHECK_BITS {
        return None;
    }
    let key = p.to_vec();
    let cache = || {
        CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    };
    if let Some((_, found)) = cache().iter().find(|(modulus, _)| *modulus == key) {
        return Some(*found);
    }
    let mut ctx = BigNumContext::new().ok()?;
    let found = if !probably_prime(p, &mut ctx)? {
        DhPrime::NotPrime
    } else {
        let mut q = BigNum::new().ok()?;
        q.rshift1(p).ok()?;
        if probably_prime(&q, &mut ctx)? {
            DhPrime::Safe
        } else {
            DhPrime::NotSafe
        }
    };
    let mut cache = cache();
    if cache.len() >= DH_PRIME_CACHE_SIZE {
        cache.remove(0);
    }
    cache.push((key, found));
    Some(found)
}

/// How many Miller-Rabin rounds [`dh_prime`] runs on each number.
pub const MILLER_RABIN_ROUNDS: usize = 8;

/// How many moduli [`dh_prime`] remembers.
pub const DH_PRIME_CACHE_SIZE: usize = 32;

/// Whether `n` passes [`MILLER_RABIN_ROUNDS`] rounds of Miller-Rabin, the first
/// to base 2 and the others to random bases. `false` is certain.
#[cfg(ossl300)]
fn probably_prime(n: &BigNumRef, ctx: &mut BigNumContext) -> Option<bool> {
    // Miller-Rabin needs a base in [2, n - 2], so from 5 on.
    if *n < *BigNum::from_u32(5).ok()? {
        let small = [BigNum::from_u32(2).ok()?, BigNum::from_u32(3).ok()?];
        return Some(small.iter().any(|prime| prime == n));
    }
    if !n.is_odd() {
        return Some(false);
    }
    let one = BigNum::from_u32(1).ok()?;
    let mut n_minus_1 = n.to_owned().ok()?;
    n_minus_1.sub_word(1).ok()?;
    // n - 1 = d * 2^s, with d odd.
    let mut d = n_minus_1.to_owned().ok()?;
    let mut s = 0;
    while !d.is_odd() {
        let half = d.to_owned().ok()?;
        d.rshift1(&half).ok()?;
        s += 1;
    }
    let mut bases_above_two = n.to_owned().ok()?;
    bases_above_two.sub_word(3).ok()?;
    for round in 0..MILLER_RABIN_ROUNDS {
        let mut base = BigNum::new().ok()?;
        if round == 0 {
            base.add_word(2).ok()?;
        } else {
            // In [2, n - 2].
            bases_above_two.rand_range(&mut base).ok()?;
            base.add_word(2).ok()?;
        }
        let mut x = BigNum::new().ok()?;
        x.mod_exp(&base, &d, n, ctx).ok()?;
        if x == one || x == n_minus_1 {
            continue;
        }
        let mut witnessed = true;
        for _ in 1..s {
            let previous = x.to_owned().ok()?;
            x.mod_sqr(&previous, n, ctx).ok()?;
            if x == n_minus_1 {
                witnessed = false;
                break;
            }
        }
        if witnessed {
            return Some(false);
        }
    }
    Some(true)
}

/// The key exchange a connection negotiated.
///
/// # Example
///
/// ```
/// use tlschecker::kex::{KeyExchange, KexMethod};
///
/// let kex = KeyExchange {
///     method: KexMethod::Dhe,
///     group: None,
///     bits: Some(1024),
///     dh_prime: None,
/// };
/// assert!(!kex.is_post_quantum());
/// assert_eq!(kex.label(), "DHE 1024-bit");
/// assert_eq!(kex.weakness().as_deref(), Some("DHE 1024-bit group (minimum 2048)"));
/// ```
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct KeyExchange {
    /// How the session key was agreed.
    pub method: KexMethod,
    /// The group as OpenSSL names it (`"X25519MLKEM768"`, `"x25519"`,
    /// `"secp384r1"`, `"ffdhe2048"`), or `None` when OpenSSL reports none:
    /// a TLS 1.2 `DHE` exchange, or RSA key transport.
    pub group: Option<String>,
    /// Size of the server's ephemeral key in bits: the DH modulus, or the
    /// curve (253 for X25519, 384 for P-384). `None` when it cannot be read:
    /// a hybrid post-quantum group, or RSA key transport, whose strength is the
    /// certificate key's.
    pub bits: Option<u32>,
    /// For finite-field Diffie-Hellman, what the server's modulus is; `None`
    /// for any other method, or when it could not be read or checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dh_prime: Option<DhPrime>,
}

impl KeyExchange {
    /// Whether the key exchange resists a quantum computer: the group
    /// includes ML-KEM.
    pub fn is_post_quantum(&self) -> bool {
        self.method == KexMethod::MlKem
    }

    /// Whether a later compromise of the certificate key leaves recorded
    /// sessions confidential: every method but RSA key transport.
    pub fn has_forward_secrecy(&self) -> bool {
        self.method != KexMethod::Rsa
    }

    /// Why the key exchange is too weak to be safe, or `None`: a DHE group
    /// below [`MIN_DHE_BITS`] or whose modulus is not a safe prime
    /// ([`DhPrime`]), or an ECDHE curve below [`MIN_EC_KEY_BITS`]. An
    /// unreadable size or modulus is not a weakness.
    pub fn weakness(&self) -> Option<String> {
        let size = self
            .bits
            .map(|bits| format!("{bits}-bit "))
            .unwrap_or_default();
        match (self.method, self.bits, self.dh_prime) {
            (KexMethod::Dhe, Some(bits), _) if bits < MIN_DHE_BITS => {
                Some(format!("DHE {bits}-bit group (minimum {MIN_DHE_BITS})"))
            }
            (KexMethod::Dhe, _, Some(DhPrime::Rfc5114 { ike_group })) => Some(format!(
                "DHE {size}group from RFC 5114 (IKE group {ike_group}), whose FIPS 186-type \
                 parameters NIST disallows"
            )),
            (KexMethod::Dhe, _, Some(DhPrime::NotSafe)) => Some(format!(
                "DHE {size}group whose modulus is not a safe prime (FIPS 186-type parameters, \
                 which NIST disallows)"
            )),
            (KexMethod::Dhe, _, Some(DhPrime::NotPrime)) => {
                Some(format!("DHE {size}group whose modulus is not a prime"))
            }
            (KexMethod::Ecdhe, Some(bits), _) if bits < MIN_EC_KEY_BITS => Some(format!(
                "ECDHE {bits}-bit curve (minimum {MIN_EC_KEY_BITS})"
            )),
            _ => None,
        }
    }

    /// One-line display form: `"X25519MLKEM768 (post-quantum)"`,
    /// `"ECDHE x25519"`, `"DHE ffdhe2048"`, `"DHE 1024-bit"` or
    /// `"RSA (no forward secrecy)"`.
    pub fn label(&self) -> String {
        let method = self.method.label();
        match (self.method, &self.group, self.bits) {
            (KexMethod::MlKem, Some(group), _) => format!("{group} (post-quantum)"),
            (KexMethod::MlKem, None, _) => format!("{method} (post-quantum)"),
            (KexMethod::Rsa, _, _) => format!("{method} (no forward secrecy)"),
            (_, Some(group), _) => format!("{method} {group}"),
            (_, None, Some(bits)) => format!("{method} {bits}-bit"),
            (_, None, None) => method.to_string(),
        }
    }
}

/// The server's ephemeral key, as far as the key exchange cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// Only read from a connection on OpenSSL 3 (see `ephemeral_key`).
#[cfg_attr(not(ossl300), allow(dead_code))]
enum Ephemeral {
    /// Finite-field Diffie-Hellman, with the modulus size in bits and what the
    /// modulus is.
    Dh(u32, Option<DhPrime>),
    /// An elliptic curve (named curve, X25519 or X448), with its size in bits.
    Ec(u32),
}

/// Reads the key exchange `ssl` negotiated.
///
/// `version` and `cipher_name` are the connection's protocol and cipher suite
/// as OpenSSL names them; they are needed to recognize RSA key transport, which
/// leaves no group or ephemeral key behind. `check_dh_prime` says whether to
/// test a DH modulus ([`dh_prime`]); a group OpenSSL named (RFC 7919's
/// `ffdhe*`) is a safe prime and never tested.
pub(crate) fn negotiated(
    ssl: &SslRef,
    version: &str,
    cipher_name: &str,
    check_dh_prime: bool,
) -> Option<KeyExchange> {
    let group = group_name(ssl);
    // The RFC 7919 groups OpenSSL negotiated by name are safe primes: no
    // need to test them, which would take a second for ffdhe8192.
    let named_ffdhe = group.as_deref().is_some_and(|g| g.starts_with("ffdhe"));
    classify(
        version,
        cipher_name,
        group.as_deref(),
        ephemeral_key(ssl, named_ffdhe, check_dh_prime),
    )
}

/// The server's ephemeral key, or `None` when there is none or it is of a
/// type that says nothing about the key exchange.
///
/// `named_ffdhe` says the group is one of RFC 7919's, whose modulus is a safe
/// prime; without `check_dh_prime` the modulus is not judged.
#[cfg(ossl300)]
fn ephemeral_key(ssl: &SslRef, named_ffdhe: bool, check_dh_prime: bool) -> Option<Ephemeral> {
    use openssl::pkey::Id;

    let key = ssl.peer_tmp_key().ok()?;
    let bits = key.bits();
    match key.id() {
        Id::DH | Id::DHX => {
            let prime = if named_ffdhe {
                Some(DhPrime::Safe)
            } else if check_dh_prime {
                key.dh().ok().and_then(|dh| dh_prime(dh.prime_p()))
            } else {
                None
            };
            Some(Ephemeral::Dh(bits, prime))
        }
        Id::EC | Id::X25519 | Id::X448 => Some(Ephemeral::Ec(bits)),
        _ => None,
    }
}

/// Before OpenSSL 3.0 the `openssl` crate cannot read the ephemeral key.
#[cfg(not(ossl300))]
fn ephemeral_key(_ssl: &SslRef, _named_ffdhe: bool, _check_dh_prime: bool) -> Option<Ephemeral> {
    None
}

/// The negotiated group's name, or `None` when OpenSSL reports none.
#[cfg(ossl320)]
fn group_name(ssl: &SslRef) -> Option<String> {
    use foreign_types::ForeignTypeRef;

    // SAFETY: `ssl` is a live handle for the duration of the borrow.
    // `SSL_get0_group_name` returns NULL or a NUL-terminated string from
    // OpenSSL's group table, which is copied before the borrow ends.
    let name = unsafe { openssl_sys::SSL_get0_group_name(ssl.as_ptr()) };
    if name.is_null() {
        return None;
    }
    // SAFETY: checked non-NULL above; OpenSSL guarantees NUL termination.
    let name = unsafe { std::ffi::CStr::from_ptr(name) };
    Some(name.to_string_lossy().into_owned())
}

/// `SSL_get0_group_name` exists from OpenSSL 3.2 on.
#[cfg(not(ossl320))]
fn group_name(_ssl: &SslRef) -> Option<String> {
    None
}

/// Classifies a key exchange from what OpenSSL reported about it.
///
/// Pure, so every combination OpenSSL produces can be tested without a server.
fn classify(
    version: &str,
    cipher_name: &str,
    group: Option<&str>,
    ephemeral: Option<Ephemeral>,
) -> Option<KeyExchange> {
    let named = |method, bits| KeyExchange {
        method,
        group: group.map(str::to_string),
        bits,
        dh_prime: None,
    };

    if group.is_some_and(|g| g.to_ascii_lowercase().contains("mlkem")) {
        return Some(named(KexMethod::MlKem, None));
    }
    match ephemeral {
        Some(Ephemeral::Dh(bits, dh_prime)) => {
            return Some(KeyExchange {
                dh_prime,
                ..named(KexMethod::Dhe, Some(bits))
            })
        }
        Some(Ephemeral::Ec(bits)) => return Some(named(KexMethod::Ecdhe, Some(bits))),
        None => {}
    }
    if let Some(group) = group {
        // A named group whose ephemeral key could not be read: its name still
        // says which family it is (the FFDHE groups are named `ffdhe<bits>`).
        return Some(match group.strip_prefix("ffdhe") {
            Some(bits) => named(KexMethod::Dhe, bits.parse().ok()),
            None => named(KexMethod::Ecdhe, None),
        });
    }
    // RSA key transport leaves neither a group nor an ephemeral key. It only
    // exists before TLS 1.3.
    let is_rsa_suite = version != "TLSv1.3" && is_rsa_key_transport_suite(cipher_name);
    is_rsa_suite.then(|| named(KexMethod::Rsa, None))
}

/// Whether a cipher suite below TLS 1.3, as OpenSSL names it, uses RSA key
/// transport. Its name names no other key exchange: `AES128-GCM-SHA256`,
/// `DES-CBC3-SHA` or `EXP-RC4-MD5`, not `ECDHE-…`, `DHE-…`, `EDH-…`, `ADH-…`,
/// `PSK-…`, `SRP-…`, nor a TLS 1.3 suite (`TLS_…`), which has none.
pub(crate) fn is_rsa_key_transport_suite(cipher_name: &str) -> bool {
    const OTHER_KEY_EXCHANGES: [&str; 4] = ["DH", "PSK", "SRP", "GOST"];
    cipher_name != "Unknown"
        && !cipher_name.is_empty()
        && !cipher_name.starts_with("TLS_")
        && !OTHER_KEY_EXCHANGES.iter().any(|k| cipher_name.contains(k))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[cfg(ossl350)]
    use {
        openssl::asn1::Asn1Time,
        openssl::bn::BigNum,
        openssl::dh::Dh,
        openssl::hash::MessageDigest,
        openssl::pkey::{PKey, Private},
        openssl::rsa::Rsa,
        openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod, SslVersion},
        openssl::x509::{X509Builder, X509NameBuilder, X509},
        std::net::TcpListener,
        std::time::Duration,
    };

    fn kex(method: KexMethod, group: Option<&str>, bits: Option<u32>) -> KeyExchange {
        KeyExchange {
            method,
            group: group.map(str::to_string),
            bits,
            dh_prime: None,
        }
    }

    // ---- classify: one case per combination OpenSSL 3.6 reports ----

    #[test]
    fn test_classify_hybrid_ml_kem() {
        // TLS 1.3 with X25519MLKEM768: a group, but no readable ephemeral key.
        let got = classify(
            "TLSv1.3",
            "TLS_AES_256_GCM_SHA384",
            Some("X25519MLKEM768"),
            None,
        );
        assert_eq!(
            got,
            Some(kex(KexMethod::MlKem, Some("X25519MLKEM768"), None))
        );
        assert!(got.unwrap().is_post_quantum());
    }

    #[test]
    fn test_classify_other_ml_kem_groups() {
        for group in ["SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768"] {
            let got = classify("TLSv1.3", "TLS_AES_128_GCM_SHA256", Some(group), None).unwrap();
            assert_eq!(got.method, KexMethod::MlKem, "{group}");
        }
    }

    #[test]
    fn test_classify_ecdhe_from_ephemeral_key() {
        let got = classify(
            "TLSv1.2",
            "ECDHE-RSA-AES128-GCM-SHA256",
            Some("x25519"),
            Some(Ephemeral::Ec(253)),
        );
        assert_eq!(got, Some(kex(KexMethod::Ecdhe, Some("x25519"), Some(253))));
        let got = classify(
            "TLSv1.3",
            "TLS_AES_256_GCM_SHA384",
            Some("secp384r1"),
            Some(Ephemeral::Ec(384)),
        );
        assert_eq!(
            got,
            Some(kex(KexMethod::Ecdhe, Some("secp384r1"), Some(384)))
        );
    }

    #[test]
    fn test_classify_tls12_dhe_has_no_group() {
        let got = classify(
            "TLSv1.2",
            "DHE-RSA-AES128-GCM-SHA256",
            None,
            Some(Ephemeral::Dh(1024, None)),
        );
        assert_eq!(got, Some(kex(KexMethod::Dhe, None, Some(1024))));
    }

    #[test]
    fn test_classify_tls13_ffdhe() {
        let got = classify(
            "TLSv1.3",
            "TLS_AES_256_GCM_SHA384",
            Some("ffdhe2048"),
            Some(Ephemeral::Dh(2048, Some(DhPrime::Safe))),
        );
        assert_eq!(
            got,
            Some(KeyExchange {
                dh_prime: Some(DhPrime::Safe),
                ..kex(KexMethod::Dhe, Some("ffdhe2048"), Some(2048))
            })
        );
    }

    #[test]
    fn test_classify_group_without_ephemeral_key_uses_the_name() {
        let got = classify("TLSv1.3", "TLS_AES_256_GCM_SHA384", Some("ffdhe3072"), None);
        assert_eq!(
            got,
            Some(kex(KexMethod::Dhe, Some("ffdhe3072"), Some(3072)))
        );
        let got = classify(
            "TLSv1.3",
            "TLS_AES_256_GCM_SHA384",
            Some("brainpoolP256r1tls13"),
            None,
        );
        assert_eq!(
            got,
            Some(kex(KexMethod::Ecdhe, Some("brainpoolP256r1tls13"), None))
        );
    }

    #[test]
    fn test_classify_rsa_key_transport() {
        for suite in ["AES128-GCM-SHA256", "AES256-SHA", "DES-CBC3-SHA", "RC4-MD5"] {
            let got = classify("TLSv1.2", suite, None, None);
            assert_eq!(got, Some(kex(KexMethod::Rsa, None, None)), "{suite}");
        }
        assert!(!classify("TLSv1", "AES128-SHA", None, None)
            .unwrap()
            .has_forward_secrecy());
    }

    #[test]
    fn test_is_rsa_key_transport_suite() {
        for suite in [
            "AES128-GCM-SHA256",
            "AES256-SHA",
            "DES-CBC3-SHA",
            "RC4-MD5",
            "EXP-RC4-MD5",
            "NULL-SHA",
            "CAMELLIA128-SHA",
            "SEED-SHA",
        ] {
            assert!(is_rsa_key_transport_suite(suite), "{suite}");
        }
        for suite in [
            "ECDHE-RSA-AES128-GCM-SHA256",
            "DHE-RSA-AES128-SHA",
            "EDH-RSA-DES-CBC3-SHA",
            "ADH-AES128-SHA",
            "AECDH-AES128-SHA",
            "ECDH-RSA-AES128-SHA",
            "DH-RSA-AES128-SHA",
            "PSK-AES128-CBC-SHA",
            "RSA-PSK-AES128-CBC-SHA",
            "SRP-AES-128-CBC-SHA",
            "GOST2012-GOST8912-GOST8912",
            "TLS_AES_128_GCM_SHA256",
            "Unknown",
            "",
        ] {
            assert!(!is_rsa_key_transport_suite(suite), "{suite}");
        }
    }

    #[test]
    fn test_classify_unknown_is_none() {
        // A DH suite whose ephemeral key could not be read is not RSA.
        for suite in [
            "ECDHE-RSA-AES128-GCM-SHA256",
            "DHE-RSA-AES128-SHA",
            "EDH-RSA-DES-CBC3-SHA",
            "ADH-AES128-SHA",
        ] {
            assert_eq!(classify("TLSv1.2", suite, None, None), None, "{suite}");
        }
        assert_eq!(classify("TLSv1.2", "PSK-AES128-CBC-SHA", None, None), None);
        assert_eq!(classify("TLSv1.2", "Unknown", None, None), None);
        // TLS 1.3 has no RSA key transport.
        assert_eq!(
            classify("TLSv1.3", "TLS_AES_128_GCM_SHA256", None, None),
            None
        );
    }

    // ---- KeyExchange accessors ----

    #[test]
    fn test_label() {
        assert_eq!(
            kex(KexMethod::MlKem, Some("X25519MLKEM768"), None).label(),
            "X25519MLKEM768 (post-quantum)"
        );
        assert_eq!(
            kex(KexMethod::MlKem, None, None).label(),
            "ML-KEM (post-quantum)"
        );
        assert_eq!(
            kex(KexMethod::Ecdhe, Some("x25519"), Some(253)).label(),
            "ECDHE x25519"
        );
        assert_eq!(
            kex(KexMethod::Ecdhe, None, Some(256)).label(),
            "ECDHE 256-bit"
        );
        assert_eq!(
            kex(KexMethod::Dhe, Some("ffdhe2048"), Some(2048)).label(),
            "DHE ffdhe2048"
        );
        assert_eq!(
            kex(KexMethod::Dhe, None, Some(1024)).label(),
            "DHE 1024-bit"
        );
        assert_eq!(kex(KexMethod::Dhe, None, None).label(), "DHE");
        assert_eq!(
            kex(KexMethod::Rsa, None, None).label(),
            "RSA (no forward secrecy)"
        );
    }

    #[test]
    fn test_weakness() {
        assert_eq!(
            kex(KexMethod::Dhe, None, Some(1024)).weakness().as_deref(),
            Some("DHE 1024-bit group (minimum 2048)")
        );
        assert_eq!(kex(KexMethod::Dhe, None, Some(2048)).weakness(), None);
        assert_eq!(
            kex(KexMethod::Ecdhe, Some("secp192r1"), Some(192))
                .weakness()
                .as_deref(),
            Some("ECDHE 192-bit curve (minimum 224)")
        );
        assert_eq!(
            kex(KexMethod::Ecdhe, Some("x25519"), Some(253)).weakness(),
            None
        );
        // An unreadable size is not a weakness, and RSA's strength is the
        // certificate key's, reported as weak-key.
        assert_eq!(kex(KexMethod::Dhe, None, None).weakness(), None);
        assert_eq!(kex(KexMethod::Rsa, None, None).weakness(), None);
        assert_eq!(
            kex(KexMethod::MlKem, Some("X25519MLKEM768"), None).weakness(),
            None
        );
    }

    /// #305: a group with FIPS 186-type parameters is weak whatever its size.
    #[test]
    fn test_weakness_of_dh_primes() {
        let dhe = |bits, dh_prime| KeyExchange {
            dh_prime,
            ..kex(KexMethod::Dhe, None, bits)
        };
        assert_eq!(
            dhe(Some(2048), Some(DhPrime::Rfc5114 { ike_group: 24 }))
                .weakness()
                .as_deref(),
            Some(
                "DHE 2048-bit group from RFC 5114 (IKE group 24), whose FIPS 186-type parameters \
                 NIST disallows"
            )
        );
        assert_eq!(
            dhe(Some(3072), Some(DhPrime::NotSafe))
                .weakness()
                .as_deref(),
            Some(
                "DHE 3072-bit group whose modulus is not a safe prime (FIPS 186-type \
                 parameters, which NIST disallows)"
            )
        );
        assert_eq!(
            dhe(None, Some(DhPrime::NotPrime)).weakness().as_deref(),
            Some("DHE group whose modulus is not a prime")
        );
        // The size comes first: it is the better known reason.
        assert_eq!(
            dhe(Some(1024), Some(DhPrime::Rfc5114 { ike_group: 22 }))
                .weakness()
                .as_deref(),
            Some("DHE 1024-bit group (minimum 2048)")
        );
        assert_eq!(dhe(Some(2048), Some(DhPrime::Safe)).weakness(), None);
        assert_eq!(dhe(Some(2048), None).weakness(), None);
        // Only DHE has a modulus.
        let ecdhe = KeyExchange {
            dh_prime: Some(DhPrime::NotSafe),
            ..kex(KexMethod::Ecdhe, Some("x25519"), Some(253))
        };
        assert_eq!(ecdhe.weakness(), None);
    }

    #[test]
    #[cfg(ossl300)]
    fn test_dh_prime() {
        let rfc5114 = [
            (22, Dh::get_1024_160().unwrap()),
            (23, Dh::get_2048_224().unwrap()),
            (24, Dh::get_2048_256().unwrap()),
        ];
        for (ike_group, group) in rfc5114 {
            assert_eq!(
                dh_prime(group.prime_p()),
                Some(DhPrime::Rfc5114 { ike_group })
            );
        }
        // Safe primes: RFC 3526 (MODP 14 and 18) and RFC 2409.
        for p in [
            BigNum::get_rfc3526_prime_2048().unwrap(),
            BigNum::get_rfc3526_prime_4096().unwrap(),
            BigNum::get_rfc2409_prime_1024().unwrap(),
        ] {
            assert_eq!(dh_prime(&p), Some(DhPrime::Safe), "{} bits", p.num_bits());
        }
        // DSA-style parameters, as `openssl dhparam -dsaparam` makes.
        let dsa = openssl::dsa::Dsa::generate(1024).unwrap();
        assert_eq!(dh_prime(dsa.p()), Some(DhPrime::NotSafe));
        // Composites: a multiple of a prime, and an even number.
        let mut composite = BigNum::new().unwrap();
        let mut ctx = BigNumContext::new().unwrap();
        let p = BigNum::get_rfc3526_prime_2048().unwrap();
        composite
            .checked_mul(&p, &BigNum::from_u32(3).unwrap(), &mut ctx)
            .unwrap();
        assert_eq!(dh_prime(&composite), Some(DhPrime::NotPrime));
        let mut even = p.to_owned().unwrap();
        even.add_word(1).unwrap();
        assert_eq!(dh_prime(&even), Some(DhPrime::NotPrime));
        // 2047 = 23 × 89 is a strong pseudoprime to base 2: only the random
        // bases tell (2047's strong liars are 1 in 500 of the bases, 8 rounds).
        let pseudoprime = BigNum::from_u32(2047).unwrap();
        let mut ctx2 = BigNumContext::new().unwrap();
        let mut base_2_only = BigNum::new().unwrap();
        base_2_only
            .mod_exp(
                &BigNum::from_u32(2).unwrap(),
                &BigNum::from_u32(1023).unwrap(),
                &pseudoprime,
                &mut ctx2,
            )
            .unwrap();
        assert_eq!(base_2_only, BigNum::from_u32(1).unwrap(), "pseudoprime");
        assert_eq!(dh_prime(&pseudoprime), Some(DhPrime::NotPrime));
        for (small, expected) in [
            (0, DhPrime::NotPrime),
            (1, DhPrime::NotPrime),
            (4, DhPrime::NotPrime),
            (9, DhPrime::NotPrime),
            // Primes, but (p - 1) / 2 is 1 or 0.
            (2, DhPrime::NotSafe),
            (3, DhPrime::NotSafe),
        ] {
            let n = BigNum::from_u32(small).unwrap();
            assert_eq!(dh_prime(&n), Some(expected), "{small}");
        }
        // 5 = 2 × 2 + 1 and 7 = 2 × 3 + 1 are safe; 13 = 2 × 6 + 1 is not.
        for safe in [5, 7, 23] {
            let p = BigNum::from_u32(safe).unwrap();
            assert_eq!(dh_prime(&p), Some(DhPrime::Safe), "{safe}");
        }
        assert_eq!(
            dh_prime(&BigNum::from_u32(13).unwrap()),
            Some(DhPrime::NotSafe)
        );
        // The second time comes from the cache, with the same answer.
        assert_eq!(dh_prime(dsa.p()), Some(DhPrime::NotSafe));
        // Above the limit, nothing is said.
        assert_eq!(dh_prime(&BigNum::get_rfc3526_prime_8192().unwrap()), None);
        let mut large = BigNum::new().unwrap();
        large
            .checked_mul(
                &BigNum::get_rfc3526_prime_8192().unwrap(),
                &BigNum::get_rfc3526_prime_2048().unwrap(),
                &mut ctx,
            )
            .unwrap();
        assert_eq!(dh_prime(&large), None);
    }

    #[test]
    fn test_method_spellings() {
        let all = [
            KexMethod::MlKem,
            KexMethod::Ecdhe,
            KexMethod::Dhe,
            KexMethod::Rsa,
        ];
        for method in all {
            // The JSON spelling is the serde spelling.
            let serde = serde_json::to_value(method).unwrap();
            assert_eq!(serde, method.as_str(), "{method:?}");
        }
    }

    // ---- negotiated: what OpenSSL actually reports over a loopback handshake ----
    //
    // These pin OpenSSL 3.5+ behaviour (ML-KEM groups), which the vendored
    // build always has.

    /// A self-signed RSA-2048 certificate and its key, for loopback servers.
    #[cfg(ossl350)]
    pub(crate) fn server_identity() -> (X509, PKey<Private>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        (self_signed(&key, MessageDigest::sha256()), key)
    }

    /// A self-signed certificate for `key`.
    #[cfg(ossl350)]
    pub(crate) fn self_signed(key: &PKey<Private>, digest: MessageDigest) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "kex test").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(key, digest).unwrap();
        builder.build()
    }

    /// Handshakes the crate's own client (`legacy` as in its retry) with a
    /// loopback server set up by `configure`, and reads the key exchange.
    #[cfg(ossl350)]
    fn negotiate(
        legacy: bool,
        configure: impl FnOnce(&mut SslAcceptorBuilder),
    ) -> Option<KeyExchange> {
        let (cert, key) = server_identity();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        configure(&mut acceptor);
        let acceptor = acceptor.build();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = acceptor.accept(stream);
        });
        let stream = crate::inspecting_handshake(
            "localhost",
            &[addr],
            Duration::from_secs(5),
            crate::Attempt {
                legacy,
                small_key_share: false,
            },
        )
        .unwrap_or_else(|e| panic!("handshake failed: {e}"));
        let ssl = stream.ssl();
        let cipher = ssl.current_cipher().unwrap().name();
        let kex = negotiated(ssl, ssl.version_str(), cipher, true);
        drop(stream);
        server.join().unwrap();
        kex
    }

    #[cfg(ossl350)]
    fn tls12(acceptor: &mut SslAcceptorBuilder, cipher_list: &str) {
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        acceptor.set_cipher_list(cipher_list).unwrap();
    }

    #[test]
    #[cfg(ossl350)]
    fn test_negotiated_default_is_post_quantum() {
        let got = negotiate(false, |_| {}).unwrap();
        assert_eq!(got, kex(KexMethod::MlKem, Some("X25519MLKEM768"), None));
    }

    #[test]
    #[cfg(ossl350)]
    fn test_negotiated_tls13_classical_groups() {
        let got = negotiate(false, |a| a.set_groups_list("x25519").unwrap()).unwrap();
        assert_eq!(got, kex(KexMethod::Ecdhe, Some("x25519"), Some(253)));
        let got = negotiate(false, |a| a.set_groups_list("secp384r1").unwrap()).unwrap();
        assert_eq!(got, kex(KexMethod::Ecdhe, Some("secp384r1"), Some(384)));
        let got = negotiate(false, |a| a.set_groups_list("ffdhe2048").unwrap()).unwrap();
        assert_eq!(
            got,
            KeyExchange {
                dh_prime: Some(DhPrime::Safe),
                ..kex(KexMethod::Dhe, Some("ffdhe2048"), Some(2048))
            }
        );
    }

    #[test]
    #[cfg(ossl350)]
    fn test_negotiated_tls12_ecdhe() {
        let got = negotiate(false, |a| {
            tls12(a, "ECDHE-RSA-AES128-GCM-SHA256");
            a.set_groups_list("secp256r1").unwrap();
        })
        .unwrap();
        assert_eq!(got, kex(KexMethod::Ecdhe, Some("secp256r1"), Some(256)));
    }

    #[test]
    #[cfg(ossl350)]
    fn test_negotiated_tls12_dhe_1024_is_weak() {
        // The client's default security level refuses a 1024-bit group, so
        // such a server is only reachable through the legacy retry.
        let got = negotiate(true, |a| {
            a.set_security_level(0);
            tls12(a, "DHE-RSA-AES128-GCM-SHA256");
            a.set_tmp_dh(&Dh::get_1024_160().unwrap()).unwrap();
        })
        .unwrap();
        assert_eq!(got.method, KexMethod::Dhe);
        assert_eq!(got.bits, Some(1024));
        assert!(got.weakness().is_some());
    }

    /// #305: what the server's DH group is, read from the handshake. The
    /// client's default offer takes the 2048-bit RFC 5114 groups.
    #[test]
    #[cfg(ossl350)]
    fn test_negotiated_tls12_dhe_reads_the_modulus() {
        let dhe = |dh: Dh<openssl::pkey::Params>| {
            negotiate(false, |a| {
                tls12(a, "DHE-RSA-AES128-GCM-SHA256");
                a.set_tmp_dh(&dh).unwrap();
            })
            .unwrap()
        };
        for (ike_group, dh) in [
            (23, Dh::get_2048_224().unwrap()),
            (24, Dh::get_2048_256().unwrap()),
        ] {
            let got = dhe(dh);
            assert_eq!(got.dh_prime, Some(DhPrime::Rfc5114 { ike_group }));
            assert_eq!(got.bits, Some(2048));
            assert!(got.weakness().unwrap().contains("RFC 5114"), "{got:?}");
        }
        let modp = Dh::from_pqg(
            BigNum::get_rfc3526_prime_2048().unwrap(),
            None,
            BigNum::from_u32(2).unwrap(),
        )
        .unwrap();
        let got = dhe(modp);
        assert_eq!(
            got,
            KeyExchange {
                dh_prime: Some(DhPrime::Safe),
                ..kex(KexMethod::Dhe, None, Some(2048))
            }
        );
        assert_eq!(got.weakness(), None);
    }

    #[test]
    #[cfg(ossl350)]
    fn test_negotiated_tls12_rsa_key_transport() {
        let got = negotiate(true, |a| {
            a.set_security_level(0);
            tls12(a, "AES128-GCM-SHA256");
        })
        .unwrap();
        assert_eq!(got, kex(KexMethod::Rsa, None, None));
    }

    #[test]
    #[cfg(ossl350)]
    fn test_legacy_retry_offers_every_ml_kem_group() {
        // Groups browsers do not offer: the default attempt has nothing in
        // common with such a server, the legacy retry does.
        for group in ["SecP384r1MLKEM1024", "SecP256r1MLKEM768", "MLKEM1024"] {
            let got = negotiate(true, |a| a.set_groups_list(group).unwrap()).unwrap();
            assert_eq!(got, kex(KexMethod::MlKem, Some(group), None), "{group}");
        }
    }
}
