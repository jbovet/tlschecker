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

use openssl::ssl::SslRef;
use serde::{Deserialize, Serialize};

use crate::MIN_EC_KEY_BITS;

/// The smallest finite-field Diffie-Hellman group, in bits, that is not
/// reported as a weak key exchange. 1024-bit groups are within reach of a
/// nation-state precomputation (Logjam), and NIST has disallowed them since
/// 2014.
pub const MIN_DHE_BITS: u32 = 2048;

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
    /// below [`MIN_DHE_BITS`], or an ECDHE curve below
    /// [`MIN_EC_KEY_BITS`]. An unreadable size is not
    /// a weakness.
    pub fn weakness(&self) -> Option<String> {
        match (self.method, self.bits) {
            (KexMethod::Dhe, Some(bits)) if bits < MIN_DHE_BITS => {
                Some(format!("DHE {bits}-bit group (minimum {MIN_DHE_BITS})"))
            }
            (KexMethod::Ecdhe, Some(bits)) if bits < MIN_EC_KEY_BITS => Some(format!(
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
    /// Finite-field Diffie-Hellman, with the modulus size in bits.
    Dh(u32),
    /// An elliptic curve (named curve, X25519 or X448), with its size in bits.
    Ec(u32),
}

/// Reads the key exchange `ssl` negotiated.
///
/// `version` and `cipher_name` are the connection's protocol and cipher suite
/// as OpenSSL names them; they are needed to recognize RSA key transport, which
/// leaves no group or ephemeral key behind.
pub(crate) fn negotiated(ssl: &SslRef, version: &str, cipher_name: &str) -> Option<KeyExchange> {
    classify(
        version,
        cipher_name,
        group_name(ssl).as_deref(),
        ephemeral_key(ssl),
    )
}

/// The server's ephemeral key, or `None` when there is none or it is of a
/// type that says nothing about the key exchange.
#[cfg(ossl300)]
fn ephemeral_key(ssl: &SslRef) -> Option<Ephemeral> {
    use openssl::pkey::Id;

    let key = ssl.peer_tmp_key().ok()?;
    let bits = key.bits();
    match key.id() {
        Id::DH | Id::DHX => Some(Ephemeral::Dh(bits)),
        Id::EC | Id::X25519 | Id::X448 => Some(Ephemeral::Ec(bits)),
        _ => None,
    }
}

/// Before OpenSSL 3.0 the `openssl` crate cannot read the ephemeral key.
#[cfg(not(ossl300))]
fn ephemeral_key(_ssl: &SslRef) -> Option<Ephemeral> {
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
    };

    if group.is_some_and(|g| g.to_ascii_lowercase().contains("mlkem")) {
        return Some(named(KexMethod::MlKem, None));
    }
    match ephemeral {
        Some(Ephemeral::Dh(bits)) => return Some(named(KexMethod::Dhe, Some(bits))),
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
    // exists before TLS 1.3, and its suites name no other key exchange:
    // `AES128-GCM-SHA256`, not `ECDHE-…`, `DHE-…`, `EDH-…`, `ADH-…`, `PSK-…`.
    const OTHER_KEY_EXCHANGES: [&str; 4] = ["DH", "PSK", "SRP", "GOST"];
    let is_rsa_suite = version != "TLSv1.3"
        && cipher_name != "Unknown"
        && !OTHER_KEY_EXCHANGES.iter().any(|k| cipher_name.contains(k));
    is_rsa_suite.then(|| named(KexMethod::Rsa, None))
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
            Some(Ephemeral::Dh(1024)),
        );
        assert_eq!(got, Some(kex(KexMethod::Dhe, None, Some(1024))));
    }

    #[test]
    fn test_classify_tls13_ffdhe() {
        let got = classify(
            "TLSv1.3",
            "TLS_AES_256_GCM_SHA384",
            Some("ffdhe2048"),
            Some(Ephemeral::Dh(2048)),
        );
        assert_eq!(
            got,
            Some(kex(KexMethod::Dhe, Some("ffdhe2048"), Some(2048)))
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
        let stream =
            crate::inspecting_handshake("localhost", &[addr], Duration::from_secs(5), legacy)
                .unwrap_or_else(|e| panic!("handshake failed: {e}"));
        let ssl = stream.ssl();
        let cipher = ssl.current_cipher().unwrap().name();
        let kex = negotiated(ssl, ssl.version_str(), cipher);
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
        assert_eq!(got, kex(KexMethod::Dhe, Some("ffdhe2048"), Some(2048)));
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
        assert_eq!(got, kex(KexMethod::Dhe, None, Some(1024)));
        assert!(got.weakness().is_some());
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
