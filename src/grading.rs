//! TLS Configuration Grading Module
//!
//! Evaluates TLS connection quality across multiple dimensions and produces
//! a composite letter grade (A+ through F). Scoring is deterministic and
//! based on protocol version, cipher strength, key exchange, certificate
//! key size, and certificate trust chain status.

use serde::{Deserialize, Serialize};

use crate::kex::{KexMethod, KeyExchange};

/// Individual category score on a 0-100 scale.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct CategoryScore {
    /// Human-readable name of the category
    pub category: String,
    /// Score from 0 (worst) to 100 (best)
    pub score: u8,
    /// Short explanation of why this score was assigned
    pub reason: String,
}

/// Complete TLS configuration grade for a single host.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct TLSGrade {
    /// Final letter grade: A+, A, B, C, D, or F
    pub grade: String,
    /// Composite numeric score (0-100)
    pub score: u8,
    /// Individual category breakdowns
    pub categories: Vec<CategoryScore>,
}

/// Raw data needed for grading, collected during TLS connection.
/// This struct is transient and not serialized.
pub struct GradingInput {
    pub protocol_version: String,
    pub cipher_name: String,
    pub cipher_bits: i32,
    /// The negotiated key exchange, when it could be determined. Scores the
    /// Key Exchange category (the cipher name is the fallback), and a weak one
    /// ([`KeyExchange::weakness`]) caps the grade at C.
    pub key_exchange: Option<KeyExchange>,
    pub cert_key_bits: u32,
    pub cert_key_algorithm: String,
    pub is_expired: bool,
    pub is_self_signed: bool,
    pub has_incomplete_chain: bool,
    pub has_weak_signature: bool,
    /// The leaf or an intermediate has a public key below the safe minimum
    /// (RSA < 2048 bits, EC < 224 bits), or a DSA key of any size.
    pub has_weak_key: bool,
    pub has_hostname_mismatch: bool,
    /// A presented certificate's signature does not verify against the key of
    /// the issuer found for it in the chain.
    pub has_invalid_chain_signature: bool,
    /// Server supports an obsolete protocol (SSLv3 / TLS 1.0), via `--scan`.
    pub supports_obsolete_protocol: bool,
    /// Server accepts a weak cipher suite, via `--scan`.
    pub accepts_weak_cipher: bool,
    /// Server accepts a weak key exchange ([`KeyExchange::weakness`]) that it
    /// did not negotiate here, via `--scan`. Caps the grade at C, like a weak
    /// negotiated one.
    pub accepts_weak_key_exchange: bool,
    pub is_revoked: bool,
    /// The presented chain did not build to a trusted system root.
    pub is_untrusted: bool,
    /// Trust could not be determined (no trust store could be built). Changes
    /// no score, but the trust category says so rather than calling the chain
    /// valid (#269).
    pub trust_unknown: bool,
}

/// Score the TLS protocol version.
///
/// TLS 1.3 is the strongest, SSLv3 and below are critically insecure.
fn score_protocol(version: &str) -> (u8, String) {
    if version.contains("TLSv1.3") {
        (100, "TLS 1.3 - Excellent".into())
    } else if version.contains("TLSv1.2") {
        (80, "TLS 1.2 - Good".into())
    } else if version.contains("TLSv1.1") {
        (40, "TLS 1.1 - Deprecated".into())
    } else if version.contains("TLSv1") {
        (20, "TLS 1.0 - Insecure".into())
    } else if version.contains("SSLv3") {
        (0, "SSL 3.0 - Critical vulnerability".into())
    } else {
        (0, format!("Unknown protocol: {}", version))
    }
}

/// Score the cipher suite bit strength.
fn score_cipher_bits(bits: i32) -> (u8, String) {
    match bits {
        b if b >= 256 => (100, format!("{}-bit - Excellent", b)),
        b if b >= 128 => (80, format!("{}-bit - Good", b)),
        b if b >= 112 => (50, format!("{}-bit - Acceptable", b)),
        b if b > 0 => (20, format!("{}-bit - Weak", b)),
        _ => (0, "Unknown cipher strength".into()),
    }
}

/// Score the key exchange mechanism.
///
/// Forward secrecy (ECDHE/DHE) is strongly preferred. The negotiated key
/// exchange decides when it is known, so a TLS 1.3 FFDHE group scores as DHE
/// and a small DHE group as weak; otherwise the cipher suite name is the
/// guide, and TLS 1.3 suites (prefixed with `TLS_`) count as ECDHE.
fn score_key_exchange(cipher_name: &str, kex: Option<&KeyExchange>) -> (u8, String) {
    if let Some(kex) = kex {
        if let Some(weakness) = kex.weakness() {
            return (20, format!("{weakness} - Weak; caps the grade at C"));
        }
        return match kex.method {
            KexMethod::MlKem => (
                100,
                format!(
                    "{} - Post-quantum, forward secrecy",
                    kex.group.as_deref().unwrap_or("ML-KEM")
                ),
            ),
            KexMethod::Ecdhe => (100, format!("{} - Forward secrecy", kex.label())),
            KexMethod::Dhe => (80, format!("{} - Forward secrecy", kex.label())),
            KexMethod::Rsa => (
                30,
                "RSA key exchange - No forward secrecy; caps the grade at C".into(),
            ),
        };
    }
    if cipher_name.contains("ECDHE") || cipher_name.starts_with("TLS_") {
        (100, "ECDHE - Forward secrecy".into())
    } else if cipher_name.contains("DHE") {
        (80, "DHE - Forward secrecy".into())
    } else if cipher_name.contains("ECDH") {
        (50, "ECDH - No forward secrecy".into())
    } else if cipher_name.contains("RSA") {
        (30, "RSA key exchange - No forward secrecy".into())
    } else {
        (20, format!("Unknown key exchange in: {}", cipher_name))
    }
}

/// Score the certificate public key size.
///
/// EC keys use different thresholds than RSA/DSA since they achieve
/// equivalent security at much smaller key sizes.
fn score_cert_key_size(bits: u32, algorithm: &str) -> (u8, String) {
    let is_ec = algorithm.contains("EC")
        || algorithm.contains("ec")
        || algorithm == "ED25519"
        || algorithm == "ED448";

    if is_ec {
        match bits {
            b if b >= 384 => (100, format!("EC {}-bit - Excellent", b)),
            b if b >= 256 => (90, format!("EC {}-bit - Good", b)),
            b if b >= 224 => (60, format!("EC {}-bit - Acceptable", b)),
            _ => (30, format!("EC {}-bit - Weak", bits)),
        }
    } else {
        match bits {
            b if b >= 4096 => (100, format!("RSA {}-bit - Excellent", b)),
            b if b >= 2048 => (80, format!("RSA {}-bit - Good", b)),
            b if b >= 1024 => (40, format!("RSA {}-bit - Weak", b)),
            _ => (10, format!("RSA {}-bit - Critical", bits)),
        }
    }
}

/// Score the certificate trust chain status.
///
/// Expired or revoked certificates immediately get a score of 0.
fn score_certificate_trust(input: &GradingInput) -> (u8, String) {
    let mut score: u8 = 100;
    let mut reasons = Vec::new();

    if input.is_expired {
        score = 0;
        reasons.push("Certificate expired");
    }
    if input.is_revoked {
        score = 0;
        reasons.push("Certificate revoked");
    }
    if input.is_self_signed {
        score = score.min(20);
        reasons.push("Self-signed certificate");
    }
    if input.is_untrusted {
        score = score.min(20);
        reasons.push("Chain not trusted");
    }
    if input.has_hostname_mismatch {
        score = score.min(20);
        reasons.push("Hostname mismatch");
    }
    if input.has_invalid_chain_signature {
        score = score.min(20);
        reasons.push("Invalid chain signature");
    }
    if input.has_weak_signature {
        score = score.min(30);
        reasons.push("Weak signature algorithm");
    }
    if input.has_incomplete_chain {
        score = score.min(50);
        reasons.push("Incomplete certificate chain");
    }
    if input.trust_unknown {
        reasons.push("Chain trust not verified (no trust store)");
    }

    let reason = if reasons.is_empty() {
        "Certificate trust chain valid".to_string()
    } else {
        reasons.join("; ")
    };
    (score, reason)
}

/// Convert a numeric score (0-100) to a letter grade.
fn score_to_letter(score: u8) -> String {
    match score {
        95..=100 => "A+".into(),
        85..=94 => "A".into(),
        70..=84 => "B".into(),
        55..=69 => "C".into(),
        40..=54 => "D".into(),
        _ => "F".into(),
    }
}

/// Ceiling applied when the *negotiated* protocol is TLS 1.0 or SSLv3.
///
/// Set to the top of the D band in [`score_to_letter`] so the cap means
/// "D at best" — keep this in lockstep with that band if it ever changes.
const CAP_NEGOTIATED_OBSOLETE_PROTOCOL: u8 = 54; // D max

/// Ceiling applied for trust problems (self-signed, untrusted chain, hostname
/// mismatch, invalid chain signature), for a weak key in the leaf or an
/// intermediate, for a weak negotiated key exchange, and for scan-/
/// negotiation-discovered weaknesses (obsolete protocol support, weak cipher).
///
/// Set to the top of the C band in [`score_to_letter`] so the cap means
/// "C at best" — keep this in lockstep with that band if it ever changes.
const CAP_TRUST_OR_WEAKNESS: u8 = 69; // C max

/// Calculate the composite TLS configuration grade.
///
/// Uses a weighted average of five category scores with hard caps
/// for critical security issues.
///
/// **Weights:** Protocol 30% | Cipher 25% | Key Exchange 15% | Key Size 15% | Trust 15%
///
/// **Hard caps:**
/// - Expired or Revoked cert: score forced to 0 (F)
/// - SSLv3 or TLS 1.0 negotiated: score capped at 54 (D max)
/// - Self-signed cert: score capped at 69 (C max)
/// - Untrusted chain (does not build to a system root): score capped at 69 (C max)
/// - Hostname mismatch: score capped at 69 (C max)
/// - Invalid chain signature: score capped at 69 (C max) — like an untrusted
///   chain, which it usually also is; capping on the signature itself keeps
///   the grade honest when no system trust store is available (trust `Unknown`)
/// - Accepts a weak cipher (negotiated, or discovered via `--scan`) or supports
///   an obsolete protocol (SSLv3/TLS 1.0, via `--scan`): score capped at 69 (C max)
/// - Weak key exchange (DHE < 2048 bits, ECDHE < 224 bits), negotiated or
///   accepted (`--scan`): score capped at 69 (C max)
/// - Negotiated RSA key exchange (#313): score capped at 69 (C max); one the
///   server only accepts is not capped
/// - Weak key in the leaf or an intermediate (RSA < 2048 bits, EC < 224
///   bits, any DSA): score capped at 69 (C max). The key-size category already scores
///   the leaf low, but at 15% weight that alone leaves a 1024-bit RSA leaf on
///   an otherwise modern server at A (91), and an intermediate's key is not
///   scored at all
pub fn calculate_grade(input: &GradingInput) -> TLSGrade {
    let (protocol_score, protocol_reason) = score_protocol(&input.protocol_version);
    let (cipher_score, cipher_reason) = score_cipher_bits(input.cipher_bits);
    let (kex_score, mut kex_reason) =
        score_key_exchange(&input.cipher_name, input.key_exchange.as_ref());
    if input.accepts_weak_key_exchange {
        // The category scores the negotiated key exchange, so without this a
        // weak one the server merely accepts would cap the grade unexplained.
        kex_reason
            .push_str("; the server also accepts a weak key exchange, which caps the grade at C");
    }
    let (key_size_score, mut key_size_reason) =
        score_cert_key_size(input.cert_key_bits, &input.cert_key_algorithm);
    if input.has_weak_key {
        // The category scores only the leaf, so without this a weak
        // intermediate would cap the grade with nothing saying why.
        key_size_reason.push_str("; weak key in the chain caps the grade at C");
    }
    let (trust_score, trust_reason) = score_certificate_trust(input);

    let categories = vec![
        CategoryScore {
            category: "Protocol Version".into(),
            score: protocol_score,
            reason: protocol_reason,
        },
        CategoryScore {
            category: "Cipher Strength".into(),
            score: cipher_score,
            reason: cipher_reason,
        },
        CategoryScore {
            category: "Key Exchange".into(),
            score: kex_score,
            reason: kex_reason,
        },
        CategoryScore {
            category: "Certificate Key Size".into(),
            score: key_size_score,
            reason: key_size_reason,
        },
        CategoryScore {
            category: "Certificate Trust".into(),
            score: trust_score,
            reason: trust_reason,
        },
    ];

    let weighted_sum: u32 = (protocol_score as u32) * 30
        + (cipher_score as u32) * 25
        + (kex_score as u32) * 15
        + (key_size_score as u32) * 15
        + (trust_score as u32) * 15;
    let mut composite: u8 = (weighted_sum / 100).min(100) as u8;

    // Hard caps: certain conditions force a maximum grade
    if input.is_expired || input.is_revoked {
        composite = 0;
    }
    if protocol_score <= 20 {
        composite = composite.min(CAP_NEGOTIATED_OBSOLETE_PROTOCOL);
    }
    if input.is_self_signed {
        composite = composite.min(CAP_TRUST_OR_WEAKNESS);
    }
    if input.is_untrusted {
        composite = composite.min(CAP_TRUST_OR_WEAKNESS);
    }
    if input.has_hostname_mismatch {
        composite = composite.min(CAP_TRUST_OR_WEAKNESS);
    }
    if input.has_invalid_chain_signature {
        composite = composite.min(CAP_TRUST_OR_WEAKNESS);
    }
    if input.supports_obsolete_protocol || input.accepts_weak_cipher {
        composite = composite.min(CAP_TRUST_OR_WEAKNESS);
    }
    if input.has_weak_key {
        composite = composite.min(CAP_TRUST_OR_WEAKNESS);
    }
    if input.accepts_weak_key_exchange
        || input
            .key_exchange
            .as_ref()
            .is_some_and(|k| k.weakness().is_some())
    {
        composite = composite.min(CAP_TRUST_OR_WEAKNESS);
    }
    // Negotiated RSA key exchange (#313): what clients get has no forward
    // secrecy. A server that only accepts it is not capped: modern clients
    // get forward secrecy from it, and the `rsa-key-exchange` finding says
    // what to change.
    if input
        .key_exchange
        .as_ref()
        .is_some_and(|k| k.method == KexMethod::Rsa)
    {
        composite = composite.min(CAP_TRUST_OR_WEAKNESS);
    }

    let grade = score_to_letter(composite);

    TLSGrade {
        grade,
        score: composite,
        categories,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_input(overrides: impl FnOnce(&mut GradingInput)) -> GradingInput {
        let mut input = GradingInput {
            protocol_version: "TLSv1.3".into(),
            cipher_name: "TLS_AES_256_GCM_SHA384".into(),
            cipher_bits: 256,
            key_exchange: None,
            cert_key_bits: 2048,
            cert_key_algorithm: "RSA".into(),
            is_expired: false,
            is_self_signed: false,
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
        overrides(&mut input);
        input
    }

    #[test]
    fn test_perfect_config_gets_a_plus() {
        let input = make_input(|i| {
            i.cert_key_bits = 4096;
        });
        let grade = calculate_grade(&input);
        assert_eq!(grade.grade, "A+");
        assert!(grade.score >= 95);
    }

    #[test]
    fn test_good_config_gets_a() {
        let input = make_input(|_| {});
        let grade = calculate_grade(&input);
        assert!(
            grade.grade == "A+" || grade.grade == "A",
            "Expected A+ or A, got {}",
            grade.grade
        );
        assert!(grade.score >= 85);
    }

    #[test]
    fn test_expired_cert_gets_f() {
        let input = make_input(|i| i.is_expired = true);
        let grade = calculate_grade(&input);
        assert_eq!(grade.grade, "F");
        assert_eq!(grade.score, 0);
    }

    #[test]
    fn test_revoked_cert_gets_f() {
        let input = make_input(|i| i.is_revoked = true);
        let grade = calculate_grade(&input);
        assert_eq!(grade.grade, "F");
        assert_eq!(grade.score, 0);
    }

    #[test]
    fn test_self_signed_capped_at_c() {
        let input = make_input(|i| i.is_self_signed = true);
        let grade = calculate_grade(&input);
        assert!(grade.score <= 69);
        assert!(
            ["C", "D", "F"].contains(&grade.grade.as_str()),
            "Expected C, D, or F for self-signed, got {}",
            grade.grade
        );
    }

    #[test]
    fn test_hostname_mismatch_capped_at_c() {
        let input = make_input(|i| {
            i.cert_key_bits = 4096;
            i.has_hostname_mismatch = true;
        });
        let grade = calculate_grade(&input);
        assert!(
            grade.score <= 69,
            "Expected score <= 69 for hostname mismatch, got {}",
            grade.score
        );
        assert!(
            ["C", "D", "F"].contains(&grade.grade.as_str()),
            "Expected C, D, or F for hostname mismatch, got {}",
            grade.grade
        );
    }

    #[test]
    fn test_hostname_mismatch_lowers_trust() {
        let input = make_input(|i| i.has_hostname_mismatch = true);
        let grade = calculate_grade(&input);
        let trust = grade
            .categories
            .iter()
            .find(|c| c.category == "Certificate Trust")
            .unwrap();
        assert!(
            trust.score <= 20,
            "Expected trust score <= 20 for hostname mismatch, got {}",
            trust.score
        );
        assert!(trust.reason.contains("Hostname mismatch"));
    }

    #[test]
    fn test_invalid_chain_signature_lowers_trust_and_caps_grade() {
        let input = make_input(|i| {
            i.cert_key_bits = 4096;
            i.has_invalid_chain_signature = true;
        });
        let grade = calculate_grade(&input);
        assert_eq!(grade.grade, "C");
        assert_eq!(grade.score, 69);
        let trust = grade
            .categories
            .iter()
            .find(|c| c.category == "Certificate Trust")
            .unwrap();
        assert_eq!(trust.score, 20);
        assert!(trust.reason.contains("Invalid chain signature"));
    }

    #[test]
    fn test_untrusted_chain_lowers_trust_and_caps_grade() {
        let input = make_input(|i| i.is_untrusted = true);
        let grade = calculate_grade(&input);
        let trust = grade
            .categories
            .iter()
            .find(|c| c.category == "Certificate Trust")
            .unwrap();
        assert!(
            trust.score <= 20,
            "Expected trust score <= 20 for untrusted chain, got {}",
            trust.score
        );
        assert!(trust.reason.contains("Chain not trusted"));
        assert!(
            grade.score <= 69,
            "Expected composite <= 69 (C max) for untrusted chain, got {}",
            grade.score
        );
    }

    #[test]
    fn test_tls12_with_good_cipher() {
        let input = make_input(|i| {
            i.protocol_version = "TLSv1.2".into();
            i.cipher_name = "ECDHE-RSA-AES256-GCM-SHA384".into();
            i.cipher_bits = 256;
        });
        let grade = calculate_grade(&input);
        assert!(
            ["A+", "A", "B"].contains(&grade.grade.as_str()),
            "Expected A+, A, or B for TLS 1.2 + good cipher, got {}",
            grade.grade
        );
    }

    #[test]
    fn test_weak_cipher_lowers_score() {
        let input = make_input(|i| {
            i.cipher_bits = 64;
            i.cipher_name = "DES-CBC3-SHA".into();
        });
        let grade = calculate_grade(&input);
        assert!(
            grade.score < 70,
            "Expected score < 70 for weak cipher, got {}",
            grade.score
        );
    }

    #[test]
    fn test_tls10_capped_at_d() {
        let input = make_input(|i| {
            i.protocol_version = "TLSv1".into();
        });
        let grade = calculate_grade(&input);
        assert!(
            grade.score <= 54,
            "Expected score <= 54 (D max) for TLS 1.0, got {}",
            grade.score
        );
        assert!(
            ["D", "F"].contains(&grade.grade.as_str()),
            "Expected D or F for TLS 1.0, got {}",
            grade.grade
        );
    }

    #[test]
    fn test_score_protocol_versions() {
        assert_eq!(score_protocol("TLSv1.3").0, 100);
        assert_eq!(score_protocol("TLSv1.2").0, 80);
        assert_eq!(score_protocol("TLSv1.1").0, 40);
        assert_eq!(score_protocol("TLSv1").0, 20);
        assert_eq!(score_protocol("SSLv3").0, 0);
    }

    #[test]
    fn test_score_to_letter_boundaries() {
        assert_eq!(score_to_letter(100), "A+");
        assert_eq!(score_to_letter(95), "A+");
        assert_eq!(score_to_letter(94), "A");
        assert_eq!(score_to_letter(85), "A");
        assert_eq!(score_to_letter(84), "B");
        assert_eq!(score_to_letter(70), "B");
        assert_eq!(score_to_letter(69), "C");
        assert_eq!(score_to_letter(55), "C");
        assert_eq!(score_to_letter(54), "D");
        assert_eq!(score_to_letter(40), "D");
        assert_eq!(score_to_letter(39), "F");
        assert_eq!(score_to_letter(0), "F");
    }

    #[test]
    fn test_ec_key_scoring() {
        let (score, _) = score_cert_key_size(256, "EC");
        assert_eq!(score, 90);
        let (score, _) = score_cert_key_size(384, "EC");
        assert_eq!(score, 100);
    }

    #[test]
    fn test_rsa_key_scoring() {
        let (score, _) = score_cert_key_size(4096, "RSA");
        assert_eq!(score, 100);
        let (score, _) = score_cert_key_size(2048, "RSA");
        assert_eq!(score, 80);
        let (score, _) = score_cert_key_size(1024, "RSA");
        assert_eq!(score, 40);
    }

    #[test]
    fn test_categories_count() {
        let input = make_input(|_| {});
        let grade = calculate_grade(&input);
        assert_eq!(grade.categories.len(), 5);
    }

    #[test]
    fn test_grade_is_deterministic() {
        let input1 = make_input(|_| {});
        let input2 = make_input(|_| {});
        assert_eq!(calculate_grade(&input1), calculate_grade(&input2));
    }

    #[test]
    fn test_incomplete_chain_lowers_trust() {
        let input = make_input(|i| i.has_incomplete_chain = true);
        let grade = calculate_grade(&input);
        let trust = grade
            .categories
            .iter()
            .find(|c| c.category == "Certificate Trust")
            .unwrap();
        assert!(
            trust.score <= 50,
            "Expected trust score <= 50 for incomplete chain, got {}",
            trust.score
        );
    }

    #[test]
    fn test_weak_signature_lowers_trust() {
        let input = make_input(|i| i.has_weak_signature = true);
        let grade = calculate_grade(&input);
        let trust = grade
            .categories
            .iter()
            .find(|c| c.category == "Certificate Trust")
            .unwrap();
        assert!(
            trust.score <= 30,
            "Expected trust score <= 30 for weak signature, got {}",
            trust.score
        );
    }

    #[test]
    fn test_key_exchange_scoring() {
        // Without a known key exchange, the suite name is the guide.
        assert_eq!(
            score_key_exchange("ECDHE-RSA-AES256-GCM-SHA384", None).0,
            100
        );
        assert_eq!(score_key_exchange("TLS_AES_256_GCM_SHA384", None).0, 100);
        assert_eq!(score_key_exchange("DHE-RSA-AES256-GCM-SHA384", None).0, 80);
        assert_eq!(score_key_exchange("AES256-GCM-SHA384", None).0, 20); // unknown
    }

    fn kex(method: KexMethod, group: Option<&str>, bits: Option<u32>) -> KeyExchange {
        KeyExchange {
            method,
            group: group.map(str::to_string),
            bits,
            dh_prime: None,
        }
    }

    #[test]
    fn test_key_exchange_scoring_uses_the_negotiated_group() {
        let tls13 = "TLS_AES_256_GCM_SHA384";
        let pq = kex(KexMethod::MlKem, Some("X25519MLKEM768"), None);
        assert_eq!(
            score_key_exchange(tls13, Some(&pq)),
            (
                100,
                "X25519MLKEM768 - Post-quantum, forward secrecy".to_string()
            )
        );
        let ecdhe = kex(KexMethod::Ecdhe, Some("x25519"), Some(253));
        assert_eq!(
            score_key_exchange(tls13, Some(&ecdhe)),
            (100, "ECDHE x25519 - Forward secrecy".to_string())
        );
        // A TLS 1.3 suite name used to count every group as ECDHE.
        let ffdhe = kex(KexMethod::Dhe, Some("ffdhe2048"), Some(2048));
        assert_eq!(
            score_key_exchange(tls13, Some(&ffdhe)),
            (80, "DHE ffdhe2048 - Forward secrecy".to_string())
        );
        // A suite naming no key exchange used to score as unknown.
        let rsa = kex(KexMethod::Rsa, None, None);
        assert_eq!(score_key_exchange("AES256-GCM-SHA384", Some(&rsa)).0, 30);
        let weak = kex(KexMethod::Dhe, None, Some(1024));
        assert_eq!(
            score_key_exchange("DHE-RSA-AES128-GCM-SHA256", Some(&weak)),
            (
                20,
                "DHE 1024-bit group (minimum 2048) - Weak; caps the grade at C".to_string()
            )
        );
    }

    #[test]
    fn test_weak_key_exchange_caps_at_c() {
        let dhe = |bits| {
            make_input(|i| {
                i.protocol_version = "TLSv1.2".into();
                i.cipher_name = "DHE-RSA-AES256-GCM-SHA384".into();
                i.key_exchange = Some(kex(KexMethod::Dhe, None, Some(bits)));
            })
        };
        let strong = calculate_grade(&dhe(2048));
        assert!(strong.score > 69, "{strong:?}");
        let weak = calculate_grade(&dhe(1024));
        assert_eq!(weak.score, 69);
        assert_eq!(weak.grade, "C");
    }

    /// #313: negotiated RSA key exchange caps the grade at C, and the
    /// category says so.
    #[test]
    fn test_rsa_key_exchange_caps_at_c() {
        let with = |kex: Option<KeyExchange>| {
            calculate_grade(&make_input(|i| {
                i.protocol_version = "TLSv1.2".into();
                i.cipher_name = "AES256-GCM-SHA384".into();
                i.key_exchange = kex;
            }))
        };
        let rsa = with(Some(kex(KexMethod::Rsa, None, None)));
        assert_eq!(rsa.score, 69, "{rsa:?}");
        assert_eq!(rsa.grade, "C");
        let reason = &rsa
            .categories
            .iter()
            .find(|c| c.category == "Key Exchange")
            .unwrap()
            .reason;
        assert_eq!(
            reason,
            "RSA key exchange - No forward secrecy; caps the grade at C"
        );
        // Only an identified one: the suite name alone does not cap.
        let unknown = with(None);
        assert!(unknown.score > 69, "{unknown:?}");
    }

    // ── score_cipher_bits edge cases ─────────────────────────────────

    #[test]
    fn test_cipher_bits_boundaries() {
        assert_eq!(score_cipher_bits(256).0, 100);
        assert_eq!(score_cipher_bits(128).0, 80);
        assert_eq!(score_cipher_bits(112).0, 50);
        assert_eq!(score_cipher_bits(64).0, 20);
        assert_eq!(score_cipher_bits(0).0, 0);
        assert_eq!(score_cipher_bits(-1).0, 0);
    }

    #[test]
    fn test_cipher_bits_just_above_thresholds() {
        assert_eq!(score_cipher_bits(257).0, 100);
        assert_eq!(score_cipher_bits(129).0, 80);
        assert_eq!(score_cipher_bits(113).0, 50);
    }

    #[test]
    fn test_cipher_bits_just_below_thresholds() {
        assert_eq!(score_cipher_bits(255).0, 80);
        assert_eq!(score_cipher_bits(127).0, 50);
        assert_eq!(score_cipher_bits(111).0, 20);
    }

    // ── score_certificate_trust edge cases ────────────────────────────

    /// Trust that could not be determined changes no score, but is not called
    /// valid (#269).
    #[test]
    fn test_unknown_trust_is_not_called_valid() {
        let (score, reason) = score_certificate_trust(&make_input(|i| i.trust_unknown = true));
        assert_eq!(score, 100);
        assert_eq!(reason, "Chain trust not verified (no trust store)");
    }

    #[test]
    fn test_trust_all_good() {
        let input = make_input(|_| {});
        let (score, reason) = score_certificate_trust(&input);
        assert_eq!(score, 100);
        assert_eq!(reason, "Certificate trust chain valid");
    }

    #[test]
    fn test_trust_expired_takes_priority() {
        let input = make_input(|i| {
            i.is_expired = true;
            i.has_weak_signature = true;
        });
        let (score, reason) = score_certificate_trust(&input);
        assert_eq!(score, 0);
        assert!(reason.contains("expired"));
        assert!(reason.contains("Weak signature"));
    }

    #[test]
    fn test_trust_multiple_issues_combined() {
        let input = make_input(|i| {
            i.is_self_signed = true;
            i.has_incomplete_chain = true;
            i.has_weak_signature = true;
        });
        let (score, reason) = score_certificate_trust(&input);
        // self-signed caps at 20, weak sig caps at 30, incomplete chain caps at 50
        // The lowest cap (20) should win
        assert_eq!(score, 20);
        assert!(reason.contains("Self-signed"));
        assert!(reason.contains("Weak signature"));
        assert!(reason.contains("Incomplete"));
    }

    #[test]
    fn test_trust_revoked_and_expired() {
        let input = make_input(|i| {
            i.is_expired = true;
            i.is_revoked = true;
        });
        let (score, reason) = score_certificate_trust(&input);
        assert_eq!(score, 0);
        assert!(reason.contains("expired"));
        assert!(reason.contains("revoked"));
    }

    // ── score_cert_key_size edge cases ────────────────────────────────

    #[test]
    fn test_ec_ed25519_key() {
        let (score, reason) = score_cert_key_size(256, "ED25519");
        assert_eq!(score, 90);
        assert!(reason.contains("EC"));
    }

    #[test]
    fn test_ec_ed448_key() {
        let (score, reason) = score_cert_key_size(456, "ED448");
        assert_eq!(score, 100);
        assert!(reason.contains("EC"));
    }

    #[test]
    fn test_rsa_below_1024() {
        let (score, _) = score_cert_key_size(512, "RSA");
        assert_eq!(score, 10);
    }

    // ── score_protocol edge cases ────────────────────────────────────

    #[test]
    fn test_protocol_unknown_version() {
        let (score, reason) = score_protocol("SomeUnknownProtocol");
        assert_eq!(score, 0);
        assert!(reason.contains("Unknown protocol"));
    }

    #[test]
    fn test_protocol_sslv3() {
        let (score, _) = score_protocol("SSLv3");
        assert_eq!(score, 0);
    }

    // ── Combined hard cap scenarios ──────────────────────────────────

    #[test]
    fn test_expired_overrides_perfect_config() {
        let input = make_input(|i| {
            i.cert_key_bits = 4096;
            i.is_expired = true;
        });
        let grade = calculate_grade(&input);
        assert_eq!(grade.grade, "F");
        assert_eq!(grade.score, 0);
    }

    #[test]
    fn test_self_signed_with_tls13_still_capped() {
        let input = make_input(|i| {
            i.cert_key_bits = 4096;
            i.is_self_signed = true;
        });
        let grade = calculate_grade(&input);
        assert!(grade.score <= 69);
        assert!(
            ["C", "D", "F"].contains(&grade.grade.as_str()),
            "Expected C or worse for self-signed, got {}",
            grade.grade
        );
    }

    #[test]
    fn test_tls11_deprecated_but_not_capped_at_d() {
        let input = make_input(|i| {
            i.protocol_version = "TLSv1.1".into();
            i.cipher_name = "ECDHE-RSA-AES256-GCM-SHA384".into();
        });
        let grade = calculate_grade(&input);
        // TLS 1.1 protocol_score is 40, which is > 20, so D cap does NOT apply
        assert!(
            grade.score > 35,
            "TLS 1.1 should not be capped at D, got score {}",
            grade.score
        );
    }

    #[test]
    fn test_sslv3_capped_at_d() {
        let input = make_input(|i| {
            i.protocol_version = "SSLv3".into();
        });
        let grade = calculate_grade(&input);
        assert!(
            grade.score <= 54,
            "SSLv3 should be capped at D (<= 54), got score {}",
            grade.score
        );
    }

    #[test]
    fn test_self_signed_ceiling_is_exactly_c() {
        // Otherwise-perfect config + self-signed should land at the top of the
        // C band (the documented "C max" ceiling), not D or below.
        let input = make_input(|i| {
            i.cert_key_bits = 4096;
            i.is_self_signed = true;
        });
        let grade = calculate_grade(&input);
        assert_eq!(grade.grade, "C", "self-signed ceiling should be C");
        assert_eq!(grade.score, 69);
    }

    #[test]
    fn test_tls10_ceiling_is_exactly_d() {
        // Otherwise-strong config negotiating TLS 1.0 should land at the top of
        // the D band (the documented "D max" ceiling).
        let input = make_input(|i| {
            i.cert_key_bits = 4096;
            i.protocol_version = "TLSv1".into();
            i.cipher_name = "ECDHE-RSA-AES256-SHA".into();
            i.cipher_bits = 256;
        });
        let grade = calculate_grade(&input);
        assert_eq!(grade.grade, "D", "TLS 1.0 ceiling should be D");
        assert_eq!(grade.score, 54);
    }

    #[test]
    fn test_negotiated_weak_cipher_caps_without_scan() {
        // A weak negotiated cipher (no --scan) must trip the weak-cipher cap via
        // GradingInput.accepts_weak_cipher, capping the composite at C.
        let input = make_input(|i| {
            i.protocol_version = "TLSv1.2".into();
            i.cipher_name = "RC4-SHA".into();
            i.cipher_bits = 128;
            i.accepts_weak_cipher = true; // mirrors build_grading_input's name check
        });
        let grade = calculate_grade(&input);
        assert!(
            grade.score <= 69,
            "negotiated weak cipher should cap at C (69), got {}",
            grade.score
        );
    }

    #[test]
    fn test_weak_key_caps_at_c() {
        // The key-size category alone barely dents a modern configuration:
        // a 1024-bit RSA leaf still scores A...
        let uncapped = calculate_grade(&make_input(|i| i.cert_key_bits = 1024));
        assert_eq!(uncapped.score, 91);
        assert_eq!(uncapped.grade, "A");

        // ...so the weak-key finding caps it at the top of the C band.
        let capped = calculate_grade(&make_input(|i| {
            i.cert_key_bits = 1024;
            i.has_weak_key = true;
        }));
        assert_eq!(capped.score, 69);
        assert_eq!(capped.grade, "C");

        // A weak intermediate key is not scored by the key-size category (it
        // only sees the leaf), so the cap is what moves the grade, and the
        // category's reason is what explains it.
        let weak_intermediate = calculate_grade(&make_input(|i| {
            i.cert_key_bits = 4096;
            i.has_weak_key = true;
        }));
        assert_eq!(weak_intermediate.grade, "C");
        let key_size = weak_intermediate
            .categories
            .iter()
            .find(|c| c.category == "Certificate Key Size")
            .unwrap();
        assert_eq!(key_size.score, 100);
        assert_eq!(
            key_size.reason,
            "RSA 4096-bit - Excellent; weak key in the chain caps the grade at C"
        );

        // Without a weak key the reason is unchanged.
        let strong = calculate_grade(&make_input(|i| i.cert_key_bits = 4096));
        assert!(strong
            .categories
            .iter()
            .all(|c| !c.reason.contains("weak key")));
    }

    #[test]
    fn test_key_exchange_ecdh_static() {
        assert_eq!(score_key_exchange("ECDH-RSA-AES256-SHA384", None).0, 50);
    }

    #[test]
    fn test_key_exchange_rsa() {
        assert_eq!(score_key_exchange("RSA-AES256-SHA256", None).0, 30);
    }

    #[test]
    fn test_scan_accepted_weak_key_exchange_caps_at_c() {
        // Negotiated post-quantum, but a scan found the server also taking a
        // 1024-bit DHE group.
        let input = make_input(|i| {
            i.cert_key_bits = 4096;
            i.accepts_weak_key_exchange = true;
        });
        let grade = calculate_grade(&input);
        assert_eq!(grade.score, CAP_TRUST_OR_WEAKNESS);
        assert_eq!(grade.grade, "C");
        // The breakdown says why.
        let kex = grade
            .categories
            .iter()
            .find(|c| c.category == "Key Exchange")
            .unwrap();
        assert!(
            kex.reason.ends_with(
                "; the server also accepts a weak key exchange, which caps the grade at C"
            ),
            "{}",
            kex.reason
        );
    }
}
