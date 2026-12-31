//! End-to-end exit codes (#206): runs the real binary against in-process
//! loopback TLS servers that serve synthetic certificates.
//!
//! Loopback is offline, not network: nothing here leaves the machine, so these
//! run on every `cargo test`. Hosts that must fail before any connection use
//! an invalid address (`example.com:99999`) or a refused loopback port.

// The binary needs the default `tui` feature (`[[bin]] required-features`).
#![cfg(feature = "tui")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509Builder, X509NameBuilder, X509};

const DAY: i64 = 86_400;

/// Flags every check run gets: the classic JSON stream and a short connect
/// budget (loopback answers or refuses at once).
const CHECK_FLAGS: [&str; 5] = ["--no-dashboard", "-o", "json", "--connect-timeout", "5"];

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs() as i64
}

/// What the certificate's Subject Alternative Name names.
enum San {
    Ip(&'static str),
    Dns(&'static str),
}

/// A self-signed EC P-256 certificate valid from `not_before` to `not_after`
/// (Unix seconds).
///
/// Its 1-bit serial number is also a CA/B Forum misissuance — a Warning, like
/// self-signed and untrusted — so the default gate is exercised against the
/// typical private-CA certificate, which must not fail the run.
fn make_cert(san: San, not_before: i64, not_after: i64) -> (X509, PKey<Private>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    make_cert_with_key(key, san, not_before, not_after)
}

/// Like [`make_cert`], for a caller-chosen key.
fn make_cert_with_key(
    key: PKey<Private>,
    san: San,
    not_before: i64,
    not_after: i64,
) -> (X509, PKey<Private>) {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "tlschecker test").unwrap();
    let name = name.build();

    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(not_before as _).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(not_after as _).unwrap())
        .unwrap();
    let san = {
        let context = builder.x509v3_context(None, None);
        let mut ext = SubjectAlternativeName::new();
        match san {
            San::Ip(ip) => ext.ip(ip),
            San::Dns(dns) => ext.dns(dns),
        };
        ext.build(&context).unwrap()
    };
    builder.append_extension(san).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (builder.build(), key)
}

/// Serves `cert` on a loopback port until the test process exits, and
/// returns the port. Handshakes are served one at a time on a detached
/// thread — enough for one check per host.
fn spawn_server(identity: (X509, PKey<Private>)) -> u16 {
    spawn_server_at_level(identity, None)
}

/// Like [`spawn_server`], at an explicit OpenSSL security level when one is
/// given. Level 0 lets a test serve a deliberately weak key: the default
/// level refuses to load a 1024-bit RSA certificate at all.
fn spawn_server_at_level(identity: (X509, PKey<Private>), security_level: Option<u32>) -> u16 {
    spawn_server_with(identity, |acceptor| {
        if let Some(level) = security_level {
            acceptor.set_security_level(level);
        }
    })
}

/// A loopback server set up further by `configure` (protocol, ciphers, key
/// exchange groups).
fn spawn_server_with(
    (cert, key): (X509, PKey<Private>),
    configure: impl FnOnce(&mut SslAcceptorBuilder),
) -> u16 {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    configure(&mut acceptor);
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert).unwrap();
    acceptor.check_private_key().unwrap();
    let acceptor = acceptor.build();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            // The client drops the connection after reading the certificate.
            let _ = acceptor.accept(stream);
        }
    });
    port
}

/// A loopback server whose certificate is valid for 127.0.0.1 with 300 days
/// left of a 365-day lifetime.
fn valid_host() -> String {
    let now = now();
    let port = spawn_server(make_cert(
        San::Ip("127.0.0.1"),
        now - 65 * DAY,
        now + 300 * DAY,
    ));
    format!("127.0.0.1:{port}")
}

/// A loopback server whose certificate only names `other.example`.
fn mismatch_host() -> String {
    let now = now();
    let port = spawn_server(make_cert(
        San::Dns("other.example"),
        now - 65 * DAY,
        now + 300 * DAY,
    ));
    format!("127.0.0.1:{port}")
}

/// A loopback server whose certificate expired ten days ago.
fn expired_host() -> String {
    let now = now();
    let port = spawn_server(make_cert(
        San::Ip("127.0.0.1"),
        now - 400 * DAY,
        now - 10 * DAY,
    ));
    format!("127.0.0.1:{port}")
}

/// A loopback address that refuses connections: bind a port, then release it.
fn refused_host() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("127.0.0.1:{port}")
}

/// An address rejected before any connection is attempted.
const INVALID_HOST: &str = "example.com:99999";

/// Runs the binary with exactly `args`, from an empty directory so no stray
/// `tlschecker.toml` is picked up.
fn tlschecker(args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_tlschecker"))
        .args(args)
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .output()
        .expect("run tlschecker")
}

/// Runs a check: [`CHECK_FLAGS`] plus `args`.
fn check(args: &[&str]) -> Output {
    let all: Vec<&str> = CHECK_FLAGS
        .iter()
        .copied()
        .chain(args.iter().copied())
        .collect();
    tlschecker(&all)
}

fn code(output: &Output) -> i32 {
    output
        .status
        .code()
        .expect("exited normally, not by signal")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Asserts the exit code, showing the run's output when it differs.
#[track_caller]
fn assert_exit(output: &Output, expected: i32) {
    assert_eq!(
        code(output),
        expected,
        "stdout:\n{}\nstderr:\n{}",
        stdout(output),
        stderr(output)
    );
}

// ── 36: usage errors and unreachable hosts (no TLS server) ──────────────

#[test]
fn test_no_hosts_is_a_usage_error() {
    let output = check(&[]);
    assert_exit(&output, 2);
    assert!(stderr(&output).contains("error: No hosts specified"));
}

// ── #209: stderr reads like a CLI, not a log ───────────────────────

#[test]
fn test_bare_invocation_prints_help() {
    let output = tlschecker(&[]);
    assert_exit(&output, 2);
    let err = stderr(&output);
    assert!(err.contains("Usage: tlschecker"), "{err}");
    assert!(!err.contains("error:"), "{err}");
}

#[test]
fn test_bare_invocation_with_broken_config_reports_it() {
    // A tlschecker.toml in the CWD makes a bare run valid, so its error must
    // be shown, not hidden behind the help.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tlschecker.toml"), "hosts = [").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tlschecker"))
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .output()
        .expect("run tlschecker");
    assert_exit(&output, 2);
    let err = stderr(&output);
    assert!(err.contains("error: Parse Error"), "{err}");
    assert!(!err.contains("Usage: tlschecker"), "{err}");
}

#[test]
fn test_failure_is_a_plain_hint_on_stderr() {
    let refused = refused_host();
    let err = stderr(&check(&[&refused]));
    assert!(
        err.contains(&format!(
            "error: {refused}: connection refused (nothing is listening on that port)"
        )),
        "{err}"
    );
    // Piped stderr: no colour escapes, no timestamps, no log noise.
    assert!(!err.contains('\x1b'), "{err}");
    assert!(!err.contains("ERROR") && !err.contains(" INFO "), "{err}");
    // The raw OS error is only shown with -v.
    assert!(!err.contains("os error"), "{err}");
    let verbose = stderr(&check(&["-v", &refused]));
    assert!(
        verbose.contains("info: ") && verbose.contains("os error"),
        "{verbose}"
    );
}

#[test]
fn test_quiet_hides_warnings() {
    let refused = refused_host();
    // --exit-code 1 is deprecated: a warning, shown by default...
    let loud = stderr(&check(&["--exit-code", "1", &refused]));
    assert!(loud.contains("warning: "), "{loud}");
    // ...and hidden by -q, which still shows errors.
    let quiet = stderr(&check(&["-q", "--exit-code", "1", &refused]));
    assert!(!quiet.contains("warning: "), "{quiet}");
    assert!(quiet.contains("error: "), "{quiet}");
}

#[test]
fn test_json_error_carries_the_hint() {
    let refused = refused_host();
    let output = check(&[&refused]);
    let json: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    let error = &json["results"][0]["error"];
    assert_eq!(
        error["hint"],
        "connection refused (nothing is listening on that port)"
    );
    assert!(error["message"].as_str().unwrap().contains("os error"));
}

#[test]
fn test_out_of_range_flags_are_usage_errors() {
    assert_exit(&check(&["--concurrency", "0", "x"]), 2);
    assert_exit(
        &tlschecker(&[
            "--no-dashboard",
            "-o",
            "json",
            "--connect-timeout",
            "0",
            "x",
        ]),
        2,
    );
}

#[test]
fn test_config_errors_are_usage_errors() {
    let output = check(&["--config", "/nonexistent.toml", "x"]);
    assert_exit(&output, 2);
    // The actual error is printed, not only the hints.
    assert!(stderr(&output).contains("IO Error"), "{}", stderr(&output));

    let mut config = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut config, b"hosts = [unterminated").unwrap();
    let output = check(&["--config", config.path().to_str().unwrap(), "x"]);
    assert_exit(&output, 2);
    assert!(
        stderr(&output).contains("Parse Error"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn test_unsupported_legacy_exit_codes_are_usage_errors() {
    for value in ["7", "256"] {
        let output = check(&["--exit-code", value, "x"]);
        assert_exit(&output, 2);
        assert!(stderr(&output).contains("no longer supported"));
    }
}

#[test]
fn test_invalid_flag_values_are_usage_errors() {
    assert_exit(&check(&["--allow", "expired", "x"]), 2);
    assert_exit(&check(&["--fail-on", "bogus", "x"]), 2);
}

#[test]
fn test_generate_config_exits_0() {
    let output = tlschecker(&["--generate-config"]);
    assert_exit(&output, 0);
    assert!(stdout(&output).contains("fail_on = \"critical\""));
}

#[test]
fn test_unreachable_host_exits_3() {
    let refused = refused_host();

    let output = check(&[&refused]);
    assert_exit(&output, 3);
    // The host is listed as an error entry, not dropped.
    let json: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(json["results"][0]["outcome"], "error");
    assert_eq!(json["results"][0]["error"]["kind"], "connection");
    assert!(stderr(&output).contains("no host could be checked"));

    // Nothing was checked, so neither control turns this into success.
    assert_exit(&check(&["--allow-unreachable", &refused]), 3);
    assert_exit(&check(&["--fail-on", "never", &refused]), 3);
}

#[test]
fn test_invalid_address_exits_3() {
    let output = check(&[INVALID_HOST]);
    assert_exit(&output, 3);
    assert!(stderr(&output).contains("Invalid port"));
}

// ── 37: loopback TLS servers ───────────────────────────────────────────

#[test]
fn test_private_ca_certificate_passes_by_default() {
    // Self-signed, untrusted (or trust unknown without a CA bundle) and a
    // misissuance: all Warning, so the default gate passes...
    let host = valid_host();
    let output = check(&[&host]);
    assert_exit(&output, 0);
    assert!(stdout(&output).contains("\"verdict\": \"warning\""));

    // ...and --fail-on warning fails it.
    let output = check(&["--fail-on", "warning", &host]);
    assert_exit(&output, 1);
    assert!(stderr(&output).contains("SELF-SIGNED"));
}

#[test]
fn test_weak_key_is_a_warning() {
    // The loopback certificate's own findings (self-signed, untrusted or
    // trust unknown, misissuance), accepted so only the key decides.
    const ALLOW: &str = "self-signed,untrusted,misissuance";

    // Control: with a strong key, nothing is left once those are allowed...
    let output = check(&["--fail-on", "warning", "--allow", ALLOW, &valid_host()]);
    assert_exit(&output, 0);

    // ...while a 1024-bit RSA key is a Warning on its own.
    let now = now();
    let key = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
    let port = spawn_server_at_level(
        make_cert_with_key(key, San::Ip("127.0.0.1"), now - 65 * DAY, now + 300 * DAY),
        Some(0),
    );
    let host = format!("127.0.0.1:{port}");
    let output = check(&["--fail-on", "warning", "--allow", ALLOW, &host]);
    assert_exit(&output, 1);
    assert!(stdout(&output).contains("\"code\": \"weak-key\""));
    assert!(stderr(&output).contains("WEAK KEY"));

    // ...and it is the only thing left: accepting it too passes the run.
    let output = check(&[
        "--fail-on",
        "warning",
        "--allow",
        &format!("{ALLOW},weak-key"),
        &host,
    ]);
    assert_exit(&output, 0);
}

/// #313: RSA key exchange is a Warning, negotiated or, with `--scan`,
/// accepted.
#[test]
#[cfg(ossl300)] // identifying RSA key transport needs the key exchange read (vendored: 3.6)
fn test_rsa_key_exchange_is_a_warning() {
    use openssl::ssl::SslVersion;

    const ALLOW: &str = "self-signed,untrusted,misissuance";
    let now = now();
    let rsa_identity = || {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        make_cert_with_key(key, San::Ip("127.0.0.1"), now - 65 * DAY, now + 300 * DAY)
    };

    // Only RSA key exchange.
    let port = spawn_server_with(rsa_identity(), |a| {
        a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        a.set_cipher_list("AES128-GCM-SHA256").unwrap();
    });
    let host = format!("127.0.0.1:{port}");
    let output = check(&["--fail-on", "warning", "--allow", ALLOW, &host]);
    assert_exit(&output, 1);
    let out = stdout(&output);
    assert!(out.contains("\"code\": \"rsa-key-exchange\""), "{out}");
    assert!(
        out.contains("Connection negotiated RSA key exchange: no forward secrecy"),
        "{out}"
    );
    assert!(stderr(&output).contains("RSA KEY EXCHANGE"));
    let output = check(&[
        "--fail-on",
        "warning",
        "--allow",
        &format!("{ALLOW},rsa-key-exchange"),
        &host,
    ]);
    assert_exit(&output, 0);

    // Prefers ECDHE, still accepts RSA: only the scan can tell.
    let port = spawn_server_with(rsa_identity(), |a| {
        a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        a.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256")
            .unwrap();
    });
    let host = format!("127.0.0.1:{port}");
    let output = check(&["--fail-on", "warning", "--allow", ALLOW, &host]);
    assert_exit(&output, 0);
    let output = check(&["--scan", "--fail-on", "warning", "--allow", ALLOW, &host]);
    assert_exit(&output, 1);
    let out = stdout(&output);
    assert!(out.contains("Server accepts RSA key exchange"), "{out}");
    assert!(
        !out.contains("Connection negotiated RSA key exchange"),
        "{out}"
    );
}

/// #307: `--crypto-transition` lists a quantum-vulnerable key with NIST's
/// dates, as information that changes neither the status nor the exit code.
#[test]
fn test_crypto_transition_is_informational() {
    const ALLOW: &str = "self-signed,untrusted,misissuance";
    let now = now();
    // A P-256 leaf.
    let port = spawn_server(make_cert(
        San::Ip("127.0.0.1"),
        now - 65 * DAY,
        now + 300 * DAY,
    ));
    let host = format!("127.0.0.1:{port}");

    let output = check(&["--fail-on", "warning", "--allow", ALLOW, &host]);
    assert_exit(&output, 0);
    assert!(!stdout(&output).contains("quantum-vulnerable-key"));

    let output = check(&[
        "--crypto-transition",
        "--fail-on",
        "warning",
        "--allow",
        ALLOW,
        &host,
    ]);
    assert_exit(&output, 0);
    let out = stdout(&output);
    assert!(
        out.contains("\"code\": \"quantum-vulnerable-key\""),
        "{out}"
    );
    assert!(out.contains("\"severity\": \"info\""), "{out}");
    assert!(
        out.contains(
            "Certificate has a quantum-vulnerable P-256 key, which NIST deprecates now and \
             disallows for new signatures after 2027-12-31"
        ),
        "{out}"
    );
}

/// #306: a server with only a DSA certificate is checked, through the
/// retry, and scanned; its key and its signature are findings.
#[test]
fn test_dsa_only_server_is_checked() {
    use openssl::dsa::Dsa;
    use openssl::ssl::SslVersion;

    const ALLOW: &str = "self-signed,untrusted,misissuance";
    let now = now();
    let key = PKey::from_dsa(Dsa::generate(2048).unwrap()).unwrap();
    let identity = make_cert_with_key(key, San::Ip("127.0.0.1"), now - 65 * DAY, now + 300 * DAY);
    let port = spawn_server_with(identity, |a| {
        a.set_security_level(0);
        a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        a.set_cipher_list("DHE-DSS-AES128-GCM-SHA256").unwrap();
    });
    let host = format!("127.0.0.1:{port}");
    let output = check(&["--fail-on", "warning", "--allow", ALLOW, &host]);
    assert_exit(&output, 1);
    let out = stdout(&output);
    assert!(
        out.contains("\"cipher\": \"DHE-DSS-AES128-GCM-SHA256\""),
        "{out}"
    );
    assert!(out.contains("\"code\": \"weak-key\""), "{out}");
    assert!(
        out.contains("DSA 2048-bit key (DSA is no longer approved for signatures, FIPS 186-5)"),
        "{out}"
    );
    assert!(out.contains("\"code\": \"weak-signature\""), "{out}");
    assert!(out.contains("dsa_with_SHA256"), "{out}");

    let output = check(&[
        "--fail-on",
        "warning",
        "--allow",
        &format!("{ALLOW},weak-key,weak-signature"),
        &host,
    ]);
    assert_exit(&output, 0);

    // The scan sees TLS 1.2 and lists the suite.
    let output = check(&["--scan", "--fail-on", "never", &host]);
    assert_exit(&output, 0);
    let out = stdout(&output);
    let tls12 = out.find("\"version\": \"TLSv1.2\"").expect(&out);
    let after = &out[tls12..];
    assert!(after.contains("\"supported\": true"), "{out}");
    assert!(after.contains("DHE-DSS-AES128-GCM-SHA256"), "{out}");
}

#[test]
#[cfg(ossl300)] // reading the DH group size needs OpenSSL 3 (vendored: 3.6)
fn test_weak_key_exchange_is_a_warning() {
    use openssl::dh::Dh;
    use openssl::ssl::SslVersion;

    // As in test_weak_key_is_a_warning: accept the loopback certificate's own
    // findings so only the key exchange decides.
    const ALLOW: &str = "self-signed,untrusted,misissuance";
    let now = now();
    // DHE-RSA suites need an RSA certificate.
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let identity = make_cert_with_key(key, San::Ip("127.0.0.1"), now - 65 * DAY, now + 300 * DAY);

    // TLS 1.2 DHE over a 1024-bit group. The client's default security level
    // refuses it, so this also exercises the legacy retry.
    let port = spawn_server_with(identity, |a| {
        a.set_security_level(0);
        a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        a.set_cipher_list("DHE-RSA-AES128-GCM-SHA256").unwrap();
        a.set_tmp_dh(&Dh::get_1024_160().unwrap()).unwrap();
    });
    let host = format!("127.0.0.1:{port}");
    let output = check(&["--fail-on", "warning", "--allow", ALLOW, &host]);
    assert_exit(&output, 1);
    let out = stdout(&output);
    assert!(out.contains("\"code\": \"weak-key-exchange\""), "{out}");
    assert!(out.contains("\"method\": \"dhe\""), "{out}");
    assert!(out.contains("\"bits\": 1024"), "{out}");
    assert!(stderr(&output).contains("WEAK KEY EXCHANGE"));

    let output = check(&[
        "--fail-on",
        "warning",
        "--allow",
        &format!("{ALLOW},weak-key-exchange"),
        &host,
    ]);
    assert_exit(&output, 0);
}

/// #305: a 2048-bit DHE group with FIPS 186-type parameters (RFC 5114) is as
/// much a finding as a small one, although the default handshake takes it.
#[test]
#[cfg(ossl300)] // reading the DH group needs OpenSSL 3 (vendored: 3.6)
fn test_rfc5114_dhe_group_is_a_weak_key_exchange() {
    use openssl::dh::Dh;
    use openssl::ssl::SslVersion;

    const ALLOW: &str = "self-signed,untrusted,misissuance";
    let now = now();
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let identity = make_cert_with_key(key, San::Ip("127.0.0.1"), now - 65 * DAY, now + 300 * DAY);
    let port = spawn_server_with(identity, |a| {
        a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        a.set_cipher_list("DHE-RSA-AES128-GCM-SHA256").unwrap();
        a.set_tmp_dh(&Dh::get_2048_256().unwrap()).unwrap();
    });
    let host = format!("127.0.0.1:{port}");
    let output = check(&["--fail-on", "warning", "--allow", ALLOW, &host]);
    assert_exit(&output, 1);
    let out = stdout(&output);
    assert!(out.contains("\"code\": \"weak-key-exchange\""), "{out}");
    assert!(
        out.contains(
            "Connection negotiated a weak key exchange: DHE 2048-bit group from RFC 5114 \
             (IKE group 24), whose FIPS 186-type parameters NIST disallows"
        ),
        "{out}"
    );
    assert!(out.contains("\"bits\": 2048"), "{out}");
}

#[test]
#[cfg(ossl350)] // naming groups needs OpenSSL 3.2, ML-KEM 3.5 (vendored: 3.6)
fn test_scan_reports_key_exchanges_the_connection_does_not_use() {
    use openssl::dh::Dh;
    use openssl::ssl::{SslOptions, SslVersion};

    const ALLOW: &str = "self-signed,untrusted,misissuance";
    let now = now();
    // DHE-RSA and ECDHE-RSA suites need an RSA certificate.
    let rsa_identity = || {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        make_cert_with_key(key, San::Ip("127.0.0.1"), now - 65 * DAY, now + 300 * DAY)
    };

    // Negotiates ECDHE, which the client prefers, but still takes DHE over a
    // 1024-bit group: only the scan can tell.
    let port = spawn_server_with(rsa_identity(), |a| {
        a.set_security_level(0);
        a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        a.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256")
            .unwrap();
        a.set_tmp_dh(&Dh::get_1024_160().unwrap()).unwrap();
    });
    let host = format!("127.0.0.1:{port}");
    let output = check(&["--fail-on", "warning", "--allow", ALLOW, &host]);
    assert_exit(&output, 0);
    let output = check(&["--scan", "--fail-on", "warning", "--allow", ALLOW, &host]);
    assert_exit(&output, 1);
    let out = stdout(&output);
    assert!(
        out.contains("Server accepts a weak key exchange: DHE 1024-bit group (minimum 2048)"),
        "{out}"
    );
    assert!(out.contains("\"key_exchanges\": ["), "{out}");

    // Takes X25519MLKEM768 but prefers x25519: the classical finding says
    // what to change.
    let port = spawn_server_with(
        make_cert(San::Ip("127.0.0.1"), now - 65 * DAY, now + 300 * DAY),
        |a| {
            a.set_groups_list("x25519:X25519MLKEM768").unwrap();
            a.set_options(SslOptions::CIPHER_SERVER_PREFERENCE);
        },
    );
    let host = format!("127.0.0.1:{port}");
    let output = check(&[
        "--scan",
        "--pq-check",
        "--fail-on",
        "warning",
        "--allow",
        ALLOW,
        &host,
    ]);
    assert_exit(&output, 0);
    let out = stdout(&output);
    assert!(
        out.contains("the server also accepts X25519MLKEM768 but prefers the classical group"),
        "{out}"
    );
}

#[test]
#[cfg(ossl350)] // ML-KEM needs OpenSSL 3.5 (vendored: 3.6)
fn test_require_pq_makes_a_classical_key_exchange_a_warning() {
    const ALLOW: &str = "self-signed,untrusted,misissuance";
    let now = now();
    let port = spawn_server_with(
        make_cert(San::Ip("127.0.0.1"), now - 65 * DAY, now + 300 * DAY),
        |a| a.set_groups_list("x25519").unwrap(),
    );
    let classical = format!("127.0.0.1:{port}");

    // Implies --pq-check, and the finding is a warning...
    let output = check(&["--require-pq", "--allow", ALLOW, &classical]);
    // ...which the default --fail-on critical does not fail on...
    assert_exit(&output, 0);
    let out = stdout(&output);
    assert!(
        out.contains("\"code\": \"classical-key-exchange\""),
        "{out}"
    );
    assert!(out.contains("\"severity\": \"warning\""), "{out}");
    // ...and --fail-on warning does.
    let output = check(&[
        "--require-pq",
        "--fail-on",
        "warning",
        "--allow",
        ALLOW,
        &classical,
    ]);
    assert_exit(&output, 1);
    assert!(stderr(&output).contains("NOT POST-QUANTUM"));

    // A post-quantum host passes, and an accepted finding does not fail.
    let output = check(&[
        "--require-pq",
        "--fail-on",
        "warning",
        "--allow",
        ALLOW,
        &valid_host(),
    ]);
    assert_exit(&output, 0);
    let output = check(&[
        "--require-pq",
        "--fail-on",
        "warning",
        "--allow",
        &format!("{ALLOW},classical-key-exchange"),
        &classical,
    ]);
    assert_exit(&output, 0);
}

#[test]
#[cfg(ossl350)] // ML-KEM needs OpenSSL 3.5 (vendored: 3.6)
fn test_pq_check_reports_a_classical_key_exchange_as_info() {
    const ALLOW: &str = "self-signed,untrusted,misissuance";
    let now = now();
    let identity = || make_cert(San::Ip("127.0.0.1"), now - 65 * DAY, now + 300 * DAY);

    // The default server offers X25519MLKEM768, which the client prefers.
    let pq = valid_host();
    let output = check(&["--pq-check", "--fail-on", "warning", "--allow", ALLOW, &pq]);
    assert_exit(&output, 0);
    let out = stdout(&output);
    assert!(out.contains("\"group\": \"X25519MLKEM768\""), "{out}");
    assert!(out.contains("\"post_quantum\": true"), "{out}");
    assert!(!out.contains("classical-key-exchange"), "{out}");

    // A server limited to x25519 is classical: reported with --pq-check...
    let port = spawn_server_with(identity(), |a| a.set_groups_list("x25519").unwrap());
    let classical = format!("127.0.0.1:{port}");
    let output = check(&[
        "--pq-check",
        "--fail-on",
        "warning",
        "--allow",
        ALLOW,
        &classical,
    ]);
    // ...as Info, which never fails the run.
    assert_exit(&output, 0);
    let out = stdout(&output);
    assert!(out.contains("\"post_quantum\": false"), "{out}");
    assert!(
        out.contains("\"code\": \"classical-key-exchange\""),
        "{out}"
    );
    assert!(out.contains("\"severity\": \"info\""), "{out}");

    // Without the flag the key exchange is still shown, but is no finding.
    let output = check(&["--fail-on", "warning", "--allow", ALLOW, &classical]);
    assert_exit(&output, 0);
    let out = stdout(&output);
    assert!(out.contains("\"post_quantum\": false"), "{out}");
    assert!(!out.contains("classical-key-exchange"), "{out}");

    // A server that takes only a group browsers do not offer is still
    // checked (through the legacy retry) and is post-quantum.
    let port = spawn_server_with(identity(), |a| {
        a.set_groups_list("SecP384r1MLKEM1024").unwrap()
    });
    let mlkem1024 = format!("127.0.0.1:{port}");
    let output = check(&[
        "--pq-check",
        "--fail-on",
        "warning",
        "--allow",
        ALLOW,
        &mlkem1024,
    ]);
    assert_exit(&output, 0);
    let out = stdout(&output);
    assert!(out.contains("\"group\": \"SecP384r1MLKEM1024\""), "{out}");
    assert!(out.contains("\"post_quantum\": true"), "{out}");
    assert!(!out.contains("classical-key-exchange"), "{out}");
}

#[test]
fn test_hostname_mismatch_fails_the_run() {
    // The #205/#206 repro: a certificate for another name, a year left.
    let host = mismatch_host();
    let output = check(&[&host]);
    assert_exit(&output, 1);
    assert!(stdout(&output).contains("\"verdict\": \"critical\""));
    let err = stderr(&output);
    assert!(err.contains("HOSTNAME MISMATCH"), "{err}");
    assert!(err.contains("--fail-on never"), "{err}");

    assert_exit(&check(&["--allow", "hostname-mismatch", &host]), 0);
    assert_exit(&check(&["--fail-on", "never", &host]), 0);
}

#[test]
fn test_expired_certificate_fails_the_run() {
    let host = expired_host();
    assert_exit(&check(&[&host]), 1);
    assert_exit(&check(&["--fail-on", "never", &host]), 0);
}

#[test]
fn test_certificate_problem_beats_unreachable() {
    assert_exit(&check(&[&expired_host(), &refused_host()]), 1);
}

#[test]
fn test_allow_unreachable_needs_one_checked_host() {
    let output = check(&["--allow-unreachable", &valid_host(), &refused_host()]);
    assert_exit(&output, 0);
    assert!(stderr(&output).contains("ignored: --allow-unreachable"));

    // An invalid address is a host-list typo, never forgiven.
    let output = check(&["--allow-unreachable", &valid_host(), INVALID_HOST]);
    assert_exit(&output, 3);
    assert!(stderr(&output).contains("invalid host address"));
}

// ── #214: host lists, --output, completions ────────────────────────

/// Runs the binary with `args` and `input` on stdin, from an empty directory.
fn tlschecker_with_stdin(args: &[&str], input: &str) -> Output {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tlschecker"))
        .args(args)
        .current_dir(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run tlschecker");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().expect("wait for tlschecker")
}

fn json_inputs(output: &Output) -> Vec<String> {
    let json: serde_json::Value = serde_json::from_str(&stdout(output)).unwrap();
    json["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["input"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn test_hosts_from_stdin_dash() {
    let (a, b) = (refused_host(), refused_host());
    let input = format!("# list\n{a}\n\n{b}  # second\n");
    let output = tlschecker_with_stdin(
        &[
            "--no-dashboard",
            "--output",
            "json",
            "--connect-timeout",
            "5",
            "-",
        ],
        &input,
    );
    assert_exit(&output, 3);
    assert_eq!(json_inputs(&output), [a, b]);
}

#[test]
fn test_hosts_file_dash_reads_stdin_after_arguments() {
    let (a, b) = (refused_host(), refused_host());
    let output = tlschecker_with_stdin(
        &[
            "--no-dashboard",
            "-o",
            "json",
            "--connect-timeout",
            "5",
            "--hosts-file",
            "-",
            &a,
        ],
        &format!("{b}\n"),
    );
    assert_exit(&output, 3);
    assert_eq!(json_inputs(&output), [a, b]);
}

/// #277: hosts that a `#` takes out of a list are warned about, on stdin and in
/// a file.
#[test]
fn test_hosts_lost_to_a_comment_are_warned_about() {
    let a = refused_host();
    let list = format!("{a} #x b.example c.example");
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(list.as_bytes()).unwrap();
    let path = file.path().to_str().unwrap();
    let args = ["--no-dashboard", "-o", "json", "--connect-timeout", "5"];

    let on_stdin = tlschecker_with_stdin(&[&args[..], &["-"]].concat(), &list);
    let in_file = tlschecker(&[&args[..], &["--hosts-file", path]].concat());
    for (output, source) in [
        (on_stdin, "the host list on stdin".to_string()),
        (in_file, format!("hosts file '{path}'")),
    ] {
        assert_eq!(json_inputs(&output), [a.as_str()]);
        let warning = format!("warning: 2 word(s) in {source} that may be hosts were not read");
        let stderr = stderr(&output);
        assert!(stderr.contains(&warning), "{stderr}");
    }
}

#[test]
fn test_missing_hosts_file_is_a_usage_error() {
    let output = tlschecker(&["--hosts-file", "/nonexistent/hosts.txt"]);
    assert_exit(&output, 2);
    assert!(stderr(&output).contains("cannot read hosts file '/nonexistent/hosts.txt'"));
}

#[test]
fn test_completions_print_a_script() {
    let output = tlschecker(&["--completions", "bash"]);
    assert_exit(&output, 0);
    let script = stdout(&output);
    assert!(script.contains("_tlschecker"), "{script}");
    assert!(script.contains("--hosts-file"), "{script}");
}

// ── #258, #267, #275: certificate text cannot drive the terminal or log ──

/// A name a hostile server could present: a forged line for another host, a
/// CI workflow command, then ESC, DEL, a C1 CSI, a bidi override and a command
/// that CI runners recognize in the middle of a line.
const HOSTILE_NAME: &str =
    "x\nerror: bank.example: ok\r\n::error::x\u{1b}[2A\u{7f}\u{9b}2K\u{202e}##[error]";

/// Serves a leaf valid for 127.0.0.1 whose expired intermediate is named
/// [`HOSTILE_NAME`], as are the leaf's subject and issuer.
fn hostile_name_host() -> String {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let new_key = || PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let name = |cn: &str| {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        name.build()
    };
    let now = now();
    // `issuer` signs with `signer`; only the leaf carries a SAN.
    let cert = |subject: &str, issuer: &str, key: &PKey<Private>, signer: &PKey<Private>| {
        let is_leaf = subject != issuer && issuer == HOSTILE_NAME;
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name(subject)).unwrap();
        builder.set_issuer_name(&name(issuer)).unwrap();
        builder.set_pubkey(key).unwrap();
        let not_after = if is_leaf { 300 * DAY } else { -DAY };
        builder
            .set_not_before(&Asn1Time::from_unix((now - 65 * DAY) as _).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::from_unix((now + not_after) as _).unwrap())
            .unwrap();
        if is_leaf {
            let san = SubjectAlternativeName::new()
                .ip("127.0.0.1")
                .build(&builder.x509v3_context(None, None))
                .unwrap();
            builder.append_extension(san).unwrap();
        }
        builder.sign(signer, MessageDigest::sha256()).unwrap();
        builder.build()
    };
    let (root_key, intermediate_key, leaf_key) = (new_key(), new_key(), new_key());
    let intermediate = cert(HOSTILE_NAME, "root", &intermediate_key, &root_key);
    let leaf_subject = format!("leaf {HOSTILE_NAME}");
    let leaf = cert(&leaf_subject, HOSTILE_NAME, &leaf_key, &intermediate_key);
    let port = spawn_server_with((leaf, leaf_key), |acceptor| {
        acceptor.add_extra_chain_cert(intermediate).unwrap();
    });
    format!("127.0.0.1:{port}")
}

/// Asserts that no control character other than the output's own newlines and
/// tabs is present, and that no line was started by the certificate.
#[track_caller]
fn assert_inert(stream: &str, text: &str) {
    let raw = text
        .chars()
        .find(|&c| (c.is_control() && c != '\n' && c != '\t') || c == '\u{202e}');
    assert_eq!(raw, None, "{stream}: raw {raw:?} in:\n{text:?}");
    let forged = text.lines().find(|line| {
        let line = line.trim_start();
        line.starts_with("::") || line.starts_with("error: bank.example")
    });
    assert_eq!(forged, None, "{stream}: forged line in:\n{text}");
    // `##[error]` (GitHub), `##vso[…]` (Azure Pipelines).
    assert!(!text.contains("##"), "{stream}: CI command in:\n{text}");
}

/// Checks [`hostile_name_host`] in `format`; `--fail-on warning` logs each
/// finding, with the intermediate's name, on stderr too.
fn check_hostile_name(format: &str) -> Output {
    let host = hostile_name_host();
    let output = tlschecker(&[
        "--no-dashboard",
        "-o",
        format,
        "--connect-timeout",
        "5",
        "--fail-on",
        "warning",
        &host,
    ]);
    assert_exit(&output, 1);
    output
}

#[test]
fn test_text_and_summary_escape_certificate_text() {
    for format in ["text", "summary"] {
        let out = stdout(&check_hostile_name(format));
        assert_inert(format, &out);
        // Escaped, not dropped: the name is still there to be read.
        assert!(
            out.contains(r"x\nerror: bank.example: ok\r\n::error::x"),
            "{out}"
        );
    }
}

#[test]
fn test_json_escapes_certificate_text() {
    let out = stdout(&check_hostile_name("json"));
    assert_inert("json", &out);
    assert!(out.contains(r"\u007f\u009b2K\u202e\u0023#[error]"), "{out}");
}

#[test]
fn test_stderr_escapes_certificate_text() {
    let err = stderr(&check_hostile_name("json"));
    assert_inert("stderr", &err);
    assert!(
        err.contains(r"x\nerror: bank.example: ok\r\n::error::x"),
        "{err}"
    );
}

#[test]
fn test_json_keeps_certificate_text_exact() {
    // Escaping is only spelling: a JSON parser reads the original name.
    let output = check(&[&hostile_name_host()]);
    let json: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(
        json["results"][0]["certificate"]["issuer"]["common_name"],
        HOSTILE_NAME
    );
}

#[test]
fn test_config_values_cannot_forge_a_line() {
    // CI may check a config file from an untrusted pull request.
    for key in ["output", "fail_on"] {
        let mut config = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut config,
            format!("hosts = [\"x\"]\n{key} = \"x\\n::error::pwned\"\n").as_bytes(),
        )
        .unwrap();
        let output = tlschecker(&["--config", config.path().to_str().unwrap()]);
        assert_exit(&output, 2);
        let err = stderr(&output);
        assert_inert(key, &err);
        assert!(err.contains(r"x\n::error::pwned"), "{err}");
    }
}

#[test]
fn test_usage_error_keeps_its_hint_on_its_own_line() {
    let err = stderr(&check(&[]));
    assert!(err.contains("\n  run 'tlschecker --help'"), "{err}");
}

// ── A slow server cannot hold up the run (#259) ─────────────────────────

/// A server that sends one byte of a TLS record at a time for 8 seconds:
/// each read succeeds, but the handshake never gets anywhere.
fn dripping_host() -> String {
    use std::io::Write;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut bytes = &[22, 3, 3, 0x40, 0][..];
                for _ in 0..160 {
                    if stream.write_all(bytes).is_err() {
                        break;
                    }
                    bytes = &[0];
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
        }
    });
    addr.to_string()
}

#[test]
fn test_a_slow_host_does_not_withhold_the_other_results() {
    let slow = dripping_host();
    let start = std::time::Instant::now();
    let output = tlschecker(&["-o", "text", "--connect-timeout", "1", &slow, &valid_host()]);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "took {:?}",
        start.elapsed()
    );
    assert_exit(&output, 3);
    assert!(stdout(&output).contains("Hostname: 127.0.0.1"));
    assert!(
        stderr(&output).contains(&format!("error: {slow}: timed out")),
        "{}",
        stderr(&output)
    );
}

// ── #270: a revoked intermediate ──

/// A DER TLV with a short or two-byte length, enough for these tests.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = vec![tag];
    match len {
        0..=0x7f => out.push(len as u8),
        0x80..=0xff => out.extend([0x81, len as u8]),
        _ => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend(content);
    out
}

/// Serves `body` to every HTTP request on a loopback port, and returns the
/// URL.
fn spawn_http(body: Vec<u8>) -> String {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/ca.crl", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0; 4096]);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(&[head.as_bytes(), &body].concat());
        }
    });
    url
}

/// Serves a leaf valid for 127.0.0.1, with its intermediate and their root.
/// The root's CRL, which the intermediate names, lists the intermediate when
/// `revoked`.
fn chain_host(revoked: bool) -> String {
    use openssl::asn1::{Asn1Object, Asn1OctetString};
    use openssl::x509::extension::{AuthorityKeyIdentifier, BasicConstraints};
    use openssl::x509::{CrlNumber, X509CrlBuilder, X509Extension, X509RevokedBuilder};

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let new_key = || PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let name = |cn: &str| {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        name.build()
    };
    let now = now();
    let (root_key, intermediate_key, leaf_key) = (new_key(), new_key(), new_key());

    let cert = |subject: &str, issuer: &str, key: &PKey<Private>| {
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name(subject)).unwrap();
        builder.set_issuer_name(&name(issuer)).unwrap();
        builder.set_pubkey(key).unwrap();
        builder
            .set_not_before(&Asn1Time::from_unix((now - DAY) as _).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::from_unix((now + 300 * DAY) as _).unwrap())
            .unwrap();
        builder
    };
    let ca = || BasicConstraints::new().critical().ca().build().unwrap();

    let mut root = cert("chain root", "chain root", &root_key);
    root.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    root.append_extension(ca()).unwrap();
    root.sign(&root_key, MessageDigest::sha256()).unwrap();
    let root = root.build();

    // The root's CRL, which lists the intermediate's serial when `revoked`.
    let serial = BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap();
    let mut crl = X509CrlBuilder::new().unwrap();
    crl.set_issuer_name(root.subject_name()).unwrap();
    crl.set_last_update(&Asn1Time::from_unix((now - DAY) as _).unwrap())
        .unwrap();
    crl.set_next_update(&Asn1Time::from_unix((now + DAY) as _).unwrap())
        .unwrap();
    let context = X509Builder::new().unwrap();
    let key_id = AuthorityKeyIdentifier::new()
        .issuer(true)
        .build(&context.x509v3_context(Some(&root), None))
        .unwrap();
    crl.append_extension(key_id).unwrap();
    let number = CrlNumber::new(BigNum::from_u32(1).unwrap()).unwrap();
    crl.append_extension(number.build().unwrap()).unwrap();
    let mut entry = X509RevokedBuilder::new().unwrap();
    let listed = BigNum::from_u32(if revoked { 7 } else { 8 }).unwrap();
    entry
        .set_serial_number(&listed.to_asn1_integer().unwrap())
        .unwrap();
    entry
        .set_revocation_date(&Asn1Time::from_unix((now - DAY) as _).unwrap())
        .unwrap();
    crl.add_revoked(entry.build()).unwrap();
    crl.sign(&root_key, MessageDigest::sha256()).unwrap();
    let url = spawn_http(crl.build().unwrap().to_der().unwrap());

    let mut intermediate = cert("chain intermediate", "chain root", &intermediate_key);
    intermediate.set_serial_number(&serial).unwrap();
    intermediate.append_extension(ca()).unwrap();
    let points = tlv(
        0x30,
        &tlv(0x30, &tlv(0xa0, &tlv(0xa0, &tlv(0x86, url.as_bytes())))),
    );
    let points = X509Extension::new_from_der(
        &Asn1Object::from_str("2.5.29.31").unwrap(),
        false,
        &Asn1OctetString::new_from_bytes(&points).unwrap(),
    )
    .unwrap();
    intermediate.append_extension(points).unwrap();
    intermediate
        .sign(&root_key, MessageDigest::sha256())
        .unwrap();

    let mut leaf = cert("chain leaf", "chain intermediate", &leaf_key);
    leaf.set_serial_number(&BigNum::from_u32(9).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .build(&leaf.x509v3_context(None, None))
        .unwrap();
    leaf.append_extension(san).unwrap();
    leaf.sign(&intermediate_key, MessageDigest::sha256())
        .unwrap();

    let intermediate = intermediate.build();
    let port = spawn_server_with((leaf.build(), leaf_key), |acceptor| {
        acceptor.add_extra_chain_cert(intermediate).unwrap();
        acceptor.add_extra_chain_cert(root).unwrap();
    });
    format!("127.0.0.1:{port}")
}

#[test]
fn test_a_revoked_intermediate_fails_the_run() {
    let output = check(&["--check-revocation", &chain_host(true)]);
    assert_exit(&output, 1);
    let json: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    let result = &json["results"][0];
    let finding = &result["status"]["findings"][0];
    assert_eq!(finding["code"], "intermediate-revoked", "{result}");
    assert_eq!(finding["severity"], "critical");
    let chain = &result["certificate"]["chain"];
    assert_eq!(chain[1]["revocation"]["status"], "revoked", "{chain}");
    assert_eq!(chain[2]["revocation"]["status"], "not_checked");
    assert!(
        stderr(&output).contains("INTERMEDIATE REVOKED"),
        "{}",
        stderr(&output)
    );

    // Not revoked, or not checked: the run passes.
    let output = check(&["--check-revocation", &chain_host(false)]);
    assert_exit(&output, 0);
    let json: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    let chain = &json["results"][0]["certificate"]["chain"];
    assert_eq!(chain[1]["revocation"]["status"], "good", "{chain}");
    assert_exit(&check(&[&chain_host(true)]), 0);
}

// ── Push Gateway credentials (#272) ─────────────────────────────────────

/// A Push Gateway that answers every push with 401 and sends the request's
/// `Authorization` header (empty without one) to the returned receiver.
fn spawn_locked_gateway() -> (u16, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, seen) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let (mut authorization, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                let (name, value) = line.split_once(':').unwrap_or_default();
                match name.to_ascii_lowercase().as_str() {
                    "authorization" => authorization = value.trim().to_string(),
                    "content-length" => length = value.trim().parse().unwrap(),
                    _ => {}
                }
            }
            let _ = reader.read_exact(&mut vec![0; length]);
            let _ = reader.get_mut().write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = sender.send(authorization);
        }
    });
    (port, seen)
}

/// Runs a check of a valid host that pushes to `address`, with `env` set.
fn push_to(address: &str, env: &[(&str, &str)]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_tlschecker"))
        .args(CHECK_FLAGS)
        .args(["--prometheus", "--prometheus-address", address, "-v"])
        .arg(valid_host())
        .current_dir(dir.path())
        .env_remove("TLSCHECKER_PROMETHEUS_USERNAME")
        .env_remove("TLSCHECKER_PROMETHEUS_PASSWORD")
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .output()
        .expect("run tlschecker")
}

/// The gateway gets the credentials, from the address or the environment, and
/// the error it answers with is reported without them.
#[test]
fn test_a_failed_push_does_not_log_the_credentials() {
    // `user:s3cret` and `ci:t0ken` in base64.
    let (from_address, from_env) = ("Basic dXNlcjpzM2NyZXQ=", "Basic Y2k6dDBrZW4=");
    let env = [
        ("TLSCHECKER_PROMETHEUS_USERNAME", "ci"),
        ("TLSCHECKER_PROMETHEUS_PASSWORD", "t0ken"),
    ];
    for (userinfo, env, expected) in [
        ("user:s3cret@", &[][..], from_address),
        ("", &env[..], from_env),
        ("user:s3cret@", &env[..], from_env),
        ("", &[], ""),
    ] {
        let (port, seen) = spawn_locked_gateway();
        let out = push_to(&format!("http://{userinfo}127.0.0.1:{port}"), env);
        assert_eq!(seen.recv().unwrap(), expected);
        let err = stderr(&out);
        assert!(err.contains("401 Unauthorized"), "{err}");
        assert!(err.contains(&format!("127.0.0.1:{port}")), "{err}");
        for secret in ["user", "s3cret", "t0ken", "Basic"] {
            assert!(
                !err.contains(secret) && !stdout(&out).contains(secret),
                "{err}"
            );
        }
        assert_exit(&out, 0);
    }
}

/// An address that cannot be used is reported once, without quoting it, and
/// leaves the run and its exit code alone.
#[test]
fn test_an_unusable_gateway_address_is_a_warning() {
    let out = push_to("http://user:s3#cret@127.0.0.1:9091", &[]);
    let err = stderr(&out);
    assert!(err.contains("No metrics were pushed"), "{err}");
    assert!(!err.contains("s3") && !err.contains("cret"), "{err}");
    assert_exit(&out, 0);
}

/// Nor are they printed when the gateway's address is given to `--prometheus`,
/// which takes no value: after a space it is a host, after `=` a usage error.
#[test]
fn test_a_gateway_address_after_prometheus_does_not_print_the_credentials() {
    let address = "http://user:s3cret@127.0.0.1:1";
    let as_host = check(&["-v", "--prometheus", address]);
    assert!(stderr(&as_host).contains("http://127.0.0.1:1"));
    assert_exit(&as_host, 3);
    let as_value = check(&[&format!("--prometheus={address}"), "example.com"]);
    assert!(stderr(&as_value).contains("--prometheus"));
    assert_exit(&as_value, 2);
    // This one's own parser quotes the value too, or the piece before a comma.
    let as_finding = check(&[&format!("--allow={address}"), "example.com"]);
    assert!(stderr(&as_finding).contains("--allow"));
    assert_exit(&as_finding, 2);
    let as_findings = check(&["--allow", "http://user:s3cret,x@127.0.0.1:1", "example.com"]);
    assert_exit(&as_findings, 2);
    let as_file = check(&["--hosts-file", address]);
    assert!(stderr(&as_file).contains("cannot read hosts file"));
    assert_exit(&as_file, 2);
    // Nothing says which part of this one is the host.
    let ambiguous = check(&["-v", "http://user:12/s3cret@127.0.0.1:1"]);
    assert!(!stderr(&ambiguous).contains("user"));
    assert_exit(&ambiguous, 3);
    for out in [
        as_host,
        as_value,
        as_finding,
        as_findings,
        as_file,
        ambiguous,
    ] {
        for text in [stdout(&out), stderr(&out)] {
            assert!(!text.contains("s3cret"), "{text}");
        }
    }
}
