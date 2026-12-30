//! End-to-end exit codes (#206): runs the real binary against in-process
//! loopback TLS servers that serve synthetic certificates.
//!
//! Loopback is offline, not network: nothing here leaves the machine, so these
//! run on every `cargo test`. Hosts that must fail before any connection use
//! an invalid address (`example.com:99999`) or a refused loopback port.

// The binary needs the default `tui` feature (`[[bin]] required-features`).
#![cfg(feature = "tui")]

use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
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
