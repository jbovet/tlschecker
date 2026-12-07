//! Tells the crate which OpenSSL it is built against, for the few calls that
//! need a recent one (see `src/kex.rs`).
//!
//! The crate builds the vendored OpenSSL (3.6), which has them all. This only
//! matters when a packager builds against the system's with
//! `OPENSSL_NO_VENDOR`: on an older OpenSSL those calls are left out and the
//! key exchange is reported as far as the remaining information allows.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=DEP_OPENSSL_VERSION_NUMBER");
    println!("cargo::rustc-check-cfg=cfg(ossl300, ossl320, ossl350)");

    // `openssl-sys` exports its version, in hex, to the crates that depend on
    // it directly. LibreSSL and BoringSSL leave it unset: none of the calls.
    let Some(version) = std::env::var("DEP_OPENSSL_VERSION_NUMBER")
        .ok()
        .and_then(|v| u64::from_str_radix(&v, 16).ok())
    else {
        return;
    };
    for (cfg, min) in [
        ("ossl300", 0x3000_0000),
        ("ossl320", 0x3020_0000),
        ("ossl350", 0x3050_0000),
    ] {
        if version >= min {
            println!("cargo::rustc-cfg={cfg}");
        }
    }
}
