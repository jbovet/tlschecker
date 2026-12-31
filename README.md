# tlschecker

Check the TLS certificates of every host you run, in one command: expiry,
revocation (OCSP and CRL), hostname and chain trust. Each host gets one status,
and the run one exit code your CI can gate on. A single binary for Linux, macOS
and Windows.

[![CI](https://github.com/jbovet/tlschecker/actions/workflows/minimal.yml/badge.svg?branch=main)](https://github.com/jbovet/tlschecker/actions/workflows/minimal.yml)
[![Release](https://img.shields.io/github/v/release/jbovet/tlschecker)](https://github.com/jbovet/tlschecker/releases/latest)
[![Docker](https://img.shields.io/docker/v/josebovet/tlschecker?label=docker&sort=semver)](https://hub.docker.com/r/josebovet/tlschecker)
[![License](https://img.shields.io/github/license/jbovet/tlschecker)](LICENSE)
<!-- crates.io badge: add once the crate is published (#21). -->

![The dashboard checking six hosts, then opening one certificate in the explorer](img/demo.gif)

## Quick start

**1. Install** — one line per channel; every release archive has a `.sha256`
next to it on the [releases page](https://github.com/jbovet/tlschecker/releases).

```sh
# Homebrew (macOS, Linux) — also installs bash/zsh/fish completions
brew install jbovet/tap/tlschecker

# Linux / macOS binary: use linux-x86_64, linux-aarch64, macos-x86_64 or macos-aarch64
curl -fsSL https://github.com/jbovet/tlschecker/releases/latest/download/tlschecker-linux-x86_64.tar.gz | tar -xz && sudo install tlschecker /usr/local/bin/

# Docker (linux/amd64, linux/arm64)
docker run --rm josebovet/tlschecker example.com

# From source (needs a C compiler and perl: OpenSSL is built in)
cargo install --locked --git https://github.com/jbovet/tlschecker
```

```powershell
# Windows (x86_64, PowerShell): unpacks tlschecker.exe into the current directory
Invoke-WebRequest https://github.com/jbovet/tlschecker/releases/latest/download/tlschecker-windows-x86_64.zip -OutFile tlschecker.zip; Expand-Archive tlschecker.zip .
```

**2. Check your hosts.** `tlschecker example.com` opens the dashboard above in
a terminal. Piped, or with `--no-dashboard`, it prints a summary, the findings
behind each status, and why the run failed:

```console
$ tlschecker --no-dashboard shop.example.com api.example.com legacy.example.com old.example.com
┌────────────────────┬───────────┬─────────────┬──────────┬─────────────┬──────────┐
│ Host               ┆ Days left ┆ Issuer      ┆ Protocol ┆ Revocation  ┆ Status   │
╞════════════════════╪═══════════╪═════════════╪══════════╪═════════════╪══════════╡
│ shop.example.com   ┆     62    ┆ Example CA  ┆ TLSv1.3  ┆ Not checked ┆  Healthy │
├╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌┤
│ api.example.com    ┆     8     ┆ Example CA  ┆ TLSv1.3  ┆ Not checked ┆ Critical │
├╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌┤
│ legacy.example.com ┆    264    ┆ Internal CA ┆ TLSv1.3  ┆ Not checked ┆  Warning │
├╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌┤
│ old.example.com    ┆     -5    ┆ Example CA  ┆ TLSv1.3  ┆ Not checked ┆ Critical │
└────────────────────┴───────────┴─────────────┴──────────┴─────────────┴──────────┘

Findings:

  Host: api.example.com (Critical)
    [critical] EXPIRES SOON: 8 days left (below 15 days)

  Host: legacy.example.com (Warning)
    [warning] UNTRUSTED: Certificate chain is not trusted: unable to get local issuer certificate

  Host: old.example.com (Critical)
    [critical] EXPIRED: Certificate expired on Oct 11 12:39:02 2026 GMT
    [warning] UNTRUSTED: Certificate chain is not trusted: certificate has expired
error: api.example.com: Critical - EXPIRES SOON: 8 days left (below 15 days)
error: old.example.com: Critical - EXPIRED: Certificate expired on Oct 11 12:39:02 2026 GMT
error: 4 host(s): 2 critical, 1 warning, 1 healthy, 0 not checked -> exit 1 (certificate problem at --fail-on critical; report only: --fail-on never; accept one finding: --allow <finding>)
```

Add `--check-revocation` to ask each CA over OCSP (CRL as the fallback),
`--hosts-file hosts.txt` or `-` (stdin) for long lists, and `--grade`, `--scan`,
`--ct-check` or `--pq-check` for more (see [How to use](#how-to-use)).

**3. Script it.** `-o json` prints one versioned document, every host included
— see [JSON output](#json-output):

```console
$ tlschecker -o json --fail-on never shop.example.com api.example.com legacy.example.com old.example.com \
    | jq -c '.results[] | {target, verdict: .status.verdict, days: .certificate.days_remaining}'
{"target":"shop.example.com","verdict":"healthy","days":62}
{"target":"api.example.com","verdict":"critical","days":8}
{"target":"legacy.example.com","verdict":"warning","days":264}
{"target":"old.example.com","verdict":"critical","days":-5}
```

**4. Gate CI.** The exit code is the answer: `0` all good, `1` a certificate
problem (Critical by default, `--fail-on warning` for stricter), `2` a usage
error, `3` a host that could not be checked — see
[Status & exit codes](#status--exit-codes). A daily check in GitHub Actions:

```yaml
on:
  schedule: [{ cron: "0 6 * * *" }]
jobs:
  certificates:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: curl -fsSL https://github.com/jbovet/tlschecker/releases/latest/download/tlschecker-linux-x86_64.tar.gz | tar -xz
      - run: ./tlschecker --check-revocation --hosts-file hosts.txt
```

## Docker

The published image [`josebovet/tlschecker`](https://hub.docker.com/r/josebovet/tlschecker)
runs natively on amd64 and arm64 (Apple Silicon included):

```sh
docker run --rm josebovet/tlschecker example.com        # summary table
docker run --rm -it josebovet/tlschecker example.com    # interactive dashboard
```

The dashboard needs a terminal, so it only opens with `-it`; without it the
container prints the summary, as in pipelines and CI. To build the image
yourself: `docker build -t tlschecker:local .`

From 3.3.0 on, the same image is also at `ghcr.io/jbovet/tlschecker`, with the
same tags, for when Docker Hub's pull limit gets in the way.

The image holds the binary, glibc and the CA certificates, and no shell, so
`docker exec … sh` does not work in it. To trust a private CA, mount a bundle
that has the system roots plus your CA:

```sh
docker run --rm -v "$PWD/bundle-with-my-ca.pem:/ca.pem:ro" -e SSL_CERT_FILE=/ca.pem \
  josebovet/tlschecker internal.example.com
```

## How to use

`tlschecker --help` lists every flag, with the exit codes at the end.

Hosts can be given as arguments, read from a file, or piped in — one or more
per line, with blank lines and `#` comments ignored:

```sh
➜ tlschecker example.com api.example.com:8443
➜ tlschecker --hosts-file hosts.txt
➜ kubectl get ingress -A \
    -o jsonpath='{range .items[*].spec.rules[*]}{.host}{"\n"}{end}' | tlschecker -
```

A `#` ignores the rest of its line, so have the command that makes a list print
one host per line: with several on a line, one value starting with `#` would
leave out every host after it. tlschecker warns when that seems to have
happened, but it cannot always tell. For the same reason, select only the fields
that hold hosts: `{..host}` would also match an annotation named `host`, which
can hold any text.

The summary table (the non-interactive default) shows `Host | Days left |
Issuer | Protocol | Revocation | Status` (plus `Grade` / `CT` when they ran);
`--wide` adds the hours left, the cipher suite and the key exchange. `-o text`
and `-o json`
(also `--output`) carry every field.

Shell completions: `tlschecker --completions bash|zsh|fish|elvish|powershell`,
e.g. `tlschecker --completions zsh > ~/.zfunc/_tlschecker`.

### Interactive dashboard

When run in an interactive terminal, tlschecker opens a live dashboard by
default. Hosts stream in as they are checked:

```sh
➜ tlschecker jpbd.dev expired.badssl.com google.com cloudflare.com
```

![Dashboard: fleet list and tally on the left, the selected host's detail pane on the right](/img/dashboard.webp)

**Fleet list.** Every host with its verdict, grade and time left:

- `✓` healthy · `⚠` warning · `✗` critical — the same status the summary
  table, JSON, Prometheus and the exit code report (see
  [*Status & exit codes*](#status--exit-codes)). A host that could not be
  checked has a magenta `⊘` and says why, e.g. `⊘ host (DNS)`: it says
  nothing about the certificate, so it never looks like a critical one.
- The time left ends each row (`52d`, `5h` under a day, `expired`): red when
  its expiry finding is critical, yellow when it is a warning, the same windows
  as the status (scaled to short-lived certificates, or `--min-validity`).
- A yellow `?` after the grade means a revocation or CT check you asked for
  could not reach a verdict (see *Not verified* below). It does not change the
  verdict: an unreachable OCSP responder or a crt.sh outage says nothing bad
  about the certificate.

The **Tally** below counts hosts per verdict, hosts that could not be checked
(and, while checks run, those still pending), and hosts with unverified checks.

The list widens with the terminal (a third of it, 36 to 56 columns), so long
names fit on a wide one. Below 72 columns it takes the whole width alone, and
`Enter` opens the host's report.

When there are more hosts than rows, the list's title shows which one is
selected (`3/40`) and a scrollbar runs down its right edge; a name too long for
the row ends in `…`, keeping its grade or why its check failed in sight.

**Sort, filter, search.** The list keeps the order the hosts were given in, so
rows stay put while results stream in. `s` sorts it by severity (critical,
warning, not checked, healthy, pending) and then by expiry (soonest first), `f`
shows only the hosts with a problem, and `/` narrows it to the names containing
what you type (`Enter` keeps the search, `Esc` drops it). A line above the list
says what is on, the title counts what is left (`3/12 of 40`), and the selection
stays on the same host. `Esc` clears a search or filter before it quits. Only
the list changes: the exit status, JSON and exports are unaffected.

**Detail pane.** For the selected host, top to bottom:

- **Findings** — every finding behind the host's status, as in the text
  output, marked by severity (`✗` critical, `⚠` warning, `·` info) and
  `(allowed)` when accepted with `--allow`. They take at most half the pane;
  past that, `… more · ⏎ shows all` points to the explorer.
- **Facts** — negotiated protocol, cipher and ALPN; issuer; key; `Revocation`
  (`Not revoked`, `Revoked (via CRL)`, `Unknown`, `Not checked · r to check`);
  `CT` (`Logged · <crt.sh link>`, `Not logged`, `Unknown` — shown once CT was
  checked); chain `Trust`; SHA-256 fingerprint.
- **Expiry gauge** — how much of the certificate's lifetime has elapsed.
- **Not verified** — why a requested revocation or CT check came back
  `Unknown`, e.g. `OCSP: http://ocsp.example: response signature verification
  failed; CRL: certificate lists no CRL distribution point`.
- **Grade**, with a gauge for each category that cost points.

On a short terminal each section is cut at its end, with `… more · ⏎ shows
all`, the facts first to stay.

**Certificate explorer.** Press `Enter` on a host for the full report: its
findings first, then subject and issuer (only the name attributes the
certificate has), validity, **Trust & Revocation** (self-signed, trust, revocation
and CT, with each failed OCSP responder / CRL distribution point on its own
`↳` line), certificate details (serial, fingerprints, key identifiers,
validation level, key usage, basic constraints), issuer and revocation URLs,
connection, SANs, embedded SCTs, the presented chain, the grade breakdown with
reasons, and scan results when `--scan` was used.

![Certificate explorer](/img/explorer.webp)

**Checks on demand.** Revocation and CT lookups are opt-in on the command line
because they cost network round trips — but you can run them from the
dashboard at any time for the selected host: `r` checks revocation (OCSP, then
CRL, against the chain already retrieved — no new TLS connection) and `c` looks
the certificate up in Certificate Transparency. The footer offers each one only
while the host has no definitive answer yet (never checked, or `Unknown`, so a
failed check can be retried). The pane shows `checking…` meanwhile; the verdict
and grade update when the result arrives, and a revocation found this way
counts toward the exit status.

**Keys:** the footer shows the main ones, as many as the terminal's width
allows; `?` lists them all, with what each mark means, and any key closes it.

| Key | Fleet list | Explorer |
|---|---|---|
| `j` / `k`, arrows | move | scroll |
| `PgUp` / `PgDn` | a page of hosts | page |
| `Space` | — | page down |
| `g` / `G` | first / last host | top / bottom |
| `Enter` | open the explorer | back |
| `/`, `f`, `s` | search, problems only, sort | — |
| `n` / `p` | — | next / previous host in the list |
| `Esc`, `Backspace` | `Esc` clears a search or filter, else quits | back |
| `r` / `c` | check revocation / CT for the selected host | same |
| `e` | export the chain as PEM | same |
| `?` | list every key and mark | same |
| `q`, `Ctrl+C` | quit | quit |

Press `e` on either screen to export the selected host's certificate chain as
PEM. The prompt is prefilled with a filename derived from the host (so
`https://example.com:8443` becomes `example.com.pem`); edit it as you like and
press `Enter` to write, or `Esc` to cancel (`Ctrl+U` clears the field, `Ctrl+W`
drops a path segment). An existing file is never
overwritten: the prompt stays open with the reason shown beneath the path, so
you can adjust the name and retry without retyping it. This is the interactive
equivalent of `--export-pem`.

The TUI requires an attached terminal. In Docker, that means using `-it` so the
container gets a pseudo-TTY and stdin. Without that, Docker will fall back to
the classic text output. The classic text outputs are also used automatically
whenever stdout is piped or redirected, and can always be forced with
`-o summary|json|text` or `--no-dashboard` (keeps the configured/`-o`
format) — so scripts, CI pipelines, and `tlschecker -o json | jq` behave
exactly as before.

### Status & exit codes

Every host gets one status — **Healthy**, **Warning** or **Critical** — computed
by a single function (`tlschecker::verdict::assess`). The summary table's
Status column, the text `Status:` line, the JSON `status` object, the dashboard,
the `tlschecker_verdict` Prometheus gauge and the exit code all read it, so
they always agree.

- **Critical** — every validating client rejects the certificate now or very
  soon, whatever trust store it uses.
- **Warning** — the outcome depends on the client or its trust store, or
  security is weakened. Private CAs are legitimate, so untrusted and
  self-signed certificates are Warning, not Critical.
- **Info** — reported, never affects the status.

The status is the highest severity among the host's findings (Healthy when
there are none):

| Finding | Code (`--allow`) | Severity | Label | Allowable |
|---|---|---|---|---|
| Certificate expired | `expired` | Critical | `EXPIRED` | no |
| Certificate revoked (OCSP/CRL) | `revoked` | Critical | `REVOKED` | no |
| Intermediate revoked (`--check-revocation`) | `intermediate-revoked` | Critical | `INTERMEDIATE REVOKED` | no |
| Inside the critical expiry window | `expires-soon` | Critical | `EXPIRES SOON` | no |
| Inside the warning expiry window | `expires-soon` | Warning | `EXPIRES SOON` | no |
| Not valid for the checked name | `hostname-mismatch` | Critical | `HOSTNAME MISMATCH` | yes |
| Self-signed certificate | `self-signed` | Warning | `SELF-SIGNED` | yes |
| Chain does not build to a system root | `untrusted` | Warning | `UNTRUSTED` | yes |
| Chain link not signed by its issuer | `invalid-chain-signature` | Warning | `INVALID CHAIN SIGNATURE` | yes |
| Issuer missing from the chain | `incomplete-chain` | Warning | `INCOMPLETE CHAIN` | yes |
| Chain not in issuer order | `invalid-chain-order` | Warning | `INVALID CHAIN ORDER` | yes |
| SHA-1 / MD5 / DSA signature | `weak-signature` | Warning | `WEAK ALGORITHM` | yes |
| Key too small (RSA < 2048, EC < 224 bits), or DSA | `weak-key` | Warning | `WEAK KEY` | yes |
| Intermediate expired or expiring | `expiring-intermediate` | Warning | `EXPIRING INTERMEDIATE` | yes |
| Obsolete protocol negotiated, or supported (`--scan`) | `weak-protocol` | Warning | `WEAK PROTOCOL` | yes |
| Weak cipher negotiated, or accepted (`--scan`) | `weak-cipher` | Warning | `WEAK CIPHER` | yes |
| Weak key exchange negotiated, or accepted (`--scan`) (DHE < 2048 bits or not a safe prime, ECDHE < 224 bits) | `weak-key-exchange` | Warning | `WEAK KEY EXCHANGE` | yes |
| RSA key exchange negotiated, or accepted (`--scan`) | `rsa-key-exchange` | Warning | `RSA KEY EXCHANGE` | yes |
| Issuance best-practice violation | `misissuance` | Warning | `MISISSUANCE` | yes |
| Not in public CT logs (`--ct-check`) | `not-in-ct` | Info | `NOT IN CT LOG` | yes |
| Key exchange not post-quantum (`--pq-check`) | `classical-key-exchange` | Info (Warning with `--require-pq`) | `NOT POST-QUANTUM` | yes |
| Quantum-vulnerable certificate key (`--crypto-transition`) | `quantum-vulnerable-key` | Info | `QUANTUM-VULNERABLE KEY` | yes |

**Never a finding**, at any level: a revocation or CT check that came back
`Unknown` (or was not requested), trust `Unknown` (no trust store), and the
grade. An unreachable OCSP responder or a crt.sh outage says nothing bad about
the certificate, and the grade measures configuration quality, not validity.

**Expiry windows** are "fewer than N" everywhere:

- Certificates with a lifetime of 90 days or more (Let's Encrypt's 90-day
  certificates included): Critical below 15 days left, Warning below 30.
- Shorter-lived certificates scale with their lifetime — Critical in its last
  sixth, Warning in its last third — with no step at 90 days:

  | Lifetime | Critical | Warning |
  |---|---|---|
  | ≥ 90 days | < 15 days | < 30 days |
  | 47 days | < 188 hours | < 376 hours |
  | 6 days | < 24 hours | < 48 hours |
  | 24 hours | < 4 hours | < 8 hours |

- `--min-validity N` (or `min_validity = N`) replaces the critical window with
  your own threshold: fewer than N days left is Critical. `0` leaves only
  expired certificates Critical. The warning window still applies.

**Exit codes:**

| Code | Name | When |
|---|---|---|
| 0 | OK | No checked host is at or above the `--fail-on` level, and every host was checked. With `--allow-unreachable`, unreachable hosts are tolerated as long as at least one host was checked. Also returned by `--help`, `--version`, `--generate-config`, and a dashboard quit while hosts were still pending (pending hosts are never errors). |
| 1 | Certificate problem | A checked host's status is at or above `--fail-on` (default `critical`). |
| 2 | Usage / config | Nothing was checked: invalid flags or values, a missing or unparsable config file, no hosts, a negative `min_validity`, a legacy `exit_code` other than 0 or 1, or `--connect-timeout` / `--concurrency` out of range. |
| 3 | Host(s) not checked | A host failed: DNS, connection, handshake, certificate retrieval, an internal error while checking it, or an invalid address. Unreachable hosts are exempt under `--allow-unreachable` when at least one host was checked; invalid addresses never are (they are a host-list typo, not a flaky network). |
| 4 | Internal | The run failed after it started, e.g. a dashboard terminal error. |

Precedence is 2 > 4 > 1 > 3 > 0: a definitive certificate problem is never
hidden behind a flaky-network code. The two controls are independent —
`--fail-on` decides only exit 1, `--allow-unreachable` only exit 3 — and a run
where hosts were attempted but none could be checked never exits 0. Every
non-zero exit is explained on stderr (stdout stays clean for `| jq`): the
findings that caused it, the counts, and the flag that changes the outcome.

**Controls:**

- `--fail-on critical|warning|never` (config `fail_on`) — the status that fails
  the run. `never` reports only; hosts that could not be checked still exit 3.
- `--allow <finding>` — accept one finding (comma-separated or repeated). It is
  still reported, marked `allowed`, but no longer affects the status or the exit
  code. `expired`, `revoked`, `intermediate-revoked` and `expires-soon` cannot
  be allowed: use
  `--fail-on never` to report them without failing, or `--min-validity` to tune
  the window.
- `--allow-unreachable` — do not exit 3 for hosts that cannot be reached, as
  long as at least one host was checked.

Recipes:

```sh
# CI gate (the default): fail on expired, revoked, wrong-name or expiring certs
tlschecker -o json example.com api.example.com

# Strict: also fail on self-signed, untrusted, chain defects, < 30 days left
tlschecker --fail-on warning example.com

# Report only (monitoring cron, Prometheus): never exit 1, ignore down hosts
tlschecker --fail-on never --allow-unreachable --prometheus example.com

# Private CA: trust your CA explicitly, or accept the finding
SSL_CERT_FILE=/etc/ssl/bundle-with-my-ca.pem tlschecker internal.example.com
tlschecker --allow untrusted internal.example.com
```

The severity table is part of the public contract: raising a severity, or
adding a Critical finding, is a breaking change; lowering a severity, or adding
a Warning or Info finding, is a minor change.

### JSON output

`-o json` prints one document with a schema version and one entry per host,
in input order — including hosts that could not be checked:

```json
{
  "schema_version": 1,
  "results": [
    {
      "input": "example.com:8443",
      "target": "example.com:8443",
      "host": "example.com",
      "port": 8443,
      "outcome": "checked",
      "error": null,
      "status": { "verdict": "warning", "findings": [
        { "code": "untrusted", "severity": "warning", "allowed": false,
          "message": "Certificate chain is not trusted: self-signed certificate" } ] },
      "connection": { "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                      "cipher_bits": 256, "alpn": null,
                      "key_exchange": { "method": "ml_kem", "group": "X25519MLKEM768",
                                        "bits": null, "post_quantum": true,
                                        "forward_secrecy": true } },
      "certificate": {
        "subject": { "common_name": "example.com", "organization": null, "...": "..." },
        "issuer": { "common_name": "Example CA", "organization": null, "country": null },
        "not_before": "2026-10-15T19:19:49Z", "not_after": "2027-05-03T19:19:49Z",
        "not_before_unix": 1792091989, "not_after_unix": 1809371989,
        "days_remaining": 199, "hours_remaining": 4794, "expired": false,
        "serial": "0B:C9:…", "version": 3, "signature_algorithm": "sha256WithRSAEncryption",
        "key": { "algorithm": "RSA", "bits": 2048 },
        "fingerprints": { "sha256": "FB:F0:…", "sha1": "2F:97:…" },
        "sans": ["example.com"],
        "trust": { "status": "untrusted", "reason": "self-signed certificate" },
        "revocation": { "status": "not_checked", "reason": null, "detail": null },
        "urls": { "ocsp": [], "ca_issuers": [], "crl": [] },
        "chain": [ { "subject": "example.com", "issuer": "Example CA",
                     "not_before": "…", "not_after": "…",
                     "key": { "algorithm": "RSA", "bits": 2048 },
                     "revocation": { "status": "not_checked", "reason": null, "detail": null },
                     "…": "…" } ],
        "…": "…"
      },
      "grade": null,
      "scan": null,
      "ct": null
    },
    {
      "input": "down.example.com",
      "target": "down.example.com",
      "host": "down.example.com",
      "port": 443,
      "outcome": "error",
      "error": { "kind": "dns", "message": "failed to lookup address information: …",
                 "hint": "DNS lookup failed: the host name does not resolve" },
      "status": null, "connection": null, "certificate": null,
      "grade": null, "scan": null, "ct": null
    }
  ]
}
```

- **Every key is always present.** A value that does not apply is `null`, never
  the string `"None"`; `grade`, `scan` and `ct` are `null` unless `--grade`,
  `--scan` or `--ct-check` produced them.
- **`outcome`** is `checked` or `error`. An error entry carries
  `error.kind` (`dns`, `connection`, `handshake`, `certificate`, `invalid`,
  `internal` or `error`), the raw `message`, and a plain-language `hint` for
  common errors (`null` otherwise); an invalid address has `null` `host`, `port`
  and `target`.
- **`target`** is how every output names the host: `host` on 443, `host:port`
  otherwise. `input` is exactly what you typed.
- **`status`** is the same verdict and findings the summary, dashboard,
  Prometheus and exit code use (see *Status & exit codes*).
- **Timestamps** are RFC 3339 UTC strings with the Unix seconds alongside;
  `chain` lists every certificate the server presented, leaf first, each with
  its own `key` (`null` if it could not be read), so a `weak-key` finding on an
  intermediate can be traced to its entry, and its own `revocation`: the
  leaf's repeats `certificate.revocation`, and a certificate that is not
  checked, such as a root, is `not_checked`.
- **`connection.key_exchange`** is the negotiated key exchange (see
  [*Post-quantum key exchange*](#post-quantum-key-exchange)): `method`
  (`ml_kem`, `ecdhe`, `dhe` or `rsa`), `group` as OpenSSL names it (`null` for
  TLS 1.2 DHE and RSA key transport), `bits` of the server's ephemeral key
  (`null` when unreadable, as for hybrid groups), and `post_quantum` /
  `forward_secrecy`. The whole object is `null` when it could not be determined.
- **`scan.timed_out`** (`--scan`) is `true` when the scan reached its 5-minute
  limit: what it lists is accepted, but some may be missing, and a version it
  did not get to has `tested: false`.
- **`scan.protocols[].ciphers_complete`** (`--scan`) says whether `ciphers` is
  the whole list for the suites the scan offers: `true` when the server
  refused the rest, `false` when a probe got no answer (even after one retry)
  or the server refused a ClientHello built by tlschecker even with a suite it
  takes, so a suite may be missing; `null` when the version is not supported.
- **`scan.protocols[].key_exchanges`** (`--scan`) lists the key exchanges the
  server accepted at that version, as objects of the same shape; `null` when
  they were not enumerated (only TLS 1.2 and 1.3 are, when supported).
  **`key_exchanges_complete`** says whether that is the whole list: `true`
  when the server refused the rest of the offer, `false` when a probe got no
  answer (even after one retry) or the listing ended early, so a key
  exchange may be missing; `null` with `key_exchanges`. TLS 1.2 behind an
  ECDSA-only certificate is always `false`: the certificate's curve must stay
  on offer, so the listing cannot end on a refusal.
- **Certificate text is exact** once parsed. In the raw document, control,
  bidirectional and invisible characters, and the first `#` of a `##`, are
  written as `\uXXXX`, so it is safe to view in a terminal or a CI log. (`jq`
  writes some of them back as they are.)
- **Stability:** from `schema_version` 1 on, changes are additive (new keys).
  Renaming, removing or retyping a key bumps the version.

```sh
# Hosts whose certificate expires within 30 days
tlschecker -o json --fail-on never --hosts-file hosts.txt \
  | jq -r '.results[] | select(.certificate.days_remaining < 30) | .target'

# Hosts that could not be checked, with the reason
tlschecker -o json --fail-on never --allow-unreachable --hosts-file hosts.txt \
  | jq -r '.results[] | select(.outcome == "error") | "\(.input): \(.error.message)"'
```

### Versioning

tlschecker follows [semantic versioning](https://semver.org) for its command
line: flags, exit codes, the severity table and the JSON schema change
incompatibly only in a major version. The Rust library API is not covered yet:
it may still change in 3.x minor releases until the crate is published on
crates.io.

## Examples

Using custom ports:
```sh
➜ tlschecker example.com:8443 secure-service.internal:9443
```

You can specify the port in three ways:
1. Using hostname:port format: `example.com:8443`
2. Using a full URL: `https://example.com:8443`
3. Using the default port (443) by just specifying the hostname: `example.com`

### Trust Validation

TLSChecker verifies that the presented certificate chain builds to a trusted root in your operating system's trust store, for a TLS server — the same authoritative check a browser performs. This runs automatically for every host (it is offline and adds no latency) and is reported as a `Trust:` line and, in JSON, as `certificate.trust` (`status` + `reason`):

- **Trusted**: the chain builds to a trusted root CA
- **Untrusted (reason)**: the chain does not verify — the reason is the underlying error, e.g. `self-signed certificate`, `unable to get local issuer certificate`, `certificate has expired`, or `unsuitable certificate purpose` for an intermediate or leaf whose extended key usage allows neither TLS servers nor any use, such as one limited to e-mail
- **Unknown**: no trust store could be built, so trust could not be determined (never reported as a problem)

The trusted roots are the system's CA bundle, from `SSL_CERT_FILE` or the usual places on macOS and Linux, and the directories of hashed certificates in `SSL_CERT_DIR` (see `openssl rehash`). A bundle or directory that is set but cannot be used is reported on stderr. Without either, as on Windows, the roots are Mozilla's root list, built into the binary (from the [webpki-root-certs](https://crates.io/crates/webpki-root-certs) crate, under the CDLA-Permissive-2.0 license), and on Windows also the certificates in the Windows root store that it allows for servers, so a CA installed there counts, even one that is not self-signed. Roots that Windows trusts only until a date, and those in its Disallowed store, are left out, but an intermediate in the Disallowed store is not refused. Windows downloads some roots only when its own validation needs them, so a root that Mozilla does not trust and Windows has not downloaded yet reads as untrusted.

An untrusted chain adds an `UNTRUSTED` finding (Warning: shown everywhere, fails the run only with `--fail-on warning`) and caps the configuration grade at C. Because verification happens *after* inspection, expired and self-signed certificates are still fully reported rather than rejected at the handshake.

To make hosts behind a private CA read as Trusted, point `SSL_CERT_FILE` at a bundle that contains the system roots plus your CA (it replaces the system bundle, so include both).

### Certificate Metadata

Every check also reports (offline, no extra flags) a set of certificate and
connection details:

- **ALPN** — the negotiated application protocol (`h2` / `http/1.1`).
- **Subject / Authority Key ID** — the SKI/AKI identifiers.
- **Validation Level** — `DV` / `OV` / `EV` / `IV`, derived from the CA/Browser-Forum policy OIDs.
- **Key Usage / Extended Key Usage / Basic Constraints** — what the certificate is authorized for.

It also raises `MISISSUANCE` warnings (Warning severity; they do *not* affect
the grade, so legitimate private/internal certificates are never penalized)
for issuance problems: a leaf asserting `CA:TRUE`, a missing `serverAuth` EKU, a
low-entropy serial, or an over-long (> 398-day) validity period. A chain link
whose signature does not cryptographically verify is reported separately as
`INVALID CHAIN SIGNATURE` and caps the grade at C.

### Certificate Revocation Checking

TLSChecker supports comprehensive certificate revocation checking via both OCSP (Online Certificate Status Protocol) and CRL (Certificate Revocation List). These features allow you to verify if a certificate has been revoked by its issuing Certificate Authority.

To enable revocation checking, use the `--check-revocation` flag:

```sh
➜ tlschecker --check-revocation jpbd.dev
```

#### How Revocation Checking Works

When you enable revocation checking, TLSChecker will:

1. First check certificate status via OCSP, which provides real-time revocation information
2. If OCSP doesn't provide a definitive answer, fall back to CRL checking
3. Report the certificate as revoked if either method indicates revocation
4. Check the intermediate certificates too, one at a time from the leaf up, CRL first: a CA's CRL is small, and it is downloaded once for every host whose chain has that intermediate. A revoked intermediate makes the host Critical (`intermediate-revoked`). When the chain is trusted, only the intermediates in the path to the trusted root are checked, alongside the leaf, as clients that trust it rely on no other; the root itself, and anything the server sent beyond it, such as a cross-signed copy of the root, is not checked. Otherwise, after the leaf, the issuer that the revocation check takes for each certificate is checked, one per level. Requests for the intermediates start at most 20 seconds after the first one is checked.

An OCSP response or a CRL counts only if it is signed by the certificate's issuer. For a certificate from a trusted CA, that is the issuer in the path to the trusted root; otherwise, the one in the chain the server presented, if it is a CA, so the status of a certificate whose chain is not trusted is only as reliable as that chain.

The revocation status is shown the same way in every output (summary, text, and the dashboard):
- **Not revoked**: confirmed by OCSP or CRL
- **Revoked**: the certificate has been revoked, with how or when when available, e.g. `Revoked (via CRL)`
- **Unknown**: the status could not be determined. The reason — each OCSP responder and CRL distribution point that failed — is shown in `text` output, in JSON as `certificate.revocation.detail`, and in the dashboard's *Not verified* block
- **Not checked**: revocation was not requested (the default without the flag; in the dashboard, press `r` to check the selected host), or, for a certificate in the chain, it is not one that clients rely on: the root, a copy of the leaf, or a certificate outside the path checked (see step 4 above)

Each intermediate's status is listed with it in the chain, in `text` output, in the dashboard's certificate explorer and in JSON as `certificate.chain[].revocation`.

Example with a revoked certificate:
```sh
➜ tlschecker --check-revocation revoked.badssl.com
```

#### Revocation Checking Methods

**OCSP (Online Certificate Status Protocol)**:
- Real-time check with the certificate authority
- Faster and more up-to-date than CRLs
- May not be supported by all certificate authorities
- A response that does not say when it expires counts for one day only, and a CRL that does not say so for seven days

**CRL (Certificate Revocation List)**:
- Downloads and checks the CA's published list of revoked certificates
- More widely supported than OCSP
- Lists may be larger and less frequently updated
- A certificate missing from a CRL counts as not revoked only if the CRL covers it. CRLs made for other certificates, or listing only recent changes or some revocation reasons, give `Unknown` unless they list the certificate

Note: Revocation checking requires network connections to OCSP responders and CRL distribution points, which adds some latency to the checks.

The URLs come from the certificate, so what they can cost is limited:

- Each request gets 10 seconds, response included. A CRL larger than 512 KiB may take longer, as long as it keeps arriving at 2 Mbit/s or more, and at most 25 seconds longer if the certificate is not from a trusted CA.
- Up to 4 OCSP responders and 4 CRL distribution points are queried per certificate, and for each kind no request starts after 20 seconds. URLs that are not HTTP (private CAs often list an LDAP one) are skipped and do not count.
- A CRL is refused above 16 MiB, or when parsing it could take more than 128 MiB of memory; an OCSP response is refused above 32 KiB. All checks share the memory for CRLs larger than 512 KiB and for parsed ones, so when many hosts have large, different CRLs, they may wait for each other.

They are also limited in where they lead, so that a public host cannot make tlschecker send requests to private services that the machine running it can reach:

- A certificate may lead to internal addresses (private networks, and the addresses of the machine itself) only if the host that presented it was checked at a private address, and to loopback addresses only if the host was checked at one. A private CA that serves its CRLs internally therefore needs no option for hosts at private addresses.
- If the CA has internal OCSP or CRL servers but a host was not checked at a private address, pass `--allow-internal-urls`. Internal hosts can be in this case, too: global IPv6 addresses do not count as private, nor do public IPv4 ranges that a company uses internally, nor `100.64.0.0/10` and `198.18.0.0/15`, which some VPN and proxy clients use as stand-ins for public hosts. The option applies to every host of the run, and does not open loopback addresses.
- For the same reason, internal services at global IPv6 addresses or in a public IPv4 range cannot be told from public ones: any certificate may lead to them.
- Link-local and reserved addresses, and the known metadata services of cloud providers, are never queried.
- Redirects follow the same rules. Behind an HTTP proxy, the proxy resolves host names, so it is the one that has to refuse internal ones.

A check that hits a limit reads `Unknown`, with the reason, like any other that could not be completed.

#### Prometheus Integration with Revocation Metrics

When using Prometheus integration, the revocation status is included in the metrics:

```sh
tlschecker --prometheus --prometheus-address http://localhost:9091 --check-revocation example.com
```

A `tlschecker_revocation_status` metric is exported with the following values:

- 0 = Not checked
- 1 = Good (not revoked)
- 2 = Unknown
- 3 = Revoked

##### Credentials

If the Push Gateway is behind basic authentication, pass the credentials in the environment:

```sh
export TLSCHECKER_PROMETHEUS_USERNAME=ci
export TLSCHECKER_PROMETHEUS_PASSWORD=…
tlschecker --prometheus --prometheus-address https://push.example.com example.com
```

They can also be part of the address (`https://ci:…@push.example.com`), with special characters percent-encoded, but then anyone who can list the machine's processes can read them. A variable that is set takes the place of what the address has. tlschecker leaves both out of its messages.

They are sent to whatever address is configured, and a `tlschecker.toml` in the current directory can configure it: do not export them where you run tlschecker inside directories you do not trust.

##### Metric labels and the push grouping key

Every pushed series carries only stable identity labels in the push **grouping key**: `job="tlschecker"` and `instance="<host>"` (`"<host>:<port>"` when the port is not 443, so two ports of one host never overwrite each other). This is deliberate — a `push_metrics` `PUT` replaces the series under its exact grouping key, so putting volatile values (grade, cipher, expired, …) in the key would leave the previous run's series orphaned in the gateway whenever one of those values changed.

Each host also gets `tlschecker_verdict` — its status as `0` healthy, `1` warning, `2` critical, by the same rules as the CLI status and exit code (including `--min-validity` and `--allow`). Alert on it to page on exactly what would fail a CI run:

```promql
tlschecker_verdict{job="tlschecker"} == 2
```

`tlschecker_findings` says why: for each finding code behind the host's status, the number of its findings, labelled `code` (as `--allow` takes it, e.g. `rsa-key-exchange`), `severity` (`info`, `warning` or `critical`, under the run's policy, so `--require-pq` makes `classical-key-exchange` a `warning`) and `allowed` (`true` when `--allow` accepted it). A host has one series per code it has, none when it has no findings, and a finding that is fixed is gone at the next push. It reads the same assessment as `tlschecker_verdict`, so the two always agree. Alert on one finding, or on hosts that are Warning or Critical for any reason but one:

```promql
tlschecker_findings{job="tlschecker", code="intermediate-revoked", allowed="false"} > 0

count by (instance) (tlschecker_findings{job="tlschecker", severity!="info", allowed="false", code!="rsa-key-exchange"}) > 0
```

Informational findings, such as `--crypto-transition`'s `quantum-vulnerable-key`, never change the status but are counted here too.

`tlschecker_below_min_validity` is unchanged: it is driven only by an explicit `--min-validity` and is `0` when that is unset.

`tlschecker_post_quantum_key_exchange` is `1` when the negotiated key exchange is post-quantum (ML-KEM) and `0` when it is classical; it is absent when the key exchange could not be determined.

With `--scan`, two more gauges say what the server *accepts*, not just what it negotiated:

- `tlschecker_post_quantum_supported` — `1` if the server accepts any post-quantum key exchange (the scan found one, or the connection negotiated one), `0` if it does not (no TLS 1.3, or TLS 1.3 groups enumerated with none post-quantum).
- `tlschecker_post_quantum_browser_group_supported` — the same, but only for `X25519MLKEM768`, the post-quantum group browsers offer.

Both are absent when that could not be established — TLS 1.3 groups not enumerated (an OpenSSL older than 3.2), a listing cut short because a probe got no answer even after a retry (`key_exchanges_complete: false` in the JSON), a scan that found no TLS 1.3 although the connection used it, or a build whose OpenSSL has no ML-KEM (older than 3.5; the release binaries have it): what was not seen is never reported as `0`. A `0` needs the server to have refused every remaining group with a TLS alert. A server that accepts the browser group but negotiates a classical one prefers the classical group:

```promql
tlschecker_post_quantum_browser_group_supported == 1 and on(instance) tlschecker_post_quantum_key_exchange == 0
```

`--scan` also exports `tlschecker_key_exchange_accepted` (`1`) for each key exchange the server accepts, labelled `protocol_version` (`TLSv1.2`/`TLSv1.3`), `key_exchange` (e.g. `ECDHE x25519`) and `post_quantum` (`true`/`false`). It is bounded by the groups the scan offers — a few series per host in practice, about 50 at most. `--require-pq` needs no metric of its own: it raises a classical key exchange to a warning in `tlschecker_verdict`.

Descriptive, changeable metadata therefore lives on a dedicated info metric, `tlschecker_certificate_info` (constant value `1`), with labels `cipher`, `cipher_protocol_version`, `issuer` (the issuer's organization, else its common name, as in the summary table), `grade` (`N/A` when grading did not run) and `key_exchange` (e.g. `X25519MLKEM768 (post-quantum)`, `N/A` when unknown). Join it to the numeric metrics on `instance` in your queries, e.g.:

```promql
tlschecker_days_before_expired * on(instance) group_left(grade, issuer) tlschecker_certificate_info
```

To try the export locally, [`example/monitoring/`](example/monitoring/) starts a Pushgateway, Prometheus and Grafana with the [example dashboard](example/grafana-dashboard.json) provisioned (`docker compose up -d`, then push to `http://localhost:9091`).

### Connection Timeout

Each host gets 30 seconds to connect and complete the TLS handshake by default. Use `--connect-timeout` to change that budget (1–3600 seconds):

```sh
➜ tlschecker --connect-timeout 5 example.com internal.example.com
```

The value is one budget for **connecting to a host** — shared across every address the hostname resolves to — **and its TLS handshake**, however slowly the server answers. (A server that rejects the handshake is tried once more with legacy protocols enabled, with a budget of its own.) Because each check occupies a worker thread, lowering it keeps a large host list moving when some hosts are unreachable; raise it for slow links.

It is deliberately named for what it bounds: it does **not** cap the whole check. `--check-revocation` (OCSP and each CRL distribution point) and `--ct-check` keep their own separate timeouts, and `--scan`, which performs on the order of a hundred connections, gives each at most 10 seconds regardless of this setting and stops after 5 minutes per host (see [*TLS Protocol & Cipher Scanning*](#tls-protocol--cipher-scanning)). Note that lowering the timeout can make `--scan` report a protocol as unsupported when the probe merely timed out.

### Concurrency

Hosts are checked 32 at a time by default. Use `--concurrency` to change that (1–128):

```sh
➜ tlschecker --concurrency 64 --hosts-file hosts.txt
```

A check spends its time waiting on the network, not the CPU, so the default does not depend on the machine's cores: a container limited to a single CPU checks as many hosts at once as a large server. Raise it for large host lists; lower it to go easy on a shared network or on many hosts behind a single address.

With `--check-revocation`, hosts whose certificates name the same CRL distribution point share one download of it, and all checks share one memory allowance for CRLs (192 MiB with the default `--concurrency`, downloads included), so checking many hosts at once does not multiply memory use.

Hostnames that resolve to several addresses (an A and a AAAA record, or a pool of load-balanced servers) are tried **in resolution order until one accepts**, so a host that is up on one of its addresses is not reported as unreachable just because the first address it resolves to is not. This matters most on IPv4-only networks whose resolver still returns AAAA records.

### Certificate Fingerprints

Every check reports the SHA-256 and SHA-1 fingerprints of the leaf certificate (colon-separated uppercase hex, the same format as browsers and `openssl x509 -fingerprint`). They appear in `text` and `json` output and are useful for certificate pinning and comparison.

### Exporting the Certificate Chain (PEM)

Use `--export-pem` to print the presented certificate chain (leaf first, followed by any intermediates the server sent) as PEM instead of the normal report:

```sh
➜ tlschecker --export-pem example.com > example.pem
```

This works for multiple hosts too; each host's chain is printed in sequence.

### TLS Protocol & Cipher Scanning

By default tlschecker reports only the protocol and cipher that were negotiated for a single connection. With `--scan` it actively probes the server to enumerate **every** TLS protocol version (SSLv3 through TLS 1.3), the cipher suites accepted at each version, and at TLS 1.2 and 1.3 the key exchanges it accepts:

```sh
➜ tlschecker --scan -o text cloudflare.com
...
Supported Key Exchanges:
  TLSv1.2:
    - ECDHE x25519
    - ECDHE secp256r1
    - RSA (no forward secrecy)
  TLSv1.3:
    - X25519MLKEM768 (post-quantum)
    - ECDHE x25519
    - ECDHE secp256r1
    - ECDHE secp384r1
    - ECDHE secp521r1
```

The key exchanges are every group the server takes at TLS 1.3 (post-quantum, elliptic-curve and finite-field), and at TLS 1.2 every elliptic curve (including the legacy ones under 224 bits), then DHE with the size of the server's group and RSA key transport. Each group is found by offering all of them, noting the one the server picks and offering the rest again, so the cost is one handshake per accepted group, plus one. DHE is probed offering no finite-field group, as an older client would, so a server that negotiates `ffdhe2048` with modern clients still shows the group it gives the rest. A TLS 1.2 server with only an ECDSA certificate needs its certificate's curve kept on offer; if it also imposes its own curve order, its TLS 1.2 list can be incomplete. A group the linked OpenSSL cannot offer is never listed, and listing needs OpenSSL 3.2 or later (the vendored build is 3.6).

The cipher suites are found the same way, among every suite the linked OpenSSL has, and the CAMELLIA, SEED and IDEA ones, except those that need a pre-shared key or a password. Those that need an ECDSA certificate are offered apart, because a server may choose its certificate before the suite. Weak suites (every RC4, 3DES, DES, EXPORT, NULL and anonymous suite OpenSSL has or had, except those that need a pre-shared key, a password or Kerberos) are offered in a ClientHello tlschecker builds itself, because the vendored OpenSSL is built without RC4 and 3DES, and no OpenSSL since 1.1.0 has DES or the EXPORT suites; the server's ServerHello says which suite it takes, so that handshake is never finished. A version counts as supported once the server chooses a suite at it, also when it takes only weak ones, or then ends the handshake because it wants a client certificate. The weak suites go last, NULL, anonymous and EXPORT ones after the rest, because a firewall may block whoever offers them; if one of those offers is met with silence, no more are made and the list is marked as possibly incomplete. A probe that gets no answer is tried once more; if it still gets none, or the server refuses the ClientHello built here even with a suite it takes, the version reads `supported (the cipher list may be incomplete)` (`ciphers_complete: false` in JSON, and a warning on stderr): the suites listed are accepted, but others may be too.

Because this performs many short handshakes, it is slower than a normal check. Results are included in `text`, `json` and the dashboard's explorer.

A scan stops after 5 minutes, so a server that stalls every connection cannot hold up the run. What it found until then is still reported and graded, marked `(may be incomplete: the scan ran out of time)` (`scan.timed_out` in JSON); versions it did not get to read `not tested`, not `not supported`.

`--scan` implies `--grade` (the scan is surfaced through the grade, including in the summary table). Scan results feed the analysis: supporting an obsolete/deprecated protocol or accepting a weak cipher or a weak key exchange produces security warnings (see below) and lowers the grade. This makes the grade reflect the server's *full* posture rather than only the single negotiated connection (e.g. a server that negotiates TLS 1.3 but still allows TLS 1.0 will no longer score an A).

### Embedded SCTs (offline Certificate Transparency)

Every check also reads the leaf's **embedded Signed Certificate Timestamps** (SCTs) — the signed promises a CA receives when it submits a certificate to Certificate Transparency logs (RFC 6962). Their presence is offline proof that the certificate was submitted to CT, and unlike the `--ct-check` lookup below it needs **no network** and is always on:

```sh
➜ tlschecker -o text example.com
...
Embedded SCTs (Certificate Transparency): 2
  - log cb38f715897c84a1445f5bc1ddfbc96ef29a59cd470a690585b0cb14c31458e7 at 2026-05-18T19:35:22Z
  - log d809553b944f7affc816196f944f85abb0f8fc5e8755260f15d12e72bb454b14 at 2026-05-18T19:35:22Z
```

SCTs appear in `text` and `json` output only when present. They complement `--ct-check`: the lookup confirms *inclusion* against crt.sh, while embedded SCTs prove *submission* and stay available even when crt.sh is unreachable — so a `--ct-check` result of `Unknown` will note any embedded SCTs as offline evidence.

### Certificate Transparency Lookup

Modern browsers reject publicly-trusted certificates that are not logged in [Certificate Transparency](https://certificate.transparency.dev/) logs, and the same logs are what defenders watch for mis-issuance. With `--ct-check`, tlschecker looks the presented leaf up in public CT logs via [crt.sh](https://crt.sh), matched by its SHA-256 fingerprint (an exact, per-certificate lookup):

```sh
➜ tlschecker --ct-check example.com
```

This performs a network request to an external service (crt.sh), so it is opt-in and adds latency. The result is **tri-state**, like revocation status:

- **Logged** — the exact certificate was found in CT. The `text`/`json` output include a direct `crt.sh` link; the summary table shows `✓`.
- **Not logged** — crt.sh has no record of the certificate *and* it carries no embedded SCTs, so absence from CT is plausible. Reported as an informational `NOT IN CT LOG` finding (see below) and shown as `✗` in the summary. A publicly-trusted certificate that is not logged will be rejected by modern browsers.
- **Unknown** — crt.sh was unreachable or rate-limited, or it has no record of a certificate that carries embedded SCTs (crt.sh is an aggregator and misses some certificates the logs do include), so the status could not be determined (`?` in the summary). This is kept distinct from "not logged" so an outage is never mistaken for a problem. The reason — together with any embedded-SCT evidence — is logged to **stderr** (stdout stays clean for `… -o json | jq`), kept in JSON as `ct.detail`, and shown in `text` output and the dashboard.

When `--ct-check` is used, the summary table gains a `CT` column (`✓`/`✗`/`?`); without it the column is hidden. Being absent from CT does **not** affect the status or the grade — many legitimate internal/private certificates are intentionally absent from public CT logs, so what that means is left to you rather than the grade.

### Post-quantum key exchange

Every check reports the key exchange the connection negotiated, read from the
connection itself rather than guessed from the cipher suite name (a TLS 1.3
suite such as `TLS_AES_256_GCM_SHA384` does not name one):

```sh
➜ tlschecker -o text google.com
...
Protocol: TLSv1.3
Key exchange: X25519MLKEM768 (post-quantum)
```

It is shown in `text` output, the dashboard, `--wide`'s Key Exchange column,
JSON (`connection.key_exchange`) and Prometheus. The forms are:

- `X25519MLKEM768 (post-quantum)`: a group that includes ML-KEM (FIPS 203),
  here the hybrid with X25519 that browsers and large sites deploy. It protects
  the session key against "harvest now, decrypt later": traffic recorded today
  stays confidential once a quantum computer can break classical key exchange.
- `ECDHE x25519`, `ECDHE secp384r1`, `DHE ffdhe2048`, `DHE 2048-bit`:
  classical, with forward secrecy.
- `RSA (no forward secrecy)`: RSA key transport (TLS 1.2 and earlier); anyone
  who later obtains the certificate's private key can decrypt recorded traffic.
- `unknown`: OpenSSL did not report enough to tell. Never a finding.

tlschecker offers the post-quantum hybrid first, as current browsers do, so a
server that supports it is reported as post-quantum. A server that supports
post-quantum only through a group browsers do not offer (`SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`, `MLKEM1024`), and also accepts a classical one, is
reported as classical, since that is what browsers get; one that accepts
nothing else is still checked, by a retry that offers every group, and is
reported as post-quantum. Certificate signatures are
classical everywhere; they are not part of this check, since a signature is
verified when the connection is made and recording traffic gains nothing
against it.

A DHE group under 2048 bits (or a curve under 224 bits) is always a
`WEAK KEY EXCHANGE` finding (Warning) and caps the grade at C, and so is a DHE
group of any size whose modulus is not a safe prime: the FIPS 186-type
parameters of RFC 5114 (IKE groups 22–24) or `openssl dhparam -dsaparam`,
which NIST disallows for key establishment; with `--scan`,
so is one the server accepts but did not negotiate. With `--pq-check`, a classical key exchange is also
listed as an informational `NOT POST-QUANTUM` finding, to see which hosts still
need to move:

```sh
➜ tlschecker --pq-check --hosts-file hosts.txt
```

The finding says what stands in the way when it can tell:

- `post-quantum key exchange needs TLS 1.3, and the connection used TLSv1.2`:
  every post-quantum group is TLS 1.3 only, so enable TLS 1.3 first.
- With `--scan` as well, `the server also accepts X25519MLKEM768 but prefers
  the classical group`: move `X25519MLKEM768` ahead of the classical groups in
  the server's group preference.
- With `--scan` as well, `the server also accepts SecP384r1MLKEM1024, which
  browsers do not offer`: enable `X25519MLKEM768`.

Like `not-in-ct`, it affects neither the status nor the grade unless you
require it (below): post-quantum key exchange is still being rolled out, so its
absence says where a host stands, not that it is misconfigured.

To hold a fleet to post-quantum key exchange, `--require-pq` (which implies
`--pq-check`) makes the finding a Warning, so `--fail-on warning` fails the
run on any host that is not post-quantum yet:

```sh
➜ tlschecker --require-pq --fail-on warning --hosts-file hosts.txt
```

`--allow classical-key-exchange` still accepts it for a host you cannot move
yet. A key exchange tlschecker could not identify is never a finding, so it
cannot fail the run either; such hosts are counted in a note on stderr. The
grade is unchanged.

### Quantum-vulnerable certificate keys

NIST's [Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions)
page (December 2026, superseding SP 800-131A and NIST IR 8547) sets dates for
the public-key algorithms a quantum computer could break, signatures included.
`--crypto-transition` lists the leaf's and the intermediates' keys as
informational `QUANTUM-VULNERABLE KEY` findings, with the status NIST gives
them:

| Key | NIST status |
|---|---|
| P-224, P-256, Ed25519 (curves below 384 bits) | deprecated now, disallowed for new signatures after 2027-12-31 |
| RSA 2048 bits or more, P-384, P-521, Ed448 | acceptable through 2028-12-31, then deprecated; planned to be disallowed after 2032-12-31 |

```sh
➜ tlschecker --crypto-transition --hosts-file hosts.txt
```

Verifying what was signed before stays allowed. Public certificates are still
classical everywhere, so nearly every host has such a finding: it says how
long a key may stay in use, not that it is misconfigured, and it affects
neither the status nor the grade. A self-signed root the server sends is not
listed, since clients use their own copy, and a key already reported as weak
(RSA under 2048 bits, DSA) is left to that finding. The key exchange is the
other half: `--pq-check` above. NIST accepts a classical key exchange as one
input to a hybrid with ML-KEM, such as `X25519MLKEM768`.

### Security Warnings

In addition to revocation and grading, tlschecker surfaces certificate problems as security warnings in all output formats. Each is a finding with a severity (see [*Status & exit codes*](#status--exit-codes)):

- **Hostname mismatch** (Critical) — the certificate is not valid for the hostname you checked (no matching SAN, with wildcard support, or Common Name)
- **Untrusted** (Warning) — the chain does not build to a system root (see *Trust Validation*)
- **Weak signature algorithm** (Warning) — the certificate or an intermediate is signed with SHA-1, MD5 or DSA (a root the server sends is not checked: clients never verify a trust anchor's own signature)
- **Weak key** (Warning) — the certificate or an intermediate has an RSA key under 2048 bits, an EC key under 224 bits, or a DSA key of any size (FIPS 186-5 no longer approves DSA for signatures); caps the grade at C. A root the server sends is not checked, since clients use their own copy
- **Incomplete chain** (Warning) — the certificate's issuer was not found in the presented chain
- **Invalid chain order** (Warning) — the chain is not in issuer order (each certificate should be followed by the one that issued it)
- **Invalid chain signature** (Warning) — a presented certificate is not validly signed by the issuer found for it in the chain (forged or corrupted certificate); caps the grade at C
- **Expiring intermediate** (Warning) — an intermediate certificate in the chain has expired or expires within 30 days
- **Weak protocol** (Warning) — the connection negotiated an obsolete (SSLv3) or deprecated (TLS 1.0/1.1) protocol version, or, with `--scan`, the server still supports one
- **Weak cipher** (Warning) — the connection negotiated a weak cipher suite (RC4, DES/3DES, NULL, EXPORT, anonymous, ...), or, with `--scan`, the server accepts one
- **Weak key exchange** (Warning) — the connection negotiated a DHE group under 2048 bits (Logjam-era parameters) or whose modulus is not a safe prime (RFC 5114 and other FIPS 186-type parameters), or an elliptic curve under 224 bits, or, with `--scan`, the server accepts one; caps the grade at C
- **RSA key exchange** (Warning) — the connection negotiated RSA key exchange (TLS 1.2 `TLS_RSA_*` suites such as `AES128-GCM-SHA256`), or, with `--scan`, the server accepts it: no forward secrecy, and RSAES-PKCS1-v1_5 key transport, which NIST disallows and RFC 9325 says not to negotiate. Negotiated, it caps the grade at C; merely accepted, it does not, since modern clients get forward secrecy from such a server
- **Misissuance** (Warning) — the leaf deviates from issuance best practice (see *Certificate Metadata*)
- **Not in CT log** (Info, `--ct-check`) — the presented certificate was not found in any public Certificate Transparency log
- **Not post-quantum** (Info, `--pq-check`; Warning with `--require-pq`) — the negotiated key exchange is classical (see *Post-quantum key exchange*)
- **Quantum-vulnerable key** (Info, `--crypto-transition`) — the certificate or an intermediate has a key a quantum computer could break, with NIST's transition dates (see *Quantum-vulnerable certificate keys*)

A hostname mismatch, an untrusted chain, an invalid chain signature, a weak key, a weak key exchange (scanned or negotiated), a negotiated RSA key exchange, support for an obsolete protocol (SSLv3/TLS 1.0), or acceptance of a weak cipher (scanned or negotiated) each cap the TLS grade at C, the same as a self-signed certificate.

### Troubleshooting Connection Issues

A host that cannot be checked is reported on stderr as one line, with the
common errors explained in plain language:

```
error: example.com:8080: the port does not speak TLS (plain HTTP or another protocol?)
error: 10.0.0.5: connection refused (nothing is listening on that port)
error: typo.example: DNS lookup failed: the host name does not resolve
```

| Message | What to check |
|---|---|
| `DNS lookup failed` | Spelling of the hostname, your DNS configuration; try the IP address |
| `connection refused` | That a TLS service listens on that port; firewalls |
| `timed out` | Network path and firewalls; raise `--connect-timeout` for slow links |
| `the port does not speak TLS` | The port: e.g. `:80` is plain HTTP — use the TLS port |
| `no TLS version in common` / `rejected the TLS handshake` | The server only offers protocols or ciphers too old (or too new) for a handshake |
| `requires a client certificate` | The service uses mutual TLS |
| `does not recognize this hostname (SNI)` | The name you checked is not configured on that server |

Add `-v` to also see the raw error (OpenSSL's error stack or the OS error) and
informational messages, `-vv` for debug output, or `-q` to show errors only.
`RUST_LOG` (e.g. `RUST_LOG=debug` or `RUST_LOG=tlschecker=debug,reqwest=warn`)
overrides both. Colours are used only when stderr is a terminal and
[`NO_COLOR`](https://no-color.org) is not set. In JSON output, the same
explanation is `error.hint` next to the raw `error.message`.

Names and URLs in a certificate are whatever the server's operator put there.
Text, summary and stderr output show control, bidirectional and invisible
characters in them escaped (`\n`, `\u{1b}`), and `##` as `\u{23}#`, so a
certificate cannot add lines to a report, send escape sequences to your
terminal or run a CI workflow command. The summary table cuts issuer names at
64 characters.

### Configuration File Support

You can use a TOML configuration file to check multiple hosts. Create a file like `tlschecker.toml`:

```toml
hosts = [
    "example.com",
    "example.com:8443",
    "secure-service.internal:9443",
]

# Optional settings
output = "summary"
fail_on = "critical"   # or "warning", "never"
check_revocation = true
grade = false
min_validity = 30

[prometheus]
enabled = false
address = "http://localhost:9091"
```

You can also generate a commented example with `tlschecker --generate-config`.

Then run TLSChecker with the config file:

```sh
➜ tlschecker -c example-tlschecker.toml
```

See [tlschecker-example.toml](tlschecker-example.toml) for a complete configuration example.
