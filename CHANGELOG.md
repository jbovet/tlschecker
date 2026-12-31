# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Prometheus gets `tlschecker_findings`, the findings behind each host's
  status: one series per finding code (as `--allow` takes it), labelled with
  its `severity` under the run's policy and whether `--allow` accepted it, so
  an alert or a dashboard can say why a host is Warning or Critical, or leave
  one finding out. Informational findings are counted too. The example
  alerts add one for a revoked intermediate and name the findings in
  `TLSHostCritical` and `TLSHostWarning`; the example Grafana dashboard adds a
  *Findings* row (counts by severity, hosts per finding, findings by host)
  and shows RSA key exchange in orange. `tlschecker_revocation_status`'s help
  text now gives its values. With `--scan`, many hosts that were Healthy are
  Warning in 3.4.0 because they still accept RSA key exchange
  (`rsa-key-exchange`, below): `tlschecker_findings{code="rsa-key-exchange"}`
  tells them apart, and `--allow rsa-key-exchange` leaves it out (#324).
- `n` and `p` in the dashboard's certificate explorer open the next and
  previous host in the list as it was shown (sorted, filtered, searched)
  when the explorer opened, without going back to it, so results arriving
  meanwhile cannot make them skip a host; the explorer's title says where
  the host is (`· 3/12`).
- Each row of the dashboard's fleet list ends with the certificate's time
  left (`52d`, `5h` under a day, `expired`), red or yellow when its expiry
  finding is critical or a warning, so the next certificate to renew can be
  seen without opening every host.
- The dashboard's fleet list can be sorted, filtered and searched: `s`
  sorts it by severity and then by expiry, `f` shows only hosts with a
  problem (a warning, a critical finding, or no check), and `/` narrows it
  to the names containing what is typed. The selection stays on the same
  host, a line above the list says what is on, and `Esc` clears a search or
  filter before it quits. Only the list changes, not the exit status, JSON
  or exports.
- RSA key exchange is an `rsa-key-exchange` finding (Warning), negotiated or,
  with `--scan`, accepted: TLS 1.2 `TLS_RSA_*` suites have no forward secrecy
  and use RSAES-PKCS1-v1_5 key transport, which NIST disallows and RFC 9325
  says not to negotiate. Such a host used to be Healthy. Negotiated, it also
  caps the grade at C (a server with a trusted certificate was a B); a server
  that only accepts it keeps its grade (#313).
- `--crypto-transition` lists the leaf's and the intermediates' keys a quantum
  computer could break as informational `quantum-vulnerable-key` findings,
  with the status NIST's Cryptographic Algorithm Transitions page (December
  2026) gives them: P-224, P-256 and Ed25519 deprecated now and disallowed for
  new signatures after 2027-12-31; RSA, P-384, P-521 and Ed448 deprecated
  after 2028-12-31 and planned to be disallowed after 2032-12-31. It affects
  neither the status nor the grade (#307).
- A DHE group whose modulus is not a safe prime is a `weak-key-exchange`
  finding (Warning, grade capped at C) whatever its size, negotiated or, with
  `--scan`, accepted: the FIPS 186-type parameters of RFC 5114 (IKE groups 22,
  23 and 24, named in the message) or of `openssl dhparam -dsaparam`, which
  NIST disallows and the USG's statement on post-quantum cryptography lists
  among the algorithms to replace first. A 2048-bit RFC 5114 group used to
  read as a sound one (#305).

### Changed

- The dashboard's fleet list widens with the terminal, a third of it from 36
  to 56 columns, so long host names fit on a wide one; below 72 columns, where
  list and detail pane squeezed each other unreadable, the list takes the
  whole width and `Enter` opens the host's report.
- The dashboard's detail pane lists the findings first, taking at most half
  of it, then the facts; the grade gets a gauge only for the categories that
  cost points, so a host with nothing to fix no longer fills the pane with
  full bars; and an unchecked revocation reads `Not checked · r to check`.
- The dashboard's certificate explorer lists the findings first, right under
  the verdict, instead of after some 70 lines of facts, and leaves out the
  name attributes a certificate does not have rather than listing them as
  `None`; an absent Common Name reads `(none)`.
- In the dashboard, a host that could not be checked has a magenta `⊘`
  rather than the red `✗` of a critical one, in the fleet list, the detail
  pane (whose title says "Not checked") and the explorer, and the Tally
  counts critical and failed hosts on lines of their own. An unreachable
  host says nothing about its certificate, and a revoked one no longer
  hides among them.
- A DSA key is a `weak-key` finding whatever its size, and a DSA signature
  (`dsa_with_SHA256`, …) a `weak-signature` one: FIPS 186-5 no longer
  approves DSA for signatures, and the USG's statement on post-quantum
  cryptography lists it among the algorithms to replace first. Both are
  Warnings and cap the grade at C, as for a DSA key under 2048 bits until
  now (#306).

### Fixed

- The dashboard's footer no longer runs off an 80-column terminal (it ended
  in `q qui`): it shows the hints that fit, dropping the least needed first,
  and always `? help` and `q quit`. `?` opens an overlay listing every key on
  both screens and what each mark means; any key closes it.
- A server that resets or closes the connection before answering the
  ClientHello is retried once with a smaller one, the key share on X25519
  alone. OpenSSL 3.5's default ClientHello has a key share for
  `X25519MLKEM768` as well, which takes it past one TCP segment, and some
  servers reset that: `expired.badssl.com` failed about one check in four
  with exit 3. A server that prefers ML-KEM still negotiates it, through a
  HelloRetryRequest; when the retry gets X25519 at TLS 1.3 instead,
  tlschecker warns that browsers may get a post-quantum key exchange. The
  legacy retry recovers the same way (#316).
- The dashboard's fleet list says where the selection is (`3/40`) and
  shows a scrollbar when there are more hosts than rows, so a host below
  the bottom no longer looks missing, and a name too long for its row ends
  in `…` with its grade or failure still in sight. `PgUp`/`PgDn` move the
  selection a page, and in the explorer they and `Space` now move a page
  of the terminal's height instead of 10 lines.
- The dashboard lists every finding behind a host's status. It listed only
  the security warnings, so a revoked, expired or soon-expiring certificate,
  a revoked intermediate or a self-signed certificate showed Critical or
  Warning with nothing to say why. The section is now "Findings", as in the
  text output.
- The dashboard's certificate explorer wraps long lines instead of cutting
  them at the terminal's edge: finding messages, a failed host's error,
  fingerprints, key ids and URLs now continue under their value. It stays
  on its last page when the terminal is widened.
- A server with only a DSA certificate can be checked and scanned. Neither
  attempt offered the DSS cipher suites, which OpenSSL's default list leaves
  out, so such a server failed as "no protocol or cipher suite in common"
  (exit 3). The retry, and the scan's first offer at each version below
  TLS 1.3, now add them after the defaults, so no other server negotiates
  differently (#306).
- Text output and the dashboard give the certificate's X.509 version, 3, as
  the JSON does; they showed OpenSSL's value, which counts from 0, so a v3
  certificate read as version 2.
- In text output, the chain's fields are no longer in quotes, and the chain is
  headed "Certificate chain (as presented)": it lists the leaf too, so it was
  not only "Additional Certificates". "Subject Name :" lost its stray space.
- `--help` says that `--wide` also adds the key exchange column.

## [3.3.0] - 2026-12-31

Mostly security fixes, from a review of what a checked host can make
tlschecker do: forge lines in its output, hold up a run, exhaust its memory,
send requests to private services, or have a revoked certificate read as good.
`--check-revocation` now checks the intermediate certificates too, and a
revoked one is a new Critical finding that makes the run exit 1 (see
Breaking). Chain trust is now checked on Windows, and `--scan` asks for the
weak cipher suites it could never offer before. After upgrading, expect more
findings: with `--scan`, hosts that still take 3DES, google.com among them,
get the weak cipher finding, and on Windows an untrusted chain is now a
Warning. The Docker image is distroless and is also published to the GitHub
registry. The JSON is still `schema_version` 1, with new keys only.

### Security

- Credentials in the Push Gateway's address are no longer printed (#272). A
  push that failed, as with a wrong password, logged the whole URL. So did an
  error in the configuration file at that line: no line is quoted now if the
  file has an `@`. And so did giving the address by mistake to `--prometheus`,
  which takes no value, or to another option. The credentials can now be given
  in the environment instead, as `TLSCHECKER_PROMETHEUS_USERNAME` and
  `TLSCHECKER_PROMETHEUS_PASSWORD`. If your gateway needs them, check the logs
  of past runs, and change the password if they show it.
- `--check-revocation` now checks the intermediate certificates too (#270).
  Each one is checked against its own issuer, one at a time from the leaf up,
  and from its CRL first, which is downloaded once for every host that
  presents it. A trusted chain has only the intermediates in its path to the
  trusted root checked, alongside the leaf; a chain that is not trusted, the
  issuer that the revocation check takes at each level, after the leaf. No
  request for them starts more than 20 seconds after the first is checked.
  Each status is listed with its certificate in the chain: in text output, in
  the dashboard's explorer and in JSON as the new key
  `certificate.chain[].revocation`. The dashboard's `r` checks them too.
- Certificate names, SANs and URLs were printed with their control characters
  intact, so a checked host could forge report lines about other hosts, send
  escape sequences to the terminal, or issue workflow commands in a CI log.
  They are now escaped (`\n`, `\u{1b}`), together with Unicode bidirectional
  controls, invisible characters and the `##` that starts a CI command in the
  middle of a line, in text and summary output (#258) and on stderr (#267).
  JSON writes them as `\uXXXX` (#275); the parsed values are unchanged. The
  exit code, the JSON verdicts and the dashboard's terminal were not affected.
- An issuer name can no longer imitate extra columns in the summary table, or
  widen every row: it is cut at 64 characters there. Text and JSON output have
  the full name.
- A value in the configuration file can no longer start a line of its own in
  the error that rejects it.
- A server that sends its handshake a byte at a time can no longer hold up a
  run. `--connect-timeout` now bounds the whole connection and TLS handshake;
  the handshake used to be bounded only between reads, so one slow host could
  withhold the report, the metrics and the exit code of every other (#259).
- The same applies to each `--scan` connection, and a scan now stops after 5
  minutes per host (#265). It keeps what it found and says that it may be
  incomplete: in text, in the dashboard, on stderr and in the new JSON key
  `scan.timed_out`. Versions it did not get to are `not tested`.
- With `--check-revocation`, a server could hold up a run with a certificate
  pointing to an OCSP responder or CRL that answers slowly, or to many of them.
  The 10 seconds each request gets now include the whole response and the DNS
  lookup, with more time only for a CRL larger than 512 KiB that keeps arriving
  at 2 Mbit/s or more (#264). A certificate gets at most 4 requests of each
  kind, none starting after 20 seconds (#266).
- CRLs can no longer exhaust memory (#263). One built for it takes over 50
  times its size once parsed, and every worker could be parsing one. The
  memory a CRL needs is now estimated before parsing it, and all checks share
  192 MiB, downloads included. The largest CRL accepted goes from 32 to 16 MiB,
  and the largest OCSP response from 256 to 32 KiB; the largest found among
  public CAs were 9.3 MB and 7 KB. The example CronJob now has a memory limit
  of 512Mi.
- A public host could make tlschecker send requests to private services that
  the machine running it can reach, by naming them as the OCSP responder (#262)
  or the CRL (#260) of a certificate, even a self-signed one, or by redirecting
  to them. A certificate may now lead to internal addresses only if the host
  that presented it was checked at a private address, to loopback addresses
  only if the host was checked at one, and never to link-local addresses or
  known cloud metadata services. If a CA has internal OCSP or CRL servers, the
  status of its hosts checked at any other address, global IPv6 included, now
  reads `unknown` unless you pass the new `--allow-internal-urls`. Internal
  services at global addresses cannot be told from public ones, so they are
  not protected.
- A revoked certificate could read `good` from a CRL that does not cover it
  (#261). CAs sign all their CRLs with the same key, so whoever can alter the
  plain-HTTP download could serve one that is valid but made for other
  certificates. A certificate missing from a CRL now counts as not revoked
  only if the CRL covers it: it must be for the certificate's distribution
  point and kind, complete, and from the CA the certificate names. Otherwise
  the next distribution point is tried, and the status is `unknown`, with the
  reason, if none covers it. A certificate that the CRL lists is still
  reported as revoked. Distribution points split by revocation reason, or
  pointing to another CA's CRLs, never give `good` on their own.
- An OCSP response or CRL that does not say when the next one is due
  (`nextUpdate`) was accepted at any age, so an old "good" could be replayed
  for a certificate revoked since (#276). Such an OCSP response now counts for
  a day after it was made, and then the CRL is checked; such a CRL counts for
  7 days, the longest a CA may go without issuing a new one. The same applies
  to an OCSP answer that puts the certificate on hold, which can be lifted.
  Answers that have the field are not affected, and neither are revocations.
- The issuer that OCSP responses and CRLs must be signed by was taken from the
  presented chain, as long as its key verified the certificate's signature.
  Someone holding the key of a revoked certificate can make up another key
  that does, and serve a chain with it in front of the real issuer, so that a
  response or CRL signed with that key reports the certificate as good (#274).
  For a certificate from a trusted CA, the issuer now comes from the path that
  trust validation built, also when certificates placed in front of a real
  issuer, at any level, make that fail; a chain with more of them than can be
  tried gives `unknown`. Otherwise it must also be a CA, and not have an EC key
  on a curve given by its parameters. Such a chain is reported as untrusted,
  and its revocation status is only as good as the issuer it presents: one
  that leaves out the real issuer can still have a made-up RSA one counted.
- OCSP gave no result when the issuer came from the trust store rather than
  from the chain the server presented, and signed its responses itself.
- Chain trust was never checked on Windows (#269). The Windows build found no
  CA bundle, so trust read `unknown`, which is never a finding, and the grade
  still called the chain valid. Without a CA bundle, tlschecker now uses
  Mozilla's root list, built into the binary, and on Windows also the roots in
  the Windows certificate store, so a CA installed there counts, even one
  that is not self-signed. Roots that Windows trusts only until a date, and
  those in its Disallowed store, are left out; a distrusted intermediate is
  not refused. An untrusted chain is now a Warning on Windows too, as are the
  issuers its revocation check may use. Linux images without CA certificates
  get the built-in roots as well. A CA bundle (`SSL_CERT_FILE`) or a
  directory of hashed certificates (`SSL_CERT_DIR`, now read too) still
  replaces them all, and one that is set but cannot be used is now reported
  on stderr. Windows downloads some roots only when its own validation needs
  them, so a root that Mozilla does not trust and Windows has not downloaded
  yet reads untrusted. When trust cannot be determined at all, the grade now
  says so.
- A chain through an intermediate limited to other uses, such as e-mail or
  code signing, read as trusted, though TLS clients reject it, and so did a
  leaf limited that way (#271). The extended key usage of the certificates
  in the trusted path, other than the root, must now allow TLS servers, or
  any use.
- A chain signature that cannot be checked against the issuer's key at all,
  such as an ECDSA signature and an RSA key, was not reported (#273). It is
  now an invalid chain signature finding, like one that does not match, with
  the reason. This mattered most where trust was not checked, as on Windows.
  A signature algorithm or digest that this build does not have is not
  reported, and neither is a root's own signature.
- `--scan` never asked for RC4, 3DES, single DES or EXPORT suites, because
  the vendored OpenSSL cannot offer them, and never asked for NULL or
  anonymous suites at all, so a server accepting them read as clean (#268).
  They are now offered in a ClientHello that tlschecker builds itself, which
  needs no support from OpenSSL, since the server's answer names the suite it
  takes. A version now counts as supported once the server chooses a suite at
  it, so also when it takes only weak suites there, or when a TLS 1.2 server
  then asks for a client certificate, which read as not supported. Public
  hosts that still take 3DES, google.com among them, now get the weak cipher
  finding. A probe that got no answer used to read as a refusal; it is now
  tried once more, and a cipher list that may be missing suites says so: in
  text, in the dashboard, on stderr and in the new JSON key
  `scan.protocols[].ciphers_complete`. Suites are now found by offering all of
  them and dropping the one the server picks; those that need an ECDSA
  certificate are offered apart, because a server may choose its certificate
  before the suite. The scan now asks for every suite OpenSSL has, such as
  `ECDHE-RSA-AES256-SHA384`, and for the CAMELLIA, SEED and IDEA ones, which
  our build of OpenSSL lacks, but not for those that need a pre-shared key or
  a password. It offers every curve with them, so that a server with only an
  uncommon one no longer reads as refusing them. Asking for more takes more
  connections: 81 instead of 46 for a server that takes 24 suites at TLS 1.2
  and three at TLS 1.3.
- `--scan` no longer takes an `internal_error` alert for a refusal, and lists
  RSA key transport, or marks the key exchanges as possibly incomplete, when
  only a suite OpenSSL cannot offer uses them.

### Fixed

- A `--prometheus-address` that is not a URL crashed the run after the checks,
  with exit code 101. It is now a warning, and the exit code says how the
  checks went. An `@` in the address's path must now be written `%40`: it is
  what is left of a password that was not percent-encoded.
- A host given as a URL is shown without its credentials, and without its path
  if the URL has an `@`. One with a port or credentials and an `@` in its path
  is refused as an invalid address, since it may be a URL whose password was
  not percent-encoded.
- A host list with several hosts on a line, one of them a value starting with
  `#`, lost every host after it without notice, and the run could still exit 0
  (#277). There is now a warning when that seems to have happened. The
  README's `kubectl` example could print such a list, because `{..host}` also
  matches annotations: if you copied it, use the new one, which reads only the
  rules and prints one host per line.

### Changed

- The Docker image holds only the binary, glibc and the CA certificates, on a
  distroless base (Debian 13): 40 MB instead of 140 MB, and far fewer packages
  with known vulnerabilities. It has no shell or package manager, so
  `docker exec … sh`, and `RUN` in an image built on it, no longer work. To
  trust a private CA, mount a bundle and set `SSL_CERT_FILE` (see the README).
  The user is still 42000.
- The Docker image is also published to the GitHub registry, as
  `ghcr.io/jbovet/tlschecker`, with the same tags as on Docker Hub.
- `example/k8s-cronjob.yml` pins the 3.3.0 image.

### Breaking

- With `--check-revocation`, a host presenting a revoked intermediate
  certificate is now Critical, with the new finding `intermediate-revoked`, so
  the run exits 1 (#270). Only the leaf used to be checked, and such a host was
  reported as not revoked and Healthy. This is listed here because a new
  Critical finding is a breaking change, but it ships in 3.x as a security fix.
  The finding cannot be allowed with `--allow`, like `revoked`.
- Library only: `Chain` has new `revocation_status` and `revocation_detail`
  fields, and the dashboard's on-demand result holds one status per
  certificate.
- Library only (the command line is not affected): `TLSError::Handshake` holds
  a `HandshakeError<DeadlineStream>` instead of a `HandshakeError<TcpStream>`,
  and `probe::TlsScan` has a new `timed_out` field.
- Library only: `check_revocation_from_pem` takes the `Reach` that the
  certificate's OCSP and CRL URLs may have, and `TLS` has a new
  `revocation_reach` field with that of the checked host.
  `check_revocation_status`, `check_ocsp_status` and `check_crl_status` query
  public addresses only.
- Library only: `grading::GradingInput` has a new `trust_unknown` field.
- Library only: `probe::ProtocolSupport` has a new `ciphers_complete` field.

## [3.2.1] - 2026-12-09

Revocation checking works again over OCSP. From 2.0.2 to 3.2.0 every OCSP
response about a certificate issued by an intermediate CA was rejected, so a
certificate with no CRL read `unknown` and a revoked one was never reported.
After upgrading, such a certificate's revocation status can change from
`unknown` to `good`, or, if it is revoked, to a Critical `revoked` finding
that makes the run exit 1. This release also stops a forged issuer in the
presented chain from vouching for a revoked certificate (see Security). The
Kubernetes example reads its hosts from a ConfigMap and alerts through
Prometheus. The command line, the JSON (still `schema_version` 1) and the
Prometheus metrics are unchanged.

### Changed

- `example/k8s-cronjob.yml` reads its hosts from a `tlschecker-hosts`
  ConfigMap (`--hosts-file`), so the list changes without touching the
  CronJob. **The `tlschecker` CronJob now pushes to a Pushgateway with
  `--fail-on never --allow-unreachable`**: a Critical certificate or one
  unreachable host no longer fails the Job, which fails only when the check
  itself is broken; alert in Prometheus instead. If you apply the old example
  and alert on failed Jobs, switch to the new `tlschecker-exit-code` CronJob,
  created suspended, which keeps the old behaviour. Both set `timeZone`,
  `--connect-timeout`, a job-wide deadline sized for `--scan` and a single
  retry (for exit 3 only); the metrics CronJob has no CPU limit.
- `TLSCheckerStale` in `example/prometheus-alerts.yaml` names its other
  causes: an unreachable host under `--allow-unreachable`, and a host removed
  from the list.
- `example/k8s-cronjob.yml` pins the 3.2.1 image, the first whose
  `--check-revocation` gets results from OCSP.
- `serde` 1.0.230 replaces 1.0.229, which was yanked from crates.io (#245).
- The example monitoring environment runs Grafana 13.4.0 (#247).
- The Docker image is built with the `docker/dockerfile:1.29` frontend (#170).

### Fixed

- OCSP never gave a result for a certificate issued by an intermediate CA,
  which is nearly every public certificate: each response was rejected with
  "response signature verification failed", because its signature was checked
  against the issuer as a trust anchor without allowing a non-self-signed
  anchor. A certificate with a CRL still got a status from the CRL; one with
  OCSP only (github.com's, for one) read `Unknown`, so a revoked certificate
  of that kind was never reported. Broken since 2.0.2 (#194). Who may sign a
  response is unchanged: the issuer, or a certificate it issued for OCSP
  signing.

### Security

- OCSP and CRL checks accepted any certificate in the presented chain whose
  name (or key identifier) matched the leaf's issuer as the issuer, without
  checking that it had signed the leaf. A chain carrying a forged issuer could
  then have a revoked certificate reported as good, through an OCSP response
  or CRL signed with the forger's key and served over the plain-HTTP fetch.
  The issuer must now verify the leaf's signature; otherwise the check reports
  "the issuer in the presented chain did not sign this certificate" and the
  status is `Unknown`.

## [3.2.0] - 2026-12-08

Post-quantum monitoring: the Prometheus export now carries what `--scan`
learns about post-quantum key exchange, so a dashboard can tell a host that
cannot do post-quantum from one that accepts it but prefers a classical group.
`--scan` says when a key exchange list may be incomplete, and finds TLS 1.3
behind groups outside OpenSSL's default offer. The example dashboard, alert
rules and Kubernetes CronJob are up to date, and `example/monitoring/` starts
a local Prometheus and Grafana to try them. The command line changes only
additively; JSON stays at `schema_version` 1.

### Added

- Prometheus export of what `--scan` learns about post-quantum key exchange:
  `tlschecker_post_quantum_supported` and
  `tlschecker_post_quantum_browser_group_supported` (`X25519MLKEM768`) are `1`
  or `0`, and absent when TLS 1.3 groups were not enumerated, cut short or
  none were identified, or when the linked OpenSSL has no ML-KEM; with the negotiated
  `tlschecker_post_quantum_key_exchange` they tell "cannot do post-quantum"
  from "accepts it but prefers a classical group".
  `tlschecker_key_exchange_accepted{protocol_version, key_exchange, post_quantum}`
  is `1` per accepted key exchange.
- `--scan` says whether each key exchange list is complete: JSON
  `scan.protocols[].key_exchanges_complete` (`null` when not enumerated), and
  "(may be incomplete)" in the text output and the dashboard. A list is
  complete when the server refused the rest of the offer with a TLS alert; a
  probe that gets no answer is retried once, and if it still gets none the
  list keeps what was found but no longer passes for the whole truth.
- Library: `ProtocolSupport::key_exchanges_complete`,
  `TlsScan::accepted_key_exchanges`,
  `TlsScan::accepted_key_exchanges_by_version`, `TlsScan::post_quantum_supported`,
  `TlsScan::browser_pq_group_supported`, `TLS::accepts_post_quantum` and
  `TLS::accepts_browser_pq_group`.
- `example/monitoring/`: a Docker Compose environment (Pushgateway, Prometheus,
  Grafana) for trying `--prometheus` locally, with the datasource and the
  example Grafana dashboard provisioned.

### Changed

- The example Grafana dashboard covers every exported metric. Critical and
  Warning tiles read `tlschecker_verdict`, replacing the fixed "Critical ≤ 15
  days" tile, which counted short-lived certificates the status calls healthy.
  A post-quantum section shows the negotiated and the accepted key exchanges,
  hosts that accept `X25519MLKEM768` but prefer a classical group, and the
  `--scan` gauges as "unknown" when absent. The inventory table is built from
  `tlschecker_certificate_info`, so hosts checked without `--grade` keep their
  issuer, cipher and key exchange. Adds a Host variable; Expired counts by
  hour, not by day; grade-score colours follow the letter bands. The default
  time range is 24 hours (was 90 days, whose 2-hour query step left the
  over-time panels empty until Prometheus had hours of history).
- Example alert rules: `TLSCertExpiringSoon` (a fixed 15 days, which fired
  for most of a short-lived certificate's life) is replaced by
  `TLSHostWarning` on `tlschecker_verdict == 1`, whose expiry window follows
  the certificate's lifetime like `TLSHostCritical`'s. A days-based SLO stays
  available through `--min-validity` and `TLSCertBelowMinValidity`.
- `example/k8s-cronjob.yml` pins the 3.2.0 image (was 2.0.0), and its
  Prometheus pattern runs `--scan --pq-check` to fill the dashboard's grade
  and post-quantum panels.

### Fixed

- `--scan` reported TLS 1.3 as unsupported, with no ciphers or key exchanges,
  for a server that accepts TLS 1.3 only with groups outside OpenSSL's default
  offer (`SecP384r1MLKEM1024`, a pure ML-KEM group, a brainpool curve). The
  TLS 1.3 probe now retries with every candidate group, as the connection
  itself already did.
- The Prometheus `issuer` label (on `tlschecker_certificate_info`) was the
  placeholder `None` for an issuer with no organization, common for private
  and test CAs. It now falls back to the issuer's common name, then `-`, like
  the summary table's Issuer column.
- Example alert rules: the `TLSCertExpired` and `TLSCertRevoked` descriptions
  used an `issuer` label that only `tlschecker_certificate_info` carries, so
  they rendered "(issuer )", and `TLSCertExpired` printed a negative day count
  ("-5 days past expiry").

### Breaking

- Library only (the command line is not affected): `probe::ProtocolSupport`
  has a new `key_exchanges_complete` field.

## [3.1.0] - 2026-12-07

Weak and pre-post-quantum cryptography: weak keys and weak key exchanges are
now findings, every connection reports its key exchange and whether it is
post-quantum, `--scan` lists every key exchange the server accepts, and
`--pq-check` / `--require-pq` report or require post-quantum key exchange. See
the README's *Post-quantum key exchange* section. The command line changes
only additively; JSON stays at `schema_version` 1.

### Added

- A `weak-key` finding (Warning, label `WEAK KEY`) for a certificate or
  intermediate with an RSA or DSA key under 2048 bits or an EC key under 224
  bits. A 1024-bit RSA certificate used to pass as Healthy: the key size only
  lowered the grade, and the grade never sets the status. A root the server
  sends is not checked, since clients use their own copy. Accept it with
  `--allow weak-key`.
- Each certificate in the chain now shows its public key: a `Key:` line in
  the text output's chain listing and in the dashboard explorer, and a `key`
  object (`algorithm`, `bits`; `null` if unreadable) on every JSON `chain`
  entry. Before, only the leaf's key was shown anywhere.
- The negotiated key exchange is shown everywhere, read from the connection:
  for example `X25519MLKEM768 (post-quantum)`, `ECDHE x25519`, `DHE 1024-bit`
  or `RSA (no forward secrecy)`. It is a `Key exchange:` line in text output, a
  line in the dashboard and its explorer, a Key Exchange column with `--wide`,
  `connection.key_exchange` in JSON (`method`, `group`, `bits`,
  `post_quantum`, `forward_secrecy`; additive, schema 1), and a
  `tlschecker_post_quantum_key_exchange` gauge plus a `key_exchange` label on
  `tlschecker_certificate_info` in Prometheus.
- A `weak-key-exchange` finding (Warning, label `WEAK KEY EXCHANGE`) for a
  negotiated DHE group under 2048 bits (or an elliptic curve under 224 bits).
  Accept it with `--allow weak-key-exchange`.
- `--pq-check` lists a classical key exchange as a `classical-key-exchange`
  finding (Info, label `NOT POST-QUANTUM`). Like `not-in-ct`, it changes
  neither the status nor the grade.
- `--scan` lists the key exchanges the server accepts at TLS 1.2 and 1.3:
  every TLS 1.3 group (post-quantum, elliptic-curve, finite-field), every
  TLS 1.2 elliptic curve including the legacy ones under 224 bits, DHE with
  the size of the server's group, and RSA key transport. It is a "Supported
  Key Exchanges" block in text output, a "Key Exchange Scan" section in the
  dashboard explorer, and `scan.protocols[].key_exchanges` in JSON (additive,
  schema 1). A weak one the server accepts but did not negotiate, such as
  1024-bit DHE behind a preferred ECDHE, is a `weak-key-exchange` finding and
  caps the grade at C. With `--pq-check`, the `classical-key-exchange` finding
  says when the server accepts `X25519MLKEM768` but prefers a classical group,
  or accepts post-quantum only through groups browsers do not offer.
- `--require-pq` (implies `--pq-check`) makes `classical-key-exchange` a
  Warning instead of Info, so `--fail-on warning` fails a run on a host that is
  not post-quantum. Hosts whose key exchange could not be identified are not
  findings; a note on stderr counts them. The `classical-key-exchange` message
  also says when the connection used a protocol older than TLS 1.3, which no
  post-quantum group supports.

### Changed

- A weak key caps the grade at C, like a weak cipher, and the Certificate Key
  Size reason says so. On its own, the key-size category left a 1024-bit RSA
  key on an otherwise modern server at A.
- The Key Exchange grade category scores the negotiated key exchange when it
  is known, rather than guessing from the cipher suite name: a TLS 1.3 FFDHE
  group scores as DHE (80) instead of ECDHE (100), RSA key transport behind a
  suite such as `AES256-GCM-SHA384` as RSA (30) instead of unknown (20), and a
  DHE group under 2048 bits as weak (20), which also caps the grade at C.
- The retry for servers that reject the first handshake now offers every key
  exchange group, including the post-quantum ones browsers leave out, so a
  server that accepts only `SecP384r1MLKEM1024` or `MLKEM1024` can be checked
  instead of failing the handshake (exit 3).
- A chain certificate without a Common Name is named by its subject DN in
  findings (e.g. `O=Legacy Trust, OU=Class 3 CA`) instead of `Unknown`.
- An RSA-PSS key is named `RSA-PSS` instead of `Unknown`.
- The Docker image is now built with Rust 1.100.1 (was 1.98). The MSRV stays
  at 1.88.0.

### Fixed

- A leaf signed with SHA-1 or MD5 was reported twice as `weak-signature`.
- A self-signed root the server sends was reported as `weak-signature` for its
  own SHA-1 signature, which no client checks. Roots are now skipped, as they
  already were for `expiring-intermediate`.
- An intermediate the server sends twice was reported twice
  (`expiring-intermediate`).

### Breaking

- Library only (the command line is not affected): `SecurityWarning` has new
  `WeakKey`, `WeakKeyExchange` and `ClassicalKeyExchange` variants,
  `grading::GradingInput` new `has_weak_key`, `key_exchange` and
  `accepts_weak_key_exchange` fields, `verdict::VerdictPolicy` a new
  `require_pq` field, `Cipher` a new `key_exchange` field (see
  the new `kex` module), `probe::ProtocolSupport` a new `key_exchanges` field,
  and `Chain` new `key_algorithm` / `key_bits` fields.

## [3.0.0] - 2026-10-16

One status for every host and an exit code you can gate CI on (#205, #206), a
versioned JSON schema (#208), and binaries for Windows plus a Homebrew tap
(#215). See the README's *Status & exit codes* and *JSON output* sections for
the full rules, and *Migration* below to upgrade from v2.

**What v3 keeps stable.** From 3.0.0 on, the command line follows semver:
flags, exit codes, the status and severity table, and JSON `schema_version` 1
change incompatibly only in a major version. The Rust library API
(`tlschecker::TLS` and the rest of the crate) is not covered yet: it may still
change in 3.x minor releases until the crate is published on crates.io (#21).

### Breaking

1. **tlschecker fails by default.** It exits 1 when any host is Critical and 3
   when a host could not be checked. v2 exited 0 unless `--exit-code` was set.
2. **Fixed exit codes:** 0 ok, 1 certificate problem, 2 usage/config, 3 host(s)
   not checked, 4 internal. Precedence: 1 beats 3.
   - Config and validation errors, and out-of-range `--connect-timeout` /
     `--concurrency`, move from 1 to 2.
   - Runtime and dashboard terminal errors move from 1 to 4.
3. **One status everywhere (#205).** The summary Status column, text, JSON, the
   dashboard, Prometheus and the exit code all use
   `tlschecker::verdict::assess`.
   - The summary now shows Critical for hostname mismatch and revoked
     certificates (v2 showed Healthy), and Warning for self-signed, untrusted
     or any warning.
   - The dashboard now shows hostname mismatch as Critical (was Warning).
   - A host whose only finding is not-in-CT is now Healthy, because that
     finding is Info (was Warning).
4. **Expiry windows are now "fewer than".**
   - Critical below 15 days (was ≤ 15); Warning below 30 days (was ≤ 30).
   - Certificates with a lifetime under 90 days use the last sixth (Critical)
     or third (Warning) of their lifetime.
   - `--min-validity N` now also makes the status Critical below N days, with
     exactly v2's `< N`, and replaces the default critical window. 0 means only
     expired certificates are Critical.
5. **`--exit-code` / `exit_code` are deprecated.** 1 is a no-op (it is the
   default). 0 means `--fail-on never`, and unreachable hosts still exit 3. Any
   other value is an error (exit 2).
6. **`--fail-on-error` is a deprecated no-op.** Use `--allow-unreachable` to
   opt out.
7. **`--export-pem` follows the same exit rules.** Extraction scripts need
   `--fail-on never`.
8. **Prometheus `instance` includes the port when it is not 443** (#207):
   `example.com:8443` instead of `example.com`. Hosts on 443 keep their series.
   Before, two ports of one host shared a grouping key and each push replaced
   the other's series.
9. **New JSON schema (#208).** `-o json` prints
   `{"schema_version": 1, "results": [...]}` instead of a bare array of the
   library's `TLS` structs:
   - Hosts that could not be checked are listed (`"outcome": "error"` with an
     `error` object) instead of being missing from the output.
   - Missing values are `null`, never the string `"None"`; every key is always
     present.
   - Dates are RFC 3339 (`not_before` / `not_after`) with the Unix seconds
     alongside, also for each `chain` entry.
   - Fields are grouped and renamed, e.g. `certificate.validity_days` →
     `certificate.days_remaining`, `certificate.issued` → `certificate.issuer`,
     `cipher.name` / `cipher.version` → `connection.cipher` /
     `connection.protocol`, `cert_ver` "2" → `version` 3, `cert_sha256` →
     `fingerprints.sha256`, `revocation_status` / `revocation_detail` →
     `revocation.status` / `revocation.detail`, `ct_detail` → `ct.detail`.
   - `security_warnings` is gone: every warning is a finding in `status`, with
     its code and severity.
   From schema version 1 on, changes are additive; anything else bumps
   `schema_version`.

### Added

- `--fail-on <critical|warning|never>` and the `fail_on` config key.
- `--allow <finding>` to accept a finding: it is still reported, marked
  `allowed`, but no longer affects the status or the exit code.
- `--allow-unreachable` to tolerate hosts that cannot be reached, as long as at
  least one host was checked.
- A `status` object in each JSON result: `{"verdict": "critical",
  "findings": [{"code", "severity", "allowed", "message"}]}`.
- A `Status:` line and a "Findings" block in text output; a "Findings" footer
  in the summary table.
- The `tlschecker_verdict` Prometheus gauge (0 healthy, 1 warning, 2 critical).
- A stderr explanation of every non-zero exit, naming the findings, the counts
  and the flag that changes the outcome.
- The exit-status table in `--help`.
- `port`, `target` and `input` in each JSON result and a `Port:` line in text
  output.
- **Windows binary and Homebrew tap** (#215): releases ship
  `tlschecker-windows-x86_64.zip` (static C runtime, no Visual C++
  redistributable needed), and `brew install jbovet/tap/tlschecker` installs
  the macOS / Linux binary with shell completions. Connection-failure hints
  also recognize Windows socket errors, in any system language.
- `--output` as the long form of `-o`; `--hosts-file <PATH>` and `-` to read
  hosts from a file or stdin; `--wide` for the summary table; `--completions
  <SHELL>` to print a shell completion script (#214).
- `-v` / `-vv` / `-q` to choose how much is shown on stderr (`-v`/`-vv` raise
  tlschecker's own messages; other crates stay at warnings), and `RUST_LOG`
  support (#209).
- `error.hint` in JSON error entries: the same plain-language explanation
  stderr shows. The dashboard shows it above the raw error.
- The `tlschecker::verdict` library module and `SecurityWarning::message()`.
- `tlschecker::rfc3339_from_unix`, and `valid_from_unix` / `valid_to_unix` on
  `Chain`.
- A `weak-protocol` / `weak-cipher` finding (Warning) for a weak protocol or
  cipher **negotiated** on the connection, without `--scan` (#217). A host
  reachable only through the legacy-protocol retry used to read Healthy while
  graded D.

### Changed

- **stderr reads like a CLI, not a log** (#209). Lines are `error: …` /
  `warning: …` with no timestamp, module path or span fields, and colour only
  when stderr is a terminal and `NO_COLOR` is unset. Info-level messages (e.g.
  the legacy-protocol retry) are no longer shown by default. A host that could
  not be checked reads `error: <host>: <plain-language reason>` for common
  errors (wrong port, refused, DNS, timeout, handshake rejected, client
  certificate required, …); the raw error is shown with `-v`.
- Running `tlschecker` with no arguments (and no `tlschecker.toml` in the
  current directory) prints the help instead of an error. The "no hosts" error is one line.
- **README first screen rewritten** (#213): what tlschecker does in one
  sentence, the dashboard demo, and a quick start (install → check → JSON →
  CI gate) with real output. "Experimental" is gone from the README, the crate
  description and `--help`.
- **Slimmer summary table** (#214): `Host | Days left | Issuer | Protocol |
  Revocation | Status` (+ Grade / CT). The Expired and Self-Signed columns are
  gone — the Status column and the Findings section say both, with the reason
  — and Cipher Suite / Hours left moved behind `--wide`. The Issuer column falls
  back to the issuer's CN when it has no organization (it showed `None`).

### Fixed

- #205: the summary table, dashboard and exit code disagreed about the same
  host.
- #206: a run where every host was unreachable exited 0.
- #207: checking several ports of one host printed identical `host` labels in
  the summary table and findings; they now read `host:port`.
- #208: JSON silently dropped hosts that could not be checked.
- A `tlschecker.toml` in the current directory that failed to parse was
  silently ignored, dropping its hosts and settings; its error is now reported
  (exit 2).
- #221: a port written out that equals the scheme's default (`http://host:80`)
  was ignored and the host was checked on 443. A written port is now always
  used; a URL without a port (`http://host`) is still checked on 443.
- Config errors now print the actual error, not only the usage hints.
- `--fail-on-error` alone used to do nothing (it needed `--exit-code`).
- `--exit-code 256` silently exited 0.

### Security

- rustls 0.23.46 (#204) fixes RUSTSEC-2026-0346, -0347, -0348 and -0349.
  rustls is only used for the crt.sh, OCSP and CRL downloads and none of the
  four is reachable from tlschecker, but `cargo audit` is clean again.

### Migration

| v2 | v3 |
|---|---|
| `--exit-code 1` | drop it |
| `--exit-code 1 --fail-on-error` | drop both |
| relied on exit 0 / monitoring cron / Prometheus | `--fail-on never` (add `--allow-unreachable` to also ignore down hosts) |
| config `exit_code = 0` | `fail_on = "never"` |
| config `exit_code = 1` | delete it |
| `--exit-code N` with `$? -eq N` | test for 1 |
| matched 1 for config errors | match 2 |
| check by IP without IP SANs | `--allow hostname-mismatch` or check by name |
| short-lived certs with a fixed SLO | `--min-validity` |
| export chains from broken hosts | `--export-pem --fail-on never` |
| `jq '.[]'` | `jq '.results[]'` (and `select(.outcome == "checked")` to skip failed hosts) |
| `.certificate.validity_days` / `.certificate.issued` | `.certificate.days_remaining` / `.certificate.issuer` |
| `.cipher.name` / `.cipher.version` | `.connection.cipher` / `.connection.protocol` |
| `.certificate.cert_sha256` | `.certificate.fingerprints.sha256` |
| `.certificate.security_warnings` | `.status.findings` |
| summary columns Cipher Suite / Hours before expired | `--wide` (or `-o text` / `-o json`) |
| summary columns Expired / Self-Signed | the Status column and Findings section |
| `tlschecker $(cat hosts.txt)` | `tlschecker --hosts-file hosts.txt` (or `… \| tlschecker -`) |

## [2.0.2] - 2026-09-29

### Added

- Configurable connection timeout for host checks.

### Fixed

- Verify OCSP/CRL signatures and harden certificate-extension parsing against
  malformed input.

### Changed

- Update dependencies, improve interactive dashboard documentation, and expand
  configuration and integration-test coverage.
- Update GitHub Actions workflows and expand integration-test coverage.

## [2.0.1] - 2026-07-20

A maintenance release focused on Prometheus/observability robustness and the
example deployment assets. No library or CLI behavior changes beyond the
Prometheus push path.

### Fixed

- **Prometheus push grouping key is now stable identity only** (`job` +
  `instance`). Volatile metadata (grade, cipher, protocol version, issuer) moved
  onto a dedicated `tlschecker_certificate_info` info metric so changing values
  no longer orphan a previous run's series in the push gateway.
- `--prometheus` is now a plain boolean flag rather than taking an optional
  value.

### Added

- **Grafana dashboard** and **Prometheus alert rules** examples, hardened for
  SRE use, plus a **Kubernetes CronJob** example manifest.

### Changed

- Grafana dashboard: "Days until expiration" is shown in days (not auto-scaled
  units) and the cert-health stat tiles are scoped to the `Issuer` variable.
- CI: bumped `actions/checkout` to v7.

## [2.0.0] - 2026-07-20

A large feature release that turns `tlschecker` from a batch certificate checker
into an interactive inspection tool, plus configuration grading, protocol
scanning, and Certificate Transparency support.

### Breaking

- **JSON `cert_sn` is now colon-separated uppercase hex** (e.g.
  `F4:4A:01:...`) instead of the decimal value of the ASN.1 INTEGER. This
  matches CA portals, browsers, and `openssl x509 -text`, but any consumer
  parsing the old decimal serial must be updated.
- **MSRV raised to 1.88.0** (required by ratatui 0.30).

### Added

- **Interactive dashboard** (ratatui) — the default output when stdout is a TTY,
  with a full-screen certificate explorer (`Enter` on a host) showing every
  field: DNs, validity, serial, fingerprints, SANs, chain, SCTs, grade reasons,
  and scan results. Piped/redirected output, `-o`, or `--export-pem` keep the
  classic formatters.
- **TLS configuration grading** (A+→F), opt-in via `--grade` and implied by
  `--scan`. Weighted composite over protocol, cipher, key exchange, key size,
  and trust, with hard caps for expired/revoked, obsolete protocols, weak
  ciphers, self-signed, and hostname mismatch.
- **Protocol/cipher scanning** (`--scan`) enumerating supported versions
  (SSLv3–TLS 1.3) and accepted ciphers.
- **Certificate Transparency** — network inclusion lookup via crt.sh
  (`--ct-check`) and always-on offline embedded-SCT parsing (RFC 6962).
- **Hostname verification** (SAN DNS with wildcard support, CN fallback) and
  **certificate chain security analysis** (weak signature algorithms, incomplete
  and out-of-order chains, expiring intermediates).
- **Trust validation** — reports whether the chain builds to a system root.
- **Authority Information Access URLs** surfaced: OCSP responders, CA Issuers,
  and CRL distribution points, in text, JSON, and the dashboard.
- **Certificate export** (`--export-pem`) with an interactive filename prompt in
  the dashboard.
- `--min-validity` threshold and `--fail-on-error` exit-code control.
- Docker support and multi-architecture release binaries
  (linux/macos × x86_64/aarch64).

### Changed

- Negative certificate serial numbers are rendered with a leading `-` rather
  than silently shown as positive.
- Prometheus export now uses a fresh per-host registry so a grade value can't
  leak between hosts.
- IDN hostnames are converted to A-label form before matching and resolution.

### Fixed

- OCSP verification now supplies chain intermediates to the verification stack.
- Stale CRLs (`nextUpdate` in the past) are rejected during revocation checks.
- Invalid ports in host arguments are rejected instead of silently mishandled.
- Config-file `check_revocation`/`grade` are no longer overridden by absent CLI
  flags.
- Panic paths on malformed certificates and the hours-remaining calculation.

## [1.1.1]

See the Git history for changes in 1.1.1 and earlier.

[Unreleased]: https://github.com/jbovet/tlschecker/compare/v3.3.0...HEAD
[3.3.0]: https://github.com/jbovet/tlschecker/compare/v3.2.1...v3.3.0
[3.2.1]: https://github.com/jbovet/tlschecker/compare/v3.2.0...v3.2.1
[3.2.0]: https://github.com/jbovet/tlschecker/compare/v3.1.0...v3.2.0
[3.1.0]: https://github.com/jbovet/tlschecker/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/jbovet/tlschecker/compare/v2.0.2...v3.0.0
[2.0.1]: https://github.com/jbovet/tlschecker/compare/v2.0.0...v2.0.1
[2.0.2]: https://github.com/jbovet/tlschecker/compare/v2.0.1...v2.0.2
[2.0.0]: https://github.com/jbovet/tlschecker/compare/v1.1.1...v2.0.0
[1.1.1]: https://github.com/jbovet/tlschecker/releases/tag/v1.1.1
