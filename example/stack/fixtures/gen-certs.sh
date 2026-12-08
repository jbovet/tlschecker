#!/bin/sh
# Generates the fixture certificates into /certs, dated relative to now, so
# every run of the stack sees the same days left. Runs once per `up`.
set -eu
cd /certs
rm -f ./*.pem ./*.key ./*.ext

DAY=86400
NOW=$(date +%s)
# An OpenSSL date `days` days from now (negative: in the past).
at() { date -u -d "@$((NOW + $1 * DAY))" +%Y%m%d%H%M%SZ; }

# The test CA. tlschecker trusts it through SSL_CERT_FILE=/certs/ca.pem.
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem \
  -subj "/O=tlschecker stack/CN=tlschecker stack test CA" \
  -not_before "$(at -365)" -not_after "$(at 3650)" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

# Extensions of every CA-signed leaf.
cat > leaf.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
authorityKeyIdentifier=keyid
subjectKeyIdentifier=hash
EXT

# leaf NAME DAYS_SINCE_ISSUE DAYS_LEFT: a CA-signed server certificate for
# the compose service NAME, written as NAME.key, NAME.pem (the leaf) and
# NAME.chain.pem (the CA, which serve.sh presents after the leaf).
leaf() {
  openssl req -new -newkey rsa:2048 -nodes -keyout "$1.key" -subj "/CN=$1" \
    -addext "subjectAltName=DNS:$1" -out "$1.csr" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key \
    -copy_extensions copy -extfile leaf.ext \
    -not_before "$(at "-$2")" -not_after "$(at "$3")" -out "$1.crt"
  mv "$1.crt" "$1.pem"
  cp ca.pem "$1.chain.pem"
  rm "$1.csr"
}

leaf tls-ok 30 60          # 90-day certificate, healthy
leaf tls-classical 30 60   # same, served with a classical group only
leaf tls-weakdhe 30 60     # same, served over 1024-bit DHE only
leaf tls-expiring 85 5     # 90-day certificate, 5 days left: critical
leaf tls-expired 95 -5     # expired 5 days ago
leaf tls-shortlived 1 5    # 6-day certificate, 5 days left: healthy

# Self-signed, not issued by the test CA.
openssl req -x509 -newkey rsa:2048 -nodes -keyout tls-selfsigned.key \
  -out tls-selfsigned.pem -subj "/CN=tls-selfsigned" \
  -not_before "$(at -30)" -not_after "$(at 60)" \
  -addext "subjectAltName=DNS:tls-selfsigned" 2>/dev/null

openssl dhparam -out dh1024.pem 1024 2>/dev/null

# tlschecker runs as an unprivileged user and only needs the CA.
chmod 644 ./*.pem
echo "certificates generated in /certs"
