#!/bin/sh
# Serves /certs/NAME.pem on :443 with `openssl s_server`, followed by
# NAME.chain.pem when there is one (`-cert` reads only the first certificate of
# a file). Extra arguments are passed through, e.g. `-groups x25519`.
set -eu
name=$1
shift
if [ -f "/certs/$name.chain.pem" ]; then
  set -- -cert_chain "/certs/$name.chain.pem" "$@"
fi
exec openssl s_server -quiet -www -accept 443 \
  -cert "/certs/$name.pem" -key "/certs/$name.key" "$@"
