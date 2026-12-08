# TLS fixtures for the observability test stack: one image for the certificate
# generator and every test server. Alpine 3.23 ships OpenSSL 3.5, which has the
# post-quantum groups (X25519MLKEM768) and `x509 -not_before/-not_after`.
FROM alpine:3.23
RUN apk add --no-cache openssl
COPY gen-certs.sh serve.sh /usr/local/bin/
