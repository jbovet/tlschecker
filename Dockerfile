# syntax=docker/dockerfile:1
FROM rust:1-slim-bookworm AS build
WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential perl pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock build.rs ./
RUN mkdir src && printf 'fn main() {}\n' > src/main.rs
RUN cargo build --release --locked

COPY src ./src
# libgcc_s is the only library the binary needs that the runtime image lacks.
RUN cargo build --release --locked && strip target/release/tlschecker \
    && mkdir -p /runtime/usr/local/bin /runtime/usr/lib \
    && cp target/release/tlschecker /runtime/usr/local/bin/ \
    && cp -L "$(gcc -print-file-name=libgcc_s.so.1)" /runtime/usr/lib/

# glibc, the CA certificates and little else: no shell, no package manager, and
# no OpenSSL, which is compiled into the binary. SSL_CERT_FILE, set by the base
# image, names the certificates; without them the roots built into the binary
# are used instead of the system's. Debian's release is part of the image's
# name, so Renovate does not propose the next one.
# The build stage must not use a newer Debian than this one (glibc).
FROM gcr.io/distroless/base-nossl-debian13:nonroot AS runtime

COPY --from=build /runtime/ /

# Not the base image's /home/nonroot, which this user cannot even read: a
# tlschecker.toml mounted at / has to be found.
WORKDIR /

# The user of earlier images, by number: there is no name for it here.
USER 42000:42000
ENTRYPOINT ["/usr/local/bin/tlschecker"]
