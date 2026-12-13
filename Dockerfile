# syntax=docker/dockerfile:1
# The language model is optional (the learning filter works alone). To bundle
# one, put a quantized ChatML instruct model next to this file as ./model.gguf,
# e.g. qwen2.5-1.5b-instruct-q4_k_m.gguf. To build without one, delete the
# `COPY model.gguf` line below and set SPAMD_MODEL=none.

FROM alpine:latest AS build
RUN apk add --no-cache build-base cmake git pkgconf \
        curl-dev curl-static openssl-dev openssl-libs-static zlib-static \
        nghttp2-static brotli-static zstd-static libidn2-static \
        libunistring-static libpsl-static
# Pinned: llama.cpp's C API changes often (master no longer compiles this code).
# Bump deliberately with --build-arg LLAMA_REF=<tag> and re-run `make check` + a smoke test.
ARG LLAMA_REF=b7033
RUN git clone --depth 1 --branch "${LLAMA_REF}" https://github.com/ggml-org/llama.cpp /src/llama.cpp
WORKDIR /src/spamd
COPY src ./src
COPY Makefile ./
RUN make LLAMA_DIR=/src/llama.cpp llama \
 && make LLAMA_DIR=/src/llama.cpp \
 && mkdir -p /var/lib/spamd

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /src/spamd/spamd /spamd
# Writable home for OAuth refresh tokens (use a named volume so they survive restarts).
COPY --from=build --chown=65532:65532 /var/lib/spamd /var/lib/spamd
COPY model.gguf /model.gguf
ENV SPAMD_MODEL=/model.gguf \
    SPAMD_CONFIG=/etc/spamd/accounts.conf \
    SPAMD_CA_FILE=/etc/ssl/certs/ca-certificates.crt \
    SPAMD_TOKEN_DIR=/var/lib/spamd
USER 65532:65532
# Run (config read-only, tokens in a named volume):
#   docker run --read-only -v $PWD/accounts.conf:/etc/spamd/accounts.conf:ro \
#              -v spamd-tokens:/var/lib/spamd spamd
# One-time OAuth login for an account (Gmail / Outlook), same mounts, interactive:
#   docker run --rm -it -v $PWD/accounts.conf:/etc/spamd/accounts.conf:ro \
#              -v spamd-tokens:/var/lib/spamd spamd --auth <account-name>
ENTRYPOINT ["/spamd"]
