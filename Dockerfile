# syntax=docker/dockerfile:1
# Put the quantized model next to this file as ./model.gguf before building,
# e.g. smollm2-360m-instruct-q4_k_m.gguf or qwen2.5-0.5b-instruct-q4_k_m.gguf.

FROM alpine:latest AS build
RUN apk add --no-cache build-base cmake git pkgconf \
        curl-dev curl-static openssl-dev openssl-libs-static zlib-static \
        nghttp2-static brotli-static zstd-static libidn2-static \
        libunistring-static libpsl-static
# Pin to a release tag or commit for reproducible builds (--build-arg LLAMA_REF=<tag>).
ARG LLAMA_REF=master
RUN git clone --depth 1 --branch "${LLAMA_REF}" https://github.com/ggml-org/llama.cpp /src/llama.cpp
WORKDIR /src/spamd
COPY main.c Makefile ./
RUN make LLAMA_DIR=/src/llama.cpp llama \
 && make LLAMA_DIR=/src/llama.cpp

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /src/spamd/spamd /spamd
COPY model.gguf /model.gguf
ENV SPAMD_MODEL=/model.gguf \
    SPAMD_CONFIG=/etc/spamd/accounts.conf \
    SPAMD_CA_FILE=/etc/ssl/certs/ca-certificates.crt
USER 65532:65532
# Mount the config read-only:
#   docker run --read-only -v $PWD/accounts.conf:/etc/spamd/accounts.conf:ro spamd
ENTRYPOINT ["/spamd"]
