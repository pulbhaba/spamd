/* sha256.h - SHA-256 (FIPS 180-4), used only for the PKCE code challenge.
 * Pure; no dependencies. */
#pragma once

#include <stddef.h>

constexpr size_t SHA256_LEN = 32;

void sha256(const void *data, size_t len, unsigned char out[SHA256_LEN]);
