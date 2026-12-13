/* mime.h - turn a raw header block + (partial) body into the text we classify.
 *
 * Pure and allocation-free; input is untrusted and need not be NUL-terminated.
 * All output is valid UTF-8 and bounded by the Mail field sizes. */
#pragma once

#include <stddef.h>

constexpr size_t MIME_BODY_CHARS = 1000;  /* body excerpt handed to the model */

typedef struct {
    char from[192];
    char subject[256];
    char message_id[160];
    char body[MIME_BODY_CHARS + 1];
} Mail;

/* Builds m from the header block h[hl] and body b[bl] (the body may be cut off
 * mid-way).  Fields that cannot be found are left empty. */
void mime_parse(const char *h, size_t hl, const char *b, size_t bl, Mail *m);

/* Decodes RFC 2047 encoded-words in the NUL-terminated string in into out[cap]
 * (always NUL-terminated).  Charsets are ignored; bytes pass through. */
void mime_decode_words(const char *in, char *out, size_t cap);

/* Base64-decodes in[n] into out[cap]; returns bytes written (no NUL added).
 * Invalid characters are skipped, decoding stops at '=' or when out is full. */
size_t mime_b64_decode(const char *in, size_t n, char *out, size_t cap);
