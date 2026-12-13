/* util.h - shared error codes, logging and bounded string helpers.
 *
 * Everything here is pure except util_log (writes one line to stderr). */
#pragma once

#include <stddef.h>

/* Error codes shared by all modules: 0 is success, failures are negative. */
enum SpamdErr {
    E_OK     = 0,
    E_IO     = -1,  /* file or local I/O failure */
    E_NET    = -2,  /* network / transport failure */
    E_AUTH   = -3,  /* credentials rejected or token unusable */
    E_PARSE  = -4,  /* malformed input from a peer or file */
    E_RANGE  = -5,  /* does not fit in the caller's buffer */
    E_CONFIG = -6,  /* invalid or incomplete configuration */
    E_MODEL  = -7,  /* LLM failure */
};

/* Logs "[tag] message" to stderr (message truncated to 255 bytes). */
void util_log(const char *tag, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* Case-insensitive compare of the first n chars of a against lit; stops safely at NUL. */
bool util_ci_eq(const char *a, const char *lit, size_t n);
bool util_ci_prefix(const char *s, const char *lit);

/* Strips leading and trailing whitespace in place. */
void util_trim(char *s);

/* Value of a hex digit, or -1. */
int util_hexval(char c);

/* Copies src into dst[cap]; E_RANGE (dst untouched) if it does not fit. */
int util_copy(char *dst, size_t cap, const char *src);

/* Makes s valid printable UTF-8 in place: invalid bytes become '?', control
 * characters become spaces, a truncated trailing sequence is dropped. */
void util_utf8_clean(char *s);

/* Cuts s to at most max bytes without splitting a UTF-8 sequence. */
void util_utf8_truncate(char *s, size_t max);
