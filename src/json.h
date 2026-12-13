/* json.h - just enough JSON to read OAuth token endpoint replies.
 *
 * Looks up a key of the top-level object; values may be arbitrarily nested
 * (they are skipped).  Pure; input need not be NUL-terminated. */
#pragma once

#include <stddef.h>

/* Copies the top-level string value of key into out[cap] (NUL-terminated,
 * simple escapes decoded).  E_PARSE if the key is missing or not a string,
 * E_RANGE if it does not fit. */
int json_get_string(const char *js, size_t len, const char *key, char *out, size_t cap);

/* Reads a top-level integer (a quoted integer is accepted too). */
int json_get_long(const char *js, size_t len, const char *key, long *out);
