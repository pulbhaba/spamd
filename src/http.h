/* http.h - the little HTTPS client OAuth needs (form POST, URL helpers).
 *
 * Blocking, one curl handle per call; only used at login and about once an
 * hour per account for token refresh. */
#pragma once

#include <stddef.h>

/* Appends "key=value&" style pairs (percent-encoded) to buf[cap]; *len is the
 * current length (start at 0).  E_RANGE if it does not fit. */
int http_form_add(char *buf, size_t cap, size_t *len, const char *key, const char *value);

/* Percent-encodes src into out[cap] (RFC 3986 unreserved set kept). */
int http_urlencode(const char *src, char *out, size_t cap);

/* Extracts and decodes query parameter key from a URL (or bare query string). */
int http_query_param(const char *url, const char *key, char *out, size_t cap);

/* POSTs an application/x-www-form-urlencoded body to an https URL.  The reply
 * body goes to resp[cap] (NUL-terminated, *resp_len bytes); *status is the HTTP
 * status.  4xx/5xx are NOT errors here: OAuth servers explain failures in the
 * body.  E_NET on transport failure, E_RANGE if the reply does not fit. */
int http_post_form(const char *url, const char *body, const char *ca_path,
                   char *resp, size_t cap, size_t *resp_len, long *status);
