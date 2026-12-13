/* util.c - logging and bounded string helpers. */
#include "util.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

void util_log(const char *tag, const char *fmt, ...)
{
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    fprintf(stderr, "[%s] %s\n", tag, msg);
}

/* Case-insensitive compare of the first n chars; stops safely at NUL. */
bool util_ci_eq(const char *a, const char *lit, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (a[i] == '\0')
            return false;
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)lit[i]))
            return false;
    }
    return true;
}

bool util_ci_prefix(const char *s, const char *lit)
{
    return util_ci_eq(s, lit, strlen(lit));
}

void util_trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1]))
        s[--n] = '\0';
    size_t k = 0;
    while (isspace((unsigned char)s[k]))
        k++;
    if (k)
        memmove(s, s + k, strlen(s + k) + 1);
}

int util_hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Copy src into dst (size cap).  E_RANGE if it does not fit (dst untouched). */
int util_copy(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n >= cap)
        return E_RANGE;
    memcpy(dst, src, n + 1);
    return E_OK;
}

/* Make the string valid UTF-8 and printable: invalid bytes become '?',
 * control characters become spaces, a truncated trailing sequence is dropped. */
void util_utf8_clean(char *s)
{
    size_t i = 0, o = 0;
    while (s[i]) {
        unsigned char c = (unsigned char)s[i];
        size_t need = 0;
        if (c < 0x80) {
            s[o++] = (c < 0x20 && c != '\n') || c == 0x7f ? ' ' : (char)c;
            i++;
            continue;
        }
        if (c >= 0xC2 && c <= 0xDF) need = 1;
        else if (c >= 0xE0 && c <= 0xEF) need = 2;
        else if (c >= 0xF0 && c <= 0xF4) need = 3;
        else { s[o++] = '?'; i++; continue; }

        size_t k = 1;
        while (k <= need && s[i + k] && ((unsigned char)s[i + k] & 0xC0) == 0x80)
            k++;
        if (k == need + 1) {
            memmove(s + o, s + i, k);
            o += k;
            i += k;
        } else if (s[i + k] == '\0') {
            break; /* truncated tail */
        } else {
            s[o++] = '?';
            i++;
        }
    }
    s[o] = '\0';
}

/* Cut s to at most max bytes without splitting a UTF-8 sequence. */
void util_utf8_truncate(char *s, size_t max)
{
    if (strlen(s) <= max)
        return;
    size_t n = max;
    while (n > 0 && ((unsigned char)s[n] & 0xC0) == 0x80)
        n--;
    s[n] = '\0';
}
