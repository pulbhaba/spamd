/* json.c - see json.h. */
#include "json.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

static const char *skip_ws(const char *p, const char *end)
{
    while (p < end && isspace((unsigned char)*p))
        p++;
    return p;
}

/* p points at an opening quote; returns the position after the closing one. */
static const char *skip_string(const char *p, const char *end)
{
    p++;
    while (p < end) {
        if (*p == '\\')
            p += 2;
        else if (*p == '"')
            return p + 1;
        else
            p++;
    }
    return nullptr;
}

/* Skips one value of any type; nullptr if malformed. */
static const char *skip_value(const char *p, const char *end)
{
    if (p >= end)
        return nullptr;
    if (*p == '"')
        return skip_string(p, end);
    if (*p == '{' || *p == '[') {
        int depth = 0;
        while (p < end) {
            if (*p == '"') {
                p = skip_string(p, end);
                if (!p)
                    return nullptr;
                continue;
            }
            if (*p == '{' || *p == '[')
                depth++;
            else if (*p == '}' || *p == ']')
                depth--;
            p++;
            if (depth == 0)
                return p;
        }
        return nullptr;
    }
    while (p < end && *p != ',' && *p != '}' && *p != ']' && !isspace((unsigned char)*p))
        p++;
    return p;
}

/* Returns a pointer to the value of a top-level key, or nullptr. */
static const char *find_key(const char *js, size_t len, const char *key)
{
    const char *p = js, *end = js + len;
    size_t kl = strlen(key);

    p = skip_ws(p, end);
    if (p >= end || *p != '{')
        return nullptr;
    p++;
    for (;;) {
        p = skip_ws(p, end);
        while (p < end && *p == ',')
            p = skip_ws(p + 1, end);
        if (p >= end || *p != '"')
            return nullptr;
        const char *ks = p + 1;
        p = skip_string(p, end);
        if (!p)
            return nullptr;
        size_t klen = (size_t)(p - 1 - ks);
        p = skip_ws(p, end);
        if (p >= end || *p != ':')
            return nullptr;
        p = skip_ws(p + 1, end);
        if (klen == kl && memcmp(ks, key, kl) == 0)
            return p;
        p = skip_value(p, end);
        if (!p)
            return nullptr;
    }
}

int json_get_string(const char *js, size_t len, const char *key, char *out, size_t cap)
{
    const char *end = js + len;
    const char *p = find_key(js, len, key);
    if (!p || p >= end || *p != '"' || cap == 0)
        return E_PARSE;
    p++;
    size_t o = 0;
    while (p < end && *p != '"') {
        char c = *p++;
        if (c == '\\') {
            if (p >= end)
                return E_PARSE;
            char e = *p++;
            switch (e) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'u':
                c = '?'; /* only ASCII-safe text is expected in OAuth replies */
                p += (end - p >= 4) ? 4 : (end - p);
                break;
            default: c = e; break; /* \" \\ \/ */
            }
        }
        if (o + 1 >= cap)
            return E_RANGE;
        out[o++] = c;
    }
    if (p >= end)
        return E_PARSE; /* unterminated */
    out[o] = '\0';
    return E_OK;
}

int json_get_long(const char *js, size_t len, const char *key, long *out)
{
    const char *end = js + len;
    const char *p = find_key(js, len, key);
    if (!p || p >= end)
        return E_PARSE;
    if (*p == '"')
        p++;
    char tmp[24];
    size_t n = 0;
    while (p < end && n + 1 < sizeof tmp && (isdigit((unsigned char)*p) || (n == 0 && *p == '-')))
        tmp[n++] = *p++;
    tmp[n] = '\0';
    if (n == 0)
        return E_PARSE;
    *out = strtol(tmp, nullptr, 10);
    return E_OK;
}
