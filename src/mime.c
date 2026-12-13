/* mime.c - header decoding and MIME walking.  See mime.h. */
#include "mime.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "util.h"

constexpr size_t DECODE_MAX     = 4096;  /* decoded bytes kept per MIME part */
constexpr int    MIME_MAX_DEPTH = 4;

typedef struct {
    char  *out;
    size_t cap;   /* including NUL */
    size_t len;
    bool   pending_space;
} Text;

static int b64v(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Decodes at most cap bytes; output is not NUL-terminated. */
size_t mime_b64_decode(const char *in, size_t n, char *out, size_t cap)
{
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        if (in[i] == '=')
            break;
        int v = b64v((unsigned char)in[i]);
        if (v < 0)
            continue;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap)
                break;
            out[o++] = (char)((acc >> bits) & 0xFFu);
            acc &= (1u << bits) - 1u;
        }
    }
    return o;
}

/* Quoted-printable; header mode also maps '_' to space (RFC 2047 "Q"). */
static size_t qp_decode(const char *in, size_t n, char *out, size_t cap, bool header)
{
    size_t o = 0;
    for (size_t i = 0; i < n && o < cap;) {
        char c = in[i];
        if (c == '=') {
            if (i + 1 < n && in[i + 1] == '\n') { i += 2; continue; }
            if (i + 2 < n && in[i + 1] == '\r' && in[i + 2] == '\n') { i += 3; continue; }
            if (i + 2 < n && util_hexval(in[i + 1]) >= 0 && util_hexval(in[i + 2]) >= 0) {
                out[o++] = (char)(util_hexval(in[i + 1]) * 16 + util_hexval(in[i + 2]));
                i += 3;
                continue;
            }
            out[o++] = '=';
            i++;
        } else if (header && c == '_') {
            out[o++] = ' ';
            i++;
        } else {
            out[o++] = c;
            i++;
        }
    }
    return o;
}

/* RFC 2047 encoded-word decoder (charset is ignored; bytes pass through). */
void mime_decode_words(const char *in, char *out, size_t cap)
{
    size_t o = 0;
    bool prev_enc = false;
    const char *p = in;
    while (*p && o + 1 < cap) {
        if (p[0] == '=' && p[1] == '?') {
            const char *q1 = strchr(p + 2, '?');
            if (q1 && q1[1] && q1[2] == '?') {
                char enc = (char)toupper((unsigned char)q1[1]);
                const char *txt = q1 + 3;
                const char *end = strstr(txt, "?=");
                if (end && (enc == 'B' || enc == 'Q')) {
                    size_t room = cap - o - 1;
                    size_t n = (enc == 'B')
                        ? mime_b64_decode(txt, (size_t)(end - txt), out + o, room)
                        : qp_decode(txt, (size_t)(end - txt), out + o, room, true);
                    o += n;
                    p = end + 2;
                    prev_enc = true;
                    continue;
                }
            }
        }
        if (prev_enc && isspace((unsigned char)*p)) {
            const char *w = p;
            while (*w && isspace((unsigned char)*w))
                w++;
            if (w[0] == '=' && w[1] == '?') { /* whitespace between encoded words is dropped */
                p = w;
                continue;
            }
        }
        prev_enc = false;
        out[o++] = *p++;
    }
    out[o] = '\0';
}
/* ------------------------------------------------------------------------ */
/* MIME parsing                                                             */
/* ------------------------------------------------------------------------ */

/* Fetch an unfolded header value. h/hl is the header block (not NUL-terminated). */
static bool hdr_get(const char *h, size_t hl, const char *name, char *out, size_t cap)
{
    size_t nl = strlen(name);
    size_t i = 0;
    out[0] = '\0';
    while (i < hl) {
        if (hl - i > nl && util_ci_eq(h + i, name, nl) && h[i + nl] == ':') {
            size_t j = i + nl + 1, o = 0;
            while (j < hl) {
                char c = h[j];
                if (c == '\r' || c == '\n') {
                    size_t k = j + 1;
                    if (c == '\r' && k < hl && h[k] == '\n')
                        k++;
                    if (k < hl && (h[k] == ' ' || h[k] == '\t')) { /* folded line */
                        if (o > 0 && o + 1 < cap && out[o - 1] != ' ')
                            out[o++] = ' ';
                        j = k + 1;
                        continue;
                    }
                    break;
                }
                if (o + 1 < cap)
                    out[o++] = c;
                j++;
            }
            out[o] = '\0';
            util_trim(out);
            return true;
        }
        while (i < hl && h[i] != '\n')
            i++;
        i++;
    }
    return false;
}

/* Extract key=value (optionally quoted) from a header value like Content-Type. */
static bool param_get(const char *v, const char *key, char *out, size_t cap)
{
    size_t kl = strlen(key);
    for (const char *p = v; *p; p++) {
        bool at_start = (p == v) || p[-1] == ';' || p[-1] == ' ' || p[-1] == '\t';
        if (at_start && util_ci_eq(p, key, kl) && p[kl] == '=') {
            p += kl + 1;
            size_t o = 0;
            if (*p == '"') {
                p++;
                while (*p && *p != '"' && o + 1 < cap)
                    out[o++] = *p++;
            } else {
                while (*p && *p != ';' && *p != ' ' && *p != '\t' && o + 1 < cap)
                    out[o++] = *p++;
            }
            out[o] = '\0';
            return o > 0;
        }
    }
    return false;
}

/* Append decoded text collapsing whitespace; stops when the budget is used. */
static void text_append(Text *t, const char *s, size_t n)
{
    for (size_t i = 0; i < n && t->len + 1 < t->cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\0')
            break;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            t->pending_space = t->len > 0;
            continue;
        }
        if (c < 0x20 || c == 0x7f)
            continue;
        if (t->pending_space) {
            t->out[t->len++] = ' ';
            t->pending_space = false;
            if (t->len + 1 >= t->cap)
                break;
        }
        t->out[t->len++] = (char)c;
    }
    t->out[t->len] = '\0';
}

/* Strip tags and the contents of <script>/<style>, in place. */
static size_t strip_html(char *s, size_t n)
{
    size_t o = 0;
    for (size_t i = 0; i < n;) {
        if (s[i] == '<') {
            bool skip_block = false;
            const char *blk = nullptr;
            if (i + 7 < n && util_ci_eq(s + i, "<script", 7)) { skip_block = true; blk = "</script"; }
            else if (i + 6 < n && util_ci_eq(s + i, "<style", 6)) { skip_block = true; blk = "</style"; }
            size_t j = i + 1;
            if (skip_block) {
                size_t bl = strlen(blk);
                while (j < n && !(s[j] == '<' && j + bl <= n && util_ci_eq(s + j, blk, bl)))
                    j++;
            }
            while (j < n && s[j] != '>')
                j++;
            i = (j < n) ? j + 1 : n;
            if (o > 0 && s[o - 1] != ' ')
                s[o++] = ' ';
            continue;
        }
        s[o++] = s[i++];
    }
    return o;
}

static bool extract_entity(const char *e, size_t el, int kind, Text *t, int depth);

/* Find "--boundary" at the start of a line, at or after 'from'. */
static size_t find_delim(const char *b, size_t bl, size_t from, const char *delim, size_t dl)
{
    size_t p = from;
    if (p > 0 && p <= bl && b[p - 1] != '\n') {
        while (p < bl && b[p] != '\n')
            p++;
        p++;
    }
    while (p < bl) {
        if (bl - p >= dl && memcmp(b + p, delim, dl) == 0)
            return p;
        while (p < bl && b[p] != '\n')
            p++;
        p++;
    }
    return SIZE_MAX;
}

static bool extract_multipart(const char *b, size_t bl, const char *boundary,
                              int kind, Text *t, int depth)
{
    char delim[140];
    int n = snprintf(delim, sizeof delim, "--%s", boundary);
    if (n < 3 || (size_t)n >= sizeof delim)
        return false;
    size_t dl = (size_t)n;

    size_t start = find_delim(b, bl, 0, delim, dl);
    while (start != SIZE_MAX) {
        size_t after = start + dl;
        if (after + 1 < bl && b[after] == '-' && b[after + 1] == '-')
            break; /* closing delimiter */
        while (after < bl && b[after] != '\n')
            after++;
        after++;
        if (after >= bl)
            break;
        size_t next = find_delim(b, bl, after, delim, dl);
        size_t pend = (next == SIZE_MAX) ? bl : next;
        if (extract_entity(b + after, pend - after, kind, t, depth + 1))
            return true;
        start = next;
    }
    return false;
}

/* kind 0 = text/plain, 1 = text/html. h/b are header and body of one entity. */
static bool extract_parts(const char *h, size_t hl, const char *b, size_t bl,
                          int kind, Text *t, int depth)
{
    if (depth > MIME_MAX_DEPTH)
        return false;

    char ct[256];
    if (!hdr_get(h, hl, "Content-Type", ct, sizeof ct))
        (void)util_copy(ct, sizeof ct, "text/plain");

    if (util_ci_prefix(ct, "multipart/")) {
        char bnd[128];
        if (!param_get(ct, "boundary", bnd, sizeof bnd))
            return false;
        return extract_multipart(b, bl, bnd, kind, t, depth);
    }

    bool want = (kind == 0) ? util_ci_prefix(ct, "text/plain") : util_ci_prefix(ct, "text/html");
    if (!want)
        return false;

    char disp[64];
    if (hdr_get(h, hl, "Content-Disposition", disp, sizeof disp) && util_ci_prefix(disp, "attachment"))
        return false;

    char cte[64] = "";
    (void)hdr_get(h, hl, "Content-Transfer-Encoding", cte, sizeof cte);

    char tmp[DECODE_MAX];
    size_t n;
    if (util_ci_prefix(cte, "base64"))
        n = mime_b64_decode(b, bl, tmp, sizeof tmp - 1);
    else if (util_ci_prefix(cte, "quoted-printable"))
        n = qp_decode(b, bl, tmp, sizeof tmp - 1, false);
    else {
        n = bl < sizeof tmp - 1 ? bl : sizeof tmp - 1;
        memcpy(tmp, b, n);
    }
    tmp[n] = '\0';
    if (kind == 1)
        n = strip_html(tmp, n);
    text_append(t, tmp, n);
    return t->len > 0;
}

/* Split an entity into headers and body at the first blank line. */
static bool extract_entity(const char *e, size_t el, int kind, Text *t, int depth)
{
    size_t i = 0, hl = 0, bstart = el;
    while (i < el) {
        size_t ls = i;
        while (i < el && e[i] != '\n')
            i++;
        size_t le = i;
        if (i < el)
            i++;
        if (le == ls || (le == ls + 1 && e[ls] == '\r')) { /* blank line */
            hl = ls;
            bstart = i;
            break;
        }
    }
    return extract_parts(e, hl, e + bstart, el - bstart, kind, t, depth);
}

static void clean_field(char *dst, size_t cap, const char *raw)
{
    mime_decode_words(raw, dst, cap);
    util_utf8_clean(dst);
    for (char *p = dst; *p; p++)
        if (*p == '\n')
            *p = ' ';
    util_trim(dst);
}

/* Build Mail from the fetched header block and (possibly partial) body. */
void mime_parse(const char *h, size_t hl, const char *b, size_t bl, Mail *m)
{
    char raw[512];
    m->from[0] = m->subject[0] = m->message_id[0] = m->body[0] = '\0';

    if (hdr_get(h, hl, "From", raw, sizeof raw))
        clean_field(m->from, sizeof m->from, raw);
    if (hdr_get(h, hl, "Subject", raw, sizeof raw))
        clean_field(m->subject, sizeof m->subject, raw);
    if (hdr_get(h, hl, "Message-ID", raw, sizeof raw))
        clean_field(m->message_id, sizeof m->message_id, raw);

    Text t = { m->body, sizeof m->body, 0, false };
    if (!extract_parts(h, hl, b, bl, 0, &t, 0)) {
        t.len = 0;
        t.pending_space = false;
        (void)extract_parts(h, hl, b, bl, 1, &t, 0);
    }
    util_utf8_clean(m->body);
    util_utf8_truncate(m->body, MIME_BODY_CHARS);
    util_trim(m->body);
}
