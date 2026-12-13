/* http.c - see http.h. */
#include "http.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include <curl/curl.h>

#include "util.h"

int http_urlencode(const char *src, char *out, size_t cap)
{
    size_t o = 0;
    for (; *src; src++) {
        unsigned char c = (unsigned char)*src;
        if (isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
            if (o + 1 >= cap)
                return E_RANGE;
            out[o++] = (char)c;
        } else {
            if (o + 3 >= cap)
                return E_RANGE;
            (void)snprintf(out + o, 4, "%%%02X", c);
            o += 3;
        }
    }
    if (o >= cap)
        return E_RANGE;
    out[o] = '\0';
    return E_OK;
}

int http_form_add(char *buf, size_t cap, size_t *len, const char *key, const char *value)
{
    size_t l = *len;
    if (l > 0) {
        if (l + 1 >= cap)
            return E_RANGE;
        buf[l++] = '&';
    }
    size_t kl = strlen(key);
    if (l + kl + 1 >= cap)
        return E_RANGE;
    memcpy(buf + l, key, kl);
    l += kl;
    buf[l++] = '=';
    int rc = http_urlencode(value, buf + l, cap - l);
    if (rc != E_OK)
        return rc;
    *len = l + strlen(buf + l);
    return E_OK;
}

int http_query_param(const char *url, const char *key, char *out, size_t cap)
{
    const char *q = strchr(url, '?');
    q = q ? q + 1 : url;
    size_t kl = strlen(key);

    while (*q) {
        const char *amp = strchr(q, '&');
        size_t seg = amp ? (size_t)(amp - q) : strlen(q);
        if (seg > kl && memcmp(q, key, kl) == 0 && q[kl] == '=') {
            const char *v = q + kl + 1, *ve = q + seg;
            size_t o = 0;
            while (v < ve) {
                char c = *v;
                if (c == '%' && ve - v >= 3 && util_hexval(v[1]) >= 0 && util_hexval(v[2]) >= 0) {
                    c = (char)(util_hexval(v[1]) * 16 + util_hexval(v[2]));
                    v += 3;
                } else {
                    if (c == '+')
                        c = ' ';
                    v++;
                }
                if (o + 1 >= cap)
                    return E_RANGE;
                out[o++] = c;
            }
            out[o] = '\0';
            return o > 0 ? E_OK : E_PARSE;
        }
        if (!amp)
            break;
        q = amp + 1;
    }
    return E_PARSE;
}

typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
    bool   full;
} Reply;

static size_t reply_cb(char *p, size_t size, size_t nmemb, void *ud)
{
    Reply *r = ud;
    size_t total = size * nmemb;
    size_t room = r->cap - 1 - r->len;
    size_t take = total < room ? total : room;
    memcpy(r->buf + r->len, p, take);
    r->len += take;
    r->buf[r->len] = '\0';
    if (take < total)
        r->full = true;
    return total;
}

int http_post_form(const char *url, const char *body, const char *ca_path,
                   char *resp, size_t cap, size_t *resp_len, long *status)
{
    CURL *c = curl_easy_init();
    if (!c)
        return E_NET;

    Reply r = { resp, cap, 0, false };
    resp[0] = '\0';
    int rc = E_NET;

    if (curl_easy_setopt(c, CURLOPT_URL, url) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https") != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_POST, 1L) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_POSTFIELDS, body) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_CAINFO, ca_path) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 20L) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_TIMEOUT, 60L) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, reply_cb) != CURLE_OK
        || curl_easy_setopt(c, CURLOPT_WRITEDATA, &r) != CURLE_OK)
        goto out;

    if (curl_easy_perform(c) != CURLE_OK)
        goto out;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, status);
    *resp_len = r.len;
    rc = r.full ? E_RANGE : E_OK;

out:
    curl_easy_cleanup(c);
    return rc;
}
