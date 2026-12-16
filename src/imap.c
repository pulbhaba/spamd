/* imap.c - see imap.h. */
#include "imap.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "util.h"

typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
    bool   truncated;
} Sink;

static size_t sink_cb(char *p, size_t size, size_t nmemb, void *ud)
{
    Sink *s = ud;
    size_t total = size * nmemb;
    size_t room = s->cap - 1 - s->len;
    size_t take = total < room ? total : room;
    memcpy(s->buf + s->len, p, take);
    s->len += take;
    s->buf[s->len] = '\0';
    if (take < total)
        s->truncated = true;
    return total; /* excess is discarded, transfer continues */
}

static void sink_init(Sink *s, char *buf, size_t cap)
{
    s->buf = buf;
    s->cap = cap;
    s->len = 0;
    s->truncated = false;
    buf[0] = '\0';
}

int imap_init(Imap *im, const char *host, unsigned port, const char *user,
              const char *moved_folder, const char *ca_path)
{
    memset(im, 0, sizeof *im);
    im->port = port;
    if (util_copy(im->host, sizeof im->host, host) != E_OK
        || util_copy(im->user, sizeof im->user, user) != E_OK
        || util_copy(im->moved_folder, sizeof im->moved_folder, moved_folder) != E_OK
        || util_copy(im->ca_path, sizeof im->ca_path, ca_path) != E_OK)
        return E_RANGE;
    im->curl = curl_easy_init();
    return im->curl ? E_OK : E_NET;
}

void imap_free(Imap *im)
{
    if (im->curl)
        curl_easy_cleanup(im->curl);
    explicit_bzero(im, sizeof *im);
}

static int set_secret(Imap *im, const char *s, bool bearer)
{
    if (util_copy(im->secret, sizeof im->secret, s) != E_OK)
        return E_RANGE;
    im->bearer = bearer;
    return E_OK;
}

int imap_set_password(Imap *im, const char *password) { return set_secret(im, password, false); }
int imap_set_bearer(Imap *im, const char *access_token) { return set_secret(im, access_token, true); }
const char *imap_error(const Imap *im) { return im->err; }

/* Resets the (persistent) handle and applies all per-request options. */
static bool prepare(Imap *im, const char *url, const char *custom, Sink *s)
{
    CURL *c = im->curl;
    curl_easy_reset(c);
    im->err[0] = '\0';
    bool ok = curl_easy_setopt(c, CURLOPT_URL, url) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_USERNAME, im->user) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_USE_SSL, (long)CURLUSESSL_ALL) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "imaps") == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_CAINFO, im->ca_path) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 20L) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_TIMEOUT, 90L) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_TCP_KEEPALIVE, 1L) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_ERRORBUFFER, im->err) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, sink_cb) == CURLE_OK
        && curl_easy_setopt(c, CURLOPT_WRITEDATA, s) == CURLE_OK
        && (!custom || curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, custom) == CURLE_OK);
    if (!ok)
        return false;
    return im->bearer
        ? curl_easy_setopt(c, CURLOPT_XOAUTH2_BEARER, im->secret) == CURLE_OK
        : curl_easy_setopt(c, CURLOPT_PASSWORD, im->secret) == CURLE_OK;
}

static int perform(Imap *im, const char *url, const char *custom, Sink *s)
{
    if (!prepare(im, url, custom, s))
        return E_NET;
    CURLcode rc = curl_easy_perform(im->curl);
    if (rc == CURLE_OK)
        return E_OK;
    if (im->err[0] == '\0')
        (void)snprintf(im->err, sizeof im->err, "%s", curl_easy_strerror(rc));
    return rc == CURLE_LOGIN_DENIED ? E_AUTH : E_NET;
}

/* Percent-encodes a mailbox name for a URL path, keeping the '/' hierarchy
 * separator.  Config validation already rejects quotes and control chars. */
static int path_encode(const char *src, char *out, size_t cap)
{
    size_t o = 0;
    for (; *src; src++) {
        unsigned char c = (unsigned char)*src;
        if (isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~' || c == '/') {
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

/* Runs a custom IMAP command with folder selected. */
static int folder_cmd(Imap *im, const char *folder, const char *cmd, Sink *s)
{
    char enc[256], url[512];
    if (path_encode(folder, enc, sizeof enc) != E_OK)
        return E_RANGE;
    int n = snprintf(url, sizeof url, "imaps://%s:%u/%s", im->host, im->port, enc);
    if (n < 0 || (size_t)n >= sizeof url)
        return E_RANGE;
    return perform(im, url, cmd, s);
}

static int quiet_cmd(Imap *im, const char *folder, const char *cmd)
{
    char tmp[256];
    Sink s;
    sink_init(&s, tmp, sizeof tmp);
    return folder_cmd(im, folder, cmd, &s);
}

/* Formats into cmd and runs it in folder; E_RANGE if it was truncated. */
static int run_fmt(Imap *im, const char *folder, const char *fmt, unsigned uid, const char *arg)
{
    char cmd[320];
    int n = snprintf(cmd, sizeof cmd, fmt, uid, arg);
    if (n < 0 || (size_t)n >= sizeof cmd)
        return E_RANGE;
    return quiet_cmd(im, folder, cmd);
}

size_t imap_parse_search(const char *resp, size_t len, bool truncated,
                         const SeenSet *seen, uint32_t *uids, size_t max)
{
    const char *p = resp, *end = resp + len;
    const char *tag = nullptr;
    for (const char *q = p; q + 8 <= end; q++) {
        if (memcmp(q, "* SEARCH", 8) == 0) { tag = q + 8; break; }
    }
    if (!tag)
        return 0;

    size_t n = 0;
    p = tag;
    while (p < end && *p != '\r' && *p != '\n' && n < max) {
        if (!isdigit((unsigned char)*p)) { p++; continue; }
        unsigned long v = 0;
        bool overflow = false;
        while (p < end && isdigit((unsigned char)*p)) {
            v = v * 10 + (unsigned long)(*p - '0');
            if (v > UINT32_MAX)
                overflow = true; /* keep consuming digits, then ignore the number */
            if (overflow)
                v = UINT32_MAX;  /* stop the accumulator from wrapping */
            p++;
        }
        if (overflow)
            v = 0;
        if (p >= end && truncated)
            break; /* last number may be cut off */
        if (v == 0)
            continue;
        if (!seen || !seen_has(seen, (uint32_t)v))
            uids[n++] = (uint32_t)v;
    }
    return n;
}

int imap_search(Imap *im, const char *folder, const char *criteria, const SeenSet *seen,
                char *scratch, size_t cap, uint32_t *uids, size_t max, size_t *count)
{
    char cmd[160];
    int n = snprintf(cmd, sizeof cmd, "UID SEARCH %s", criteria);
    if (n < 0 || (size_t)n >= sizeof cmd)
        return E_RANGE;

    Sink s;
    sink_init(&s, scratch, cap);
    int rc = folder_cmd(im, folder, cmd, &s);
    if (rc != E_OK)
        return rc;
    *count = imap_parse_search(scratch, s.len, s.truncated, seen, uids, max);
    return E_OK;
}

int imap_fetch(Imap *im, const char *folder, uint32_t uid, const char *section, size_t partial,
               char *buf, size_t cap, size_t *len)
{
    char enc[256], url[768];
    if (path_encode(folder, enc, sizeof enc) != E_OK)
        return E_RANGE;
    int n;
    if (partial)
        n = snprintf(url, sizeof url, "imaps://%s:%u/%s/;UID=%u/;SECTION=%s/;PARTIAL=0.%zu",
                     im->host, im->port, enc, (unsigned)uid, section, partial);
    else
        n = snprintf(url, sizeof url, "imaps://%s:%u/%s/;UID=%u/;SECTION=%s",
                     im->host, im->port, enc, (unsigned)uid, section);
    if (n < 0 || (size_t)n >= sizeof url)
        return E_RANGE;

    Sink s;
    sink_init(&s, buf, cap);
    int rc = perform(im, url, nullptr, &s);
    *len = s.len;
    return rc;
}

int imap_mark_unseen(Imap *im, uint32_t uid)
{
    return run_fmt(im, "INBOX", "UID STORE %u -FLAGS (\\Seen)%s", (unsigned)uid, "");
}

static int move_once(Imap *im, const char *from, uint32_t uid)
{
    if (run_fmt(im, from, "UID MOVE %u \"%s\"", (unsigned)uid, im->moved_folder) == E_OK)
        return E_OK;

    /* Fallback for servers without RFC 6851 MOVE: COPY + \Deleted + EXPUNGE. */
    int rc = run_fmt(im, from, "UID COPY %u \"%s\"", (unsigned)uid, im->moved_folder);
    if (rc != E_OK)
        return rc;
    rc = run_fmt(im, from, "UID STORE %u +FLAGS (\\Deleted)%s", (unsigned)uid, "");
    if (rc != E_OK)
        return rc;
    if (run_fmt(im, from, "UID EXPUNGE %u%s", (unsigned)uid, "") == E_OK)
        return E_OK;
    return quiet_cmd(im, from, "EXPUNGE");
}

static int create_moved_folder(Imap *im)
{
    char cmd[320];
    int n = snprintf(cmd, sizeof cmd, "CREATE \"%s\"", im->moved_folder);
    if (n < 0 || (size_t)n >= sizeof cmd)
        return E_RANGE;
    return quiet_cmd(im, "INBOX", cmd);
}

int imap_move_to_spam(Imap *im, const char *from, uint32_t uid)
{
    if (move_once(im, from, uid) == E_OK)
        return E_OK;
    /* Most likely the folder does not exist yet: create it and retry once. */
    if (create_moved_folder(im) != E_OK)
        return E_IO;
    return move_once(im, from, uid);
}
