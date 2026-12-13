/* oauth.c - see oauth.h. */
#include "oauth.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#include "http.h"
#include "json.h"
#include "sha256.h"
#include "util.h"

constexpr time_t REFRESH_MARGIN = 120;
constexpr size_t REPLY_CAP      = 12288;
constexpr size_t FORM_CAP       = 4096;
static const char GOOGLE_REDIRECT[] = "http://127.0.0.1:8085";

typedef struct {
    const char *auth_url;    /* browser consent page (Google) */
    const char *device_url;  /* device-code endpoint (Microsoft) */
    const char *token_url;
    const char *scope;
} Provider;

static const Provider MICROSOFT = {
    nullptr,
    "https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode",
    "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
    "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
};

static const Provider GOOGLE = {
    "https://accounts.google.com/o/oauth2/v2/auth",
    nullptr,
    "https://oauth2.googleapis.com/token",
    "https://mail.google.com/",
};

static const Provider *provider(AuthKind k)
{
    return k == AUTH_GOOGLE ? &GOOGLE : &MICROSOFT;
}

/* ------------------------------------------------------------------------ */
/* Setup and token file                                                     */
/* ------------------------------------------------------------------------ */

int oauth_init(OAuth *o, const Account *a, const char *ca_path)
{
    memset(o, 0, sizeof *o);
    if (a->auth == AUTH_PASSWORD)
        return E_CONFIG;
    o->kind = a->auth;
    if (util_copy(o->client_id, sizeof o->client_id, a->client_id) != E_OK
        || util_copy(o->client_secret, sizeof o->client_secret, a->client_secret) != E_OK
        || util_copy(o->token_file, sizeof o->token_file, a->token_file) != E_OK
        || util_copy(o->ca_path, sizeof o->ca_path, ca_path) != E_OK)
        return E_RANGE;
    return E_OK;
}

void oauth_free(OAuth *o)
{
    explicit_bzero(o, sizeof *o);
}

int oauth_load(OAuth *o)
{
    FILE *f = fopen(o->token_file, "r");
    if (!f)
        return E_IO;
    size_t n = fread(o->refresh, 1, sizeof o->refresh - 1, f);
    bool bad = ferror(f) || !feof(f);
    fclose(f);
    if (bad) {
        explicit_bzero(o->refresh, sizeof o->refresh);
        return E_IO;
    }
    o->refresh[n] = '\0';
    util_trim(o->refresh);
    for (const char *p = o->refresh; *p; p++)
        if ((unsigned char)*p <= ' ' || (unsigned char)*p >= 0x7f)
            return E_PARSE;
    return o->refresh[0] ? E_OK : E_PARSE;
}

/* Writes the refresh token atomically with mode 0600. */
static int token_save(const OAuth *o)
{
    char tmp[sizeof o->token_file + 8];
    int n = snprintf(tmp, sizeof tmp, "%s.tmp", o->token_file);
    if (n < 0 || (size_t)n >= sizeof tmp)
        return E_RANGE;

    (void)unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return E_IO;

    size_t len = strlen(o->refresh);
    int rc = E_IO;
    if (write(fd, o->refresh, len) == (ssize_t)len && write(fd, "\n", 1) == 1 && fsync(fd) == 0)
        rc = E_OK;
    if (close(fd) != 0)
        rc = E_IO;
    if (rc == E_OK && rename(tmp, o->token_file) != 0)
        rc = E_IO;
    if (rc != E_OK)
        (void)unlink(tmp);
    return rc;
}

/* ------------------------------------------------------------------------ */
/* Token endpoint                                                           */
/* ------------------------------------------------------------------------ */

static void note_error(OAuth *o, const char *reply, size_t len)
{
    char e[64] = "", d[112] = "";
    (void)json_get_string(reply, len, "error", e, sizeof e);
    (void)json_get_string(reply, len, "error_description", d, sizeof d);
    /* keep only the first line of the description (MS appends trace ids) */
    char *nl = strchr(d, '\r');
    if (nl) *nl = '\0';
    nl = strchr(d, '\n');
    if (nl) *nl = '\0';
    (void)snprintf(o->err, sizeof o->err, "%s%s%s", e[0] ? e : "unknown_error", d[0] ? ": " : "", d);
}

/* Interprets a token endpoint reply: stores access (+ rotated refresh) token. */
int oauth_apply_reply(OAuth *o, const char *reply, size_t len, time_t now)
{
    char access[sizeof o->access];
    if (json_get_string(reply, len, "access_token", access, sizeof access) != E_OK) {
        note_error(o, reply, len);
        char e[64] = "";
        (void)json_get_string(reply, len, "error", e, sizeof e);
        /* invalid_grant: refresh token revoked/expired; the rest are retryable */
        return (strcmp(e, "invalid_grant") == 0 || strcmp(e, "invalid_client") == 0
                || strcmp(e, "unauthorized_client") == 0) ? E_AUTH : E_NET;
    }
    long ttl = 3600;
    (void)json_get_long(reply, len, "expires_in", &ttl);
    if (ttl < 60 || ttl > 86400)
        ttl = 3600;

    char refresh[sizeof o->refresh];
    bool rotated = json_get_string(reply, len, "refresh_token", refresh, sizeof refresh) == E_OK
                   && strcmp(refresh, o->refresh) != 0;

    memcpy(o->access, access, sizeof o->access);
    o->expires = now + (time_t)ttl;
    explicit_bzero(access, sizeof access);
    if (rotated) {
        memcpy(o->refresh, refresh, sizeof o->refresh);
        o->save_failed = token_save(o) != E_OK;
    }
    explicit_bzero(refresh, sizeof refresh);
    return E_OK;
}

/* POSTs form to the token endpoint and applies the reply. */
static int token_request(OAuth *o, const char *form, time_t now)
{
    char reply[REPLY_CAP];
    size_t rl = 0;
    long status = 0;
    int rc = http_post_form(provider(o->kind)->token_url, form, o->ca_path,
                            reply, sizeof reply, &rl, &status);
    if (rc != E_OK) {
        (void)snprintf(o->err, sizeof o->err, "token endpoint unreachable");
        return E_NET;
    }
    rc = oauth_apply_reply(o, reply, rl, now);
    explicit_bzero(reply, sizeof reply);
    return rc;
}

int oauth_ensure(OAuth *o, time_t now, bool force)
{
    if (!force && o->access[0] && o->expires - now > REFRESH_MARGIN)
        return E_OK;
    if (!o->refresh[0])
        return E_AUTH;

    char form[FORM_CAP];
    size_t n = 0;
    int rc = http_form_add(form, sizeof form, &n, "client_id", o->client_id);
    if (rc == E_OK && o->kind == AUTH_GOOGLE && o->client_secret[0])
        rc = http_form_add(form, sizeof form, &n, "client_secret", o->client_secret);
    if (rc == E_OK) rc = http_form_add(form, sizeof form, &n, "grant_type", "refresh_token");
    if (rc == E_OK) rc = http_form_add(form, sizeof form, &n, "refresh_token", o->refresh);
    if (rc == E_OK && o->kind == AUTH_MICROSOFT)
        rc = http_form_add(form, sizeof form, &n, "scope", provider(o->kind)->scope);
    if (rc == E_OK)
        rc = token_request(o, form, now);
    explicit_bzero(form, sizeof form);
    return rc;
}

/* ------------------------------------------------------------------------ */
/* Interactive login                                                        */
/* ------------------------------------------------------------------------ */

static const char B64URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* Unpadded base64url. */
static int b64url(const unsigned char *in, size_t n, char *out, size_t cap)
{
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        size_t chars = (n - i >= 3) ? 4 : (n - i) + 1;
        if (o + chars >= cap)
            return E_RANGE;
        for (size_t k = 0; k < chars; k++)
            out[o++] = B64URL[(v >> (18 - 6 * k)) & 0x3F];
    }
    out[o] = '\0';
    return E_OK;
}

int oauth_pkce_challenge(const char *verifier, char *out, size_t cap)
{
    unsigned char md[SHA256_LEN];
    sha256(verifier, strlen(verifier), md);
    return b64url(md, sizeof md, out, cap);
}

static int random_token(char *out, size_t cap)
{
    unsigned char r[32];
    if (getrandom(r, sizeof r, 0) != (ssize_t)sizeof r)
        return E_IO;
    int rc = b64url(r, sizeof r, out, cap);
    explicit_bzero(r, sizeof r);
    return rc;
}

static int login_google(OAuth *o, const char *email, FILE *in, FILE *out)
{
    char verifier[64], challenge[64], state[64];
    if (random_token(verifier, sizeof verifier) != E_OK || random_token(state, sizeof state) != E_OK
        || oauth_pkce_challenge(verifier, challenge, sizeof challenge) != E_OK)
        return E_IO;

    char q[FORM_CAP];
    size_t n = 0;
    int rc = http_form_add(q, sizeof q, &n, "client_id", o->client_id);
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "redirect_uri", GOOGLE_REDIRECT);
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "response_type", "code");
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "scope", GOOGLE.scope);
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "access_type", "offline");
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "prompt", "consent");
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "login_hint", email);
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "state", state);
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "code_challenge", challenge);
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "code_challenge_method", "S256");
    if (rc != E_OK)
        return rc;

    fprintf(out,
            "\n1. Open this address in any browser and sign in as %s:\n\n   %s?%s\n\n"
            "2. Approve access.  The browser will then fail to load a page at\n"
            "   %s/?code=...   - that is expected.\n"
            "3. Copy the full address from the browser's address bar and paste it here:\n\n> ",
            email, GOOGLE.auth_url, q, GOOGLE_REDIRECT);
    fflush(out);

    char line[2048];
    if (!fgets(line, sizeof line, in))
        return E_IO;
    util_trim(line);

    char code[1024], got_state[64];
    if (strncmp(line, "http", 4) == 0) {
        if (http_query_param(line, "code", code, sizeof code) != E_OK)
            return E_PARSE;
        if (http_query_param(line, "state", got_state, sizeof got_state) != E_OK
            || strcmp(got_state, state) != 0) {
            (void)snprintf(o->err, sizeof o->err, "state mismatch: paste the address from this login attempt");
            return E_AUTH;
        }
    } else if (util_copy(code, sizeof code, line) != E_OK || code[0] == '\0') {
        return E_PARSE;
    }

    n = 0;
    rc = http_form_add(q, sizeof q, &n, "code", code);
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "client_id", o->client_id);
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "client_secret", o->client_secret);
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "redirect_uri", GOOGLE_REDIRECT);
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "grant_type", "authorization_code");
    if (rc == E_OK) rc = http_form_add(q, sizeof q, &n, "code_verifier", verifier);
    if (rc == E_OK)
        rc = token_request(o, q, time(nullptr));
    explicit_bzero(q, sizeof q);
    explicit_bzero(verifier, sizeof verifier);
    explicit_bzero(code, sizeof code);
    return rc;
}

static int login_microsoft(OAuth *o, FILE *out)
{
    char form[FORM_CAP], reply[REPLY_CAP];
    size_t n = 0, rl = 0;
    long status = 0;

    int rc = http_form_add(form, sizeof form, &n, "client_id", o->client_id);
    if (rc == E_OK) rc = http_form_add(form, sizeof form, &n, "scope", MICROSOFT.scope);
    if (rc != E_OK)
        return rc;
    if (http_post_form(MICROSOFT.device_url, form, o->ca_path, reply, sizeof reply, &rl, &status) != E_OK)
        return E_NET;

    char device_code[1024], user_code[64], uri[256];
    long interval = 5, lifetime = 900;
    if (json_get_string(reply, rl, "device_code", device_code, sizeof device_code) != E_OK
        || json_get_string(reply, rl, "user_code", user_code, sizeof user_code) != E_OK
        || json_get_string(reply, rl, "verification_uri", uri, sizeof uri) != E_OK) {
        note_error(o, reply, rl);
        return E_AUTH;
    }
    (void)json_get_long(reply, rl, "interval", &interval);
    (void)json_get_long(reply, rl, "expires_in", &lifetime);
    if (interval < 1 || interval > 60)
        interval = 5;

    fprintf(out, "\nOpen %s in any browser, sign in, and enter the code:  %s\n\nWaiting...\n",
            uri, user_code);
    fflush(out);

    n = 0;
    rc = http_form_add(form, sizeof form, &n, "grant_type", "urn:ietf:params:oauth:grant-type:device_code");
    if (rc == E_OK) rc = http_form_add(form, sizeof form, &n, "client_id", o->client_id);
    if (rc == E_OK) rc = http_form_add(form, sizeof form, &n, "device_code", device_code);
    if (rc != E_OK)
        return rc;

    for (time_t deadline = time(nullptr) + lifetime; time(nullptr) < deadline;) {
        sleep((unsigned)interval);
        if (http_post_form(MICROSOFT.token_url, form, o->ca_path, reply, sizeof reply, &rl, &status) != E_OK)
            continue; /* transient; keep polling until the code expires */
        char e[64] = "";
        if (json_get_string(reply, rl, "error", e, sizeof e) == E_OK) {
            if (strcmp(e, "authorization_pending") == 0)
                continue;
            if (strcmp(e, "slow_down") == 0) {
                interval += 5;
                continue;
            }
            note_error(o, reply, rl);
            return E_AUTH;
        }
        rc = oauth_apply_reply(o, reply, rl, time(nullptr));
        explicit_bzero(reply, sizeof reply);
        explicit_bzero(device_code, sizeof device_code);
        return rc;
    }
    (void)snprintf(o->err, sizeof o->err, "the code expired before you signed in");
    return E_AUTH;
}

int oauth_login(OAuth *o, const char *email, FILE *in, FILE *out)
{
    int rc = (o->kind == AUTH_GOOGLE) ? login_google(o, email, in, out) : login_microsoft(o, out);
    if (rc != E_OK)
        return rc;
    if (!o->refresh[0]) {
        (void)snprintf(o->err, sizeof o->err,
                       "no refresh token returned; revoke the app's access in your account and retry");
        return E_AUTH;
    }
    /* oauth_apply_reply saved it if it differed from the (empty) previous one. */
    return o->save_failed ? E_IO : E_OK;
}
