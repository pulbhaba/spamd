/* config.c - see config.h. */
#include "config.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "util.h"

/* Values end up in IMAP commands or URLs: no control chars, quotes or
 * backslashes (blocks command injection through the config file). */
static bool safe_value(const char *s)
{
    if (*s == '\0')
        return false;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7f || c == '"' || c == '\\')
            return false;
    }
    return true;
}

static bool safe_host(const char *s)
{
    if (*s == '\0')
        return false;
    for (; *s; s++)
        if (!isalnum((unsigned char)*s) && *s != '.' && *s != '-')
            return false;
    return true;
}

/* The name becomes part of a token file path: keep it to a safe alphabet. */
static bool safe_name(const char *s)
{
    if (*s == '\0')
        return false;
    for (; *s; s++)
        if (!isalnum((unsigned char)*s) && *s != '-' && *s != '_')
            return false;
    return true;
}

static int parse_port(const char *val, unsigned *out)
{
    char *end;
    unsigned long p = strtoul(val, &end, 10);
    if (*val == '\0' || *end != '\0' || p == 0 || p > 65535)
        return E_PARSE;
    *out = (unsigned)p;
    return E_OK;
}

static int set_secret(char *dst, size_t cap, const char *val)
{
    return val[0] ? util_copy(dst, cap, val) : E_PARSE;
}

static int set_secret_env(char *dst, size_t cap, const char *envname)
{
    const char *v = getenv(envname);
    return (v && v[0]) ? util_copy(dst, cap, v) : E_PARSE;
}

static int set_auth(Account *a, const char *val)
{
    if (strcmp(val, "password") == 0)  a->auth = AUTH_PASSWORD;
    else if (strcmp(val, "google") == 0)    a->auth = AUTH_GOOGLE;
    else if (strcmp(val, "microsoft") == 0) a->auth = AUTH_MICROSOFT;
    else return E_PARSE;
    return E_OK;
}

static int set_field(Account *a, const char *key, const char *val)
{
    if (strcmp(key, "host") == 0)
        return safe_host(val) ? util_copy(a->host, sizeof a->host, val) : E_PARSE;
    if (strcmp(key, "port") == 0)
        return parse_port(val, &a->port);
    if (strcmp(key, "email") == 0)
        return safe_value(val) ? util_copy(a->email, sizeof a->email, val) : E_PARSE;
    if (strcmp(key, "spam_folder") == 0)
        return safe_value(val) ? util_copy(a->spam_folder, sizeof a->spam_folder, val) : E_PARSE;
    if (strcmp(key, "moved_folder") == 0)
        return safe_value(val) ? util_copy(a->moved_folder, sizeof a->moved_folder, val) : E_PARSE;
    if (strcmp(key, "auth") == 0)
        return set_auth(a, val);
    if (strcmp(key, "password") == 0)
        return set_secret(a->password, sizeof a->password, val);
    if (strcmp(key, "password_env") == 0)
        return set_secret_env(a->password, sizeof a->password, val);
    if (strcmp(key, "client_id") == 0)
        return safe_value(val) ? util_copy(a->client_id, sizeof a->client_id, val) : E_PARSE;
    if (strcmp(key, "client_id_env") == 0)
        return set_secret_env(a->client_id, sizeof a->client_id, val);
    if (strcmp(key, "client_secret") == 0)
        return set_secret(a->client_secret, sizeof a->client_secret, val);
    if (strcmp(key, "client_secret_env") == 0)
        return set_secret_env(a->client_secret, sizeof a->client_secret, val);
    if (strcmp(key, "bayes_file") == 0)
        return safe_value(val) ? util_copy(a->bayes_file, sizeof a->bayes_file, val) : E_PARSE;
    if (strcmp(key, "token_file") == 0)
        return safe_value(val) ? util_copy(a->token_file, sizeof a->token_file, val) : E_PARSE;
    return E_PARSE;
}

static void default_if_empty(char *dst, size_t cap, const char *value)
{
    if (dst[0] == '\0' && value)
        (void)util_copy(dst, cap, value);
}

/* Fills provider presets and env defaults once a section is fully read. */
static int finish_account(const Config *c, Account *a)
{
    if (a->auth == AUTH_GOOGLE) {
        default_if_empty(a->host, sizeof a->host, "imap.gmail.com");
        default_if_empty(a->spam_folder, sizeof a->spam_folder, "[Gmail]/Spam");
        default_if_empty(a->client_id, sizeof a->client_id, getenv("SPAMD_GOOGLE_CLIENT_ID"));
        default_if_empty(a->client_secret, sizeof a->client_secret, getenv("SPAMD_GOOGLE_CLIENT_SECRET"));
    } else if (a->auth == AUTH_MICROSOFT) {
        default_if_empty(a->host, sizeof a->host, "outlook.office365.com");
        default_if_empty(a->spam_folder, sizeof a->spam_folder, "Junk");
        default_if_empty(a->client_id, sizeof a->client_id, getenv("SPAMD_MICROSOFT_CLIENT_ID"));
    }
    const char *moved = getenv("SPAMD_MOVED_FOLDER");
    default_if_empty(a->moved_folder, sizeof a->moved_folder, (moved && moved[0]) ? moved : "spamd");
    if (!safe_value(a->moved_folder))
        return E_CONFIG;
    if (a->bayes_file[0] == '\0') {
        int n = snprintf(a->bayes_file, sizeof a->bayes_file, "%s/%s.bayes", c->token_dir, a->name);
        if (n < 0 || (size_t)n >= sizeof a->bayes_file)
            return E_RANGE;
    }
    if (a->auth != AUTH_PASSWORD && a->token_file[0] == '\0') {
        int n = snprintf(a->token_file, sizeof a->token_file, "%s/%s.token", c->token_dir, a->name);
        if (n < 0 || (size_t)n >= sizeof a->token_file)
            return E_RANGE;
    }

    if (!safe_host(a->host) || !a->email[0] || !a->spam_folder[0] || a->port == 0)
        return E_CONFIG;
    switch (a->auth) {
    case AUTH_PASSWORD:  return a->password[0] ? E_OK : E_CONFIG;
    case AUTH_MICROSOFT: return a->client_id[0] ? E_OK : E_CONFIG;
    case AUTH_GOOGLE:    return (a->client_id[0] && a->client_secret[0]) ? E_OK : E_CONFIG;
    }
    return E_CONFIG;
}

void config_init(Config *c, const char *ca_path, const char *token_dir)
{
    memset(c, 0, sizeof *c);
    (void)util_copy(c->ca_path, sizeof c->ca_path, ca_path);
    (void)util_copy(c->token_dir, sizeof c->token_dir, token_dir);
}

static Account *new_account(Config *c, const char *name)
{
    if (c->n >= MAX_ACCOUNTS || !safe_name(name))
        return nullptr;
    Account *a = &c->acct[c->n];
    memset(a, 0, sizeof *a);
    if (util_copy(a->name, sizeof a->name, name) != E_OK)
        return nullptr;
    a->port = 993;
    c->n++;
    return a;
}

int config_load(Config *c, const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return E_IO;

    struct stat st;
    if (fstat(fileno(f), &st) == 0 && (st.st_mode & 077))
        util_log("config", "warning: %s is accessible by group/other", path);

    char line[512];
    int lineno = 0;
    Account *cur = nullptr;
    int rc = E_OK;

    while (rc == E_OK && fgets(line, sizeof line, f)) {
        lineno++;
        size_t n = strlen(line);
        if (n == sizeof line - 1 && line[n - 1] != '\n') {
            util_log("config", "line %d too long", lineno);
            rc = E_CONFIG;
            break;
        }
        util_trim(line);
        if (line[0] == '\0' || line[0] == '#' || line[0] == ';')
            continue;

        if (line[0] == '[') {
            char *close = strchr(line, ']');
            if (close)
                *close = '\0';
            cur = close ? new_account(c, line + 1) : nullptr;
            if (!cur) {
                util_log("config", "line %d: bad section name or too many accounts", lineno);
                rc = E_CONFIG;
            }
            continue;
        }

        char *eq = strchr(line, '=');
        if (!eq || !cur) {
            util_log("config", "line %d: expected key=value inside a section", lineno);
            rc = E_CONFIG;
            break;
        }
        *eq = '\0';
        char *key = line, *val = eq + 1;
        util_trim(key);
        util_trim(val);
        if (set_field(cur, key, val) != E_OK) {
            util_log("config", "line %d: invalid or unknown setting '%s'", lineno, key);
            rc = E_CONFIG;
        }
    }
    fclose(f);

    for (int i = 0; rc == E_OK && i < c->n; i++) {
        if (finish_account(c, &c->acct[i]) != E_OK) {
            util_log("config", "account [%s] is incomplete or invalid", c->acct[i].name);
            rc = E_CONFIG;
        }
    }
    if (rc == E_OK && c->n == 0) {
        util_log("config", "no accounts defined");
        rc = E_CONFIG;
    }
    return rc;
}

int config_from_env(Config *c)
{
    const char *host = getenv("SPAMD_HOST");
    const char *port = getenv("SPAMD_PORT");
    const char *mail = getenv("SPAMD_EMAIL");
    const char *pass = getenv("SPAMD_PASSWORD");
    const char *spam = getenv("SPAMD_SPAM_FOLDER");
    if (!host || !mail || !pass || !spam)
        return E_CONFIG;

    c->n = 0;
    Account *a = new_account(c, "env");
    if (!a)
        return E_CONFIG;
    if (set_field(a, "host", host) != E_OK || set_field(a, "email", mail) != E_OK
        || set_field(a, "password", pass) != E_OK || set_field(a, "spam_folder", spam) != E_OK
        || (port && set_field(a, "port", port) != E_OK)
        || finish_account(c, a) != E_OK) {
        c->n = 0;
        return E_CONFIG;
    }
    return E_OK;
}

const Account *config_find(const Config *c, const char *name)
{
    for (int i = 0; i < c->n; i++)
        if (strcmp(c->acct[i].name, name) == 0)
            return &c->acct[i];
    return nullptr;
}

void config_scrub(Config *c)
{
    explicit_bzero(c, sizeof *c);
}
