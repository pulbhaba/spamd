/* oauth.h - OAuth2 for Gmail (authorization code + PKCE, loopback redirect) and
 * Outlook.com (device code), both as public "installed app" clients.
 *
 * Lifecycle: oauth_init -> oauth_load (daemon) or oauth_login (`spamd --auth`)
 * -> oauth_ensure before each use -> oauth_free.  The OAuth struct owns the
 * access token (memory only) and a copy of the refresh token; the refresh
 * token is persisted to token_file (mode 0600, atomic rename). */
#pragma once

#include <stdio.h>
#include <time.h>

#include "config.h"

typedef struct {
    AuthKind kind;
    char     client_id[256];
    char     client_secret[256];
    char     token_file[256];
    char     ca_path[256];
    char     refresh[1024];
    char     access[4096];
    time_t   expires;        /* access token expiry (wall clock) */
    bool     save_failed;    /* last refresh could not be persisted; caller may warn */
    char     err[192];       /* last server-side error text, for the caller to log */
} OAuth;

/* Copies settings out of the account; no I/O.  E_CONFIG for AUTH_PASSWORD. */
int oauth_init(OAuth *o, const Account *a, const char *ca_path);

/* Reads the refresh token from token_file.  E_IO if missing/unreadable. */
int oauth_load(OAuth *o);

/* Makes sure o->access is valid for at least 120 more seconds, refreshing if
 * needed (or always when force).  E_AUTH if the refresh token was rejected
 * (the user must run `spamd --auth` again), E_NET on transport trouble. */
int oauth_ensure(OAuth *o, time_t now, bool force);

/* Interactive first-time login; prompts on out, reads a pasted URL from in
 * (Google only).  Saves the refresh token to token_file. */
int oauth_login(OAuth *o, const char *email, FILE *in, FILE *out);

/* Wipes all tokens and secrets. */
void oauth_free(OAuth *o);

/* PKCE S256 challenge (base64url of SHA-256) for a verifier; exposed for tests. */
int oauth_pkce_challenge(const char *verifier, char *out, size_t cap);

/* Exposed for tests: interprets a token endpoint reply, storing the access
 * token and persisting a rotated refresh token.  E_AUTH when the grant was
 * rejected, E_NET for other server errors (o->err explains). */
int oauth_apply_reply(OAuth *o, const char *reply, size_t len, time_t now);
