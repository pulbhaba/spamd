/* config.h - accounts.conf / environment parsing and validation.
 *
 * Values that end up in IMAP commands, URLs or file paths are validated here
 * so no other module has to worry about injection.  config_load may log
 * diagnostics (with line numbers) because the operator has to fix the file;
 * every other module reports through return codes only. */
#pragma once

#include <stddef.h>

constexpr int MAX_ACCOUNTS = 8;

typedef enum { AUTH_PASSWORD, AUTH_GOOGLE, AUTH_MICROSOFT } AuthKind;

typedef struct {
    char     name[32];          /* [section] name: [A-Za-z0-9_-]+ */
    char     host[128];
    char     email[128];
    char     spam_folder[128];   /* trained as spam; also the provider's junk folder */
    char     moved_folder[128];  /* where spamd puts what it detects (default "spamd") */
    unsigned port;
    AuthKind auth;
    char     password[256];       /* auth=password */
    char     client_id[256];      /* auth=google|microsoft */
    char     client_secret[256];  /* auth=google only */
    char     token_file[256];     /* refresh token, written by `spamd --auth` */
    char     bayes_file[256];     /* learned spam statistics for this mailbox */
} Account;

typedef struct {
    Account acct[MAX_ACCOUNTS];
    int     n;
    char    ca_path[256];
    char    token_dir[192];
} Config;

/* Sets defaults (CA bundle, token dir) and zeroes the accounts. */
void config_init(Config *c, const char *ca_path, const char *token_dir);

/* Parses an INI-style file into c.  Returns E_IO if it cannot be opened,
 * E_CONFIG if invalid (reason logged), E_OK otherwise (at least one account). */
int config_load(Config *c, const char *path);

/* Fallback: one password account from SPAMD_HOST/PORT/EMAIL/PASSWORD/SPAM_FOLDER. */
int config_from_env(Config *c);

/* Returns the account called name, or nullptr. */
const Account *config_find(const Config *c, const char *name);

/* Wipes all secrets (call before exit). */
void config_scrub(Config *c);
