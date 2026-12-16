/* imap.h - IMAP over libcurl (one persistent handle per account).
 *
 * The context does not own credentials beyond a copy of the current secret.
 * Large outputs go to caller-provided buffers.  Errors: E_AUTH when the server
 * rejects the login (caller may refresh a token and retry once), E_NET for
 * anything else; imap_error() has the transport's explanation. */
#pragma once

#include <curl/curl.h>
#include <stddef.h>
#include <stdint.h>

#include "seen.h"

typedef struct {
    CURL    *curl;
    char     host[128];
    char     user[128];
    char     moved_folder[128];
    char     ca_path[256];
    char     secret[4096];   /* password or OAuth2 bearer token */
    bool     bearer;
    unsigned port;
    char     err[CURL_ERROR_SIZE];
} Imap;

/* Prepares a session; opens no connection.  secret is set separately. */
int imap_init(Imap *im, const char *host, unsigned port, const char *user,
              const char *moved_folder, const char *ca_path);
void imap_free(Imap *im);

/* Sets the credential used by subsequent calls: a password, or an OAuth2
 * access token (XOAUTH2). */
int imap_set_password(Imap *im, const char *password);
int imap_set_bearer(Imap *im, const char *access_token);

/* Runs "UID SEARCH <criteria>" in folder and returns the matching UIDs in
 * ascending order (at most max, into uids), skipping any in seen (nullable).
 * criteria is built by our own code, never from mail or config.  scratch[cap]
 * holds the raw server reply. */
int imap_search(Imap *im, const char *folder, const char *criteria, const SeenSet *seen,
                char *scratch, size_t cap, uint32_t *uids, size_t max, size_t *count);

/* Fetches one BODY section of a UID in folder (partial == 0: whole section;
 * otherwise the first partial bytes) into buf[cap], NUL-terminated; *len is the
 * stored length (output beyond cap is dropped). */
int imap_fetch(Imap *im, const char *folder, uint32_t uid, const char *section, size_t partial,
               char *buf, size_t cap, size_t *len);

/* Clears \Seen on an INBOX UID (best effort after a fetch that may have set it). */
int imap_mark_unseen(Imap *im, uint32_t uid);

/* Moves a UID from folder `from` to the account's moved folder (MOVE, or
 * COPY+DELETE+EXPUNGE), creating the destination first if the server says it
 * is missing.  `from` must differ from the moved folder. */
int imap_move_to_spam(Imap *im, const char *from, uint32_t uid);

const char *imap_error(const Imap *im);

/* Exposed for tests: parses "* SEARCH 1 2 3" from resp[len]; seen may be nullptr. */
size_t imap_parse_search(const char *resp, size_t len, bool truncated,
                         const SeenSet *seen, uint32_t *uids, size_t max);
