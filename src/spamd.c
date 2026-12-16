/*
 * spamd - minimal IMAP spam filter daemon.
 *
 * Polls unread mail on several IMAP accounts and moves spam to the account's
 * spam folder.  Each mailbox has its own Bayesian filter that learns from the
 * user's own mail (spam folder = spam, read inbox mail = ham); a small local
 * GGUF model (llama.cpp) is only consulted when the filter is unsure or still
 * untrained.  Accounts log in with an app password, or with OAuth2 (Gmail,
 * Outlook.com).  All working memory lives in one static App; nothing is
 * allocated by this program inside the polling loop.
 *
 *   spamd [config]                 run the daemon
 *   spamd --auth ACCOUNT [config]  one-time OAuth2 login for ACCOUNT
 *
 * Build: see Makefile (C23).  Conventions: see AGENTS.md.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <curl/curl.h>

#include "bayes.h"
#include "config.h"
#include "imap.h"
#include "llm.h"
#include "mime.h"
#include "oauth.h"
#include "seen.h"
#include "util.h"

constexpr int    MAX_PER_CYCLE    = 50;     /* messages classified per account per poll */
constexpr size_t FETCH_BODY_BYTES = 12000;  /* partial BODY[TEXT] fetch size */
constexpr size_t HDR_BUF          = 4096;
constexpr size_t BODY_BUF         = FETCH_BODY_BYTES + 512;
constexpr size_t SEARCH_BUF       = 65536;
constexpr int    DEFAULT_INTERVAL = 60;
constexpr size_t LIST_MAX         = 4096;   /* UIDs listed per training search */
constexpr int    TRAIN_PER_CYCLE  = 20;     /* messages learned per folder per poll */
constexpr int    SWEEP_PER_CYCLE  = 20;     /* spam-folder messages moved per poll */
constexpr int    BOOT_MESSAGES    = 300;    /* newest messages used to bootstrap a folder */
constexpr int    BOOT_DAYS        = 60;
constexpr double SPAM_ABOVE       = 0.95;   /* Bayes score: confident spam */
constexpr double HAM_BELOW        = 0.05;   /* Bayes score: confident ham */

/* Headers we need from a fetch (percent-encoded for the IMAP URL). */
static const char HDR_SECTION[] =
    "HEADER.FIELDS%20(FROM%20SUBJECT%20MESSAGE-ID%20CONTENT-TYPE"
    "%20CONTENT-TRANSFER-ENCODING%20CONTENT-DISPOSITION)";

static_assert(MIME_BODY_CHARS < 4000);

/* Per-account runtime state. */
typedef struct {
    const Account *acct;
    Imap           imap;
    OAuth          oauth;
    SeenSet        seen;
    Bayes          bayes;
    bool           use_oauth;
    bool           ready;        /* false: skipped until restart (setup failed) */
    bool           save_warned;  /* already complained about an unwritable bayes file */
} Runtime;

/* Scratch buffers shared by all accounts (the loop is single-threaded). */
typedef struct {
    char search[SEARCH_BUF];
    char hdr[HDR_BUF];
    char body[BODY_BUF];
    uint32_t list[LIST_MAX];
    Mail mail;
} Work;

typedef struct {
    Config  cfg;
    Llm     llm;
    Runtime rt[MAX_ACCOUNTS];
    Work    work;
    bool    have_llm;
    bool    dry_run;     /* log verdicts but never move mail */
} App;

static volatile sig_atomic_t g_stop;

/* ------------------------------------------------------------------------ */
/* Credentials                                                              */
/* ------------------------------------------------------------------------ */

/* Makes the IMAP session's credential current (refreshing the OAuth token if
 * it is about to expire, or unconditionally when force). */
static int credentials_apply(Runtime *rt, bool force)
{
    if (!rt->use_oauth)
        return E_OK;

    const char *name = rt->acct->name;
    int rc = oauth_ensure(&rt->oauth, time(nullptr), force);
    if (rc != E_OK) {
        util_log(name, "token refresh failed (%s)%s", rt->oauth.err,
                 rc == E_AUTH ? ": run `spamd --auth` for this account again" : "");
        return rc;
    }
    if (rt->oauth.save_failed) {
        util_log(name, "warning: cannot save refreshed token to %s", rt->oauth.token_file);
        rt->oauth.save_failed = false;
    }
    return imap_set_bearer(&rt->imap, rt->oauth.access);
}

static void account_start(const Config *cfg, Runtime *rt, const Account *a)
{
    rt->acct = a;
    seen_init(&rt->seen);
    int br = bayes_load(&rt->bayes, a->bayes_file);
    if (br == E_PARSE)
        util_log(a->name, "ignoring incompatible filter data in %s; starting fresh", a->bayes_file);
    else if (br == E_OK)
        util_log(a->name, "filter loaded: %u spam / %u ham learned", rt->bayes.n_spam, rt->bayes.n_ham);
    if (imap_init(&rt->imap, a->host, a->port, a->email, a->moved_folder, cfg->ca_path) != E_OK) {
        util_log(a->name, "cannot set up IMAP session");
        return;
    }
    if (a->auth == AUTH_PASSWORD) {
        rt->ready = imap_set_password(&rt->imap, a->password) == E_OK;
        return;
    }
    rt->use_oauth = true;
    if (oauth_init(&rt->oauth, a, cfg->ca_path) != E_OK)
        return;
    if (oauth_load(&rt->oauth) != E_OK) {
        util_log(a->name, "no usable token in %s: run `spamd --auth %s` first", a->token_file, a->name);
        return;
    }
    rt->ready = true;
}

/* ------------------------------------------------------------------------ */
/* Polling                                                                  */
/* ------------------------------------------------------------------------ */

/* Fetches and parses one message of folder into w->mail. */
static int load_mail(Work *w, Imap *im, const char *folder, uint32_t uid)
{
    size_t hl = 0, bl = 0;
    int rc = imap_fetch(im, folder, uid, HDR_SECTION, 0, w->hdr, sizeof w->hdr, &hl);
    if (rc != E_OK)
        return rc;
    if (imap_fetch(im, folder, uid, "TEXT", FETCH_BODY_BYTES, w->body, sizeof w->body, &bl) != E_OK)
        bl = 0; /* classify on headers alone */
    mime_parse(w->hdr, hl, w->body, bl, &w->mail);
    return E_OK;
}

/* Bayes decides when it is confident; otherwise the LLM (if loaded) breaks the
 * tie.  Doubt means ham: we never move mail we are unsure about.  `by` and
 * `score` are for the log line. */
static int decide(App *app, Runtime *rt, const Mail *m, Verdict *v, const char **by, double *score)
{
    *score = bayes_score(&rt->bayes, m);
    if (bayes_ready(&rt->bayes)) {
        if (*score >= SPAM_ABOVE) { *v = V_SPAM; *by = "bayes"; return E_OK; }
        if (*score <= HAM_BELOW)  { *v = V_HAM;  *by = "bayes"; return E_OK; }
    }
    if (app->have_llm) {
        *by = "llm";
        return llm_classify(&app->llm, m, v);
    }
    *by = "bayes";
    *v = V_HAM;
    return E_OK;
}

static void process_uid(App *app, Runtime *rt, uint32_t uid)
{
    Work *w = &app->work;
    const char *name = rt->acct->name;
    Imap *im = &rt->imap;

    int rc = load_mail(w, im, "INBOX", uid);
    if (rc != E_OK) {
        util_log(name, "uid %u: fetch failed: %s", (unsigned)uid, imap_error(im));
        return;
    }
    /* A plain BODY[] fetch may set \Seen; restore it (best effort). */
    (void)imap_mark_unseen(im, uid);

    Verdict v = V_HAM;
    const char *by = "";
    double score = 0.5;
    rc = decide(app, rt, &w->mail, &v, &by, &score);

    /* With no model and an untrained filter nothing can be judged yet: leave
     * the message to be looked at again once the filter has learned. */
    bool deferred = !app->have_llm && !bayes_ready(&rt->bayes);
    if (!deferred)
        seen_add(&rt->seen, uid);

    if (rc != E_OK) {
        util_log(name, "uid %u: classification error, left in place", (unsigned)uid);
    } else if (deferred) {
        util_log(name, "uid %u: left in place (filter still learning)", (unsigned)uid);
    } else if (v == V_HAM) {
        util_log(name, "uid %u: ham (%s, bayes %.2f)", (unsigned)uid, by, score);
    } else if (app->dry_run) {
        util_log(name, "uid %u: SPAM (%s, bayes %.2f) - dry run, not moved", (unsigned)uid, by, score);
    } else if (imap_move_to_spam(im, "INBOX", uid) == E_OK) {
        bayes_note_moved(&rt->bayes, bayes_mail_key(&w->mail)); /* do not learn from our own verdicts */
        util_log(name, "uid %u: SPAM (%s, bayes %.2f) -> %s", (unsigned)uid, by, score, rt->acct->moved_folder);
    } else {
        util_log(name, "uid %u: SPAM but move failed: %s", (unsigned)uid, imap_error(im));
    }
}

/* IMAP SEARCH wants dates like 05-Mar-2026 (English month names). */
static void imap_date(time_t t, char *out, size_t cap)
{
    static const char *const MON[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                       "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    struct tm tm;
    gmtime_r(&t, &tm);
    (void)snprintf(out, cap, "%d-%s-%04d", tm.tm_mday, MON[tm.tm_mon], tm.tm_year + 1900);
}

/* Learns a few more messages from folder: spam folder => spam, read inbox mail
 * => ham.  Progress is a UID high-water mark stored with the filter, so each
 * message is learned once.  The first run looks back BOOT_DAYS days. */
static void train_folder(App *app, Runtime *rt, const char *folder, bool spam)
{
    Work *w = &app->work;
    Bayes *b = &rt->bayes;
    uint32_t *mark = spam ? &b->spam_mark : &b->ham_mark;
    const char *only = spam ? "" : " SEEN";

    char crit[96];
    if (*mark == 0) {
        char d[16];
        imap_date(time(nullptr) - (time_t)BOOT_DAYS * 86400, d, sizeof d);
        (void)snprintf(crit, sizeof crit, "SINCE %s%s", d, only);
    } else {
        (void)snprintf(crit, sizeof crit, "UID %u:*%s", (unsigned)(*mark + 1), only);
    }

    size_t n = 0;
    if (imap_search(&rt->imap, folder, crit, nullptr, w->search, sizeof w->search,
                    w->list, LIST_MAX, &n) != E_OK)
        return;

    size_t first = (*mark == 0 && n > (size_t)BOOT_MESSAGES) ? n - (size_t)BOOT_MESSAGES : 0;
    int done = 0;
    for (size_t i = first; i < n && done < TRAIN_PER_CYCLE && !g_stop; i++) {
        uint32_t uid = w->list[i];
        if (uid <= *mark) /* "N:*" always includes the newest UID, even if older than N */
            continue;
        if (load_mail(w, &rt->imap, folder, uid) != E_OK)
            break; /* retry next cycle */
        if (!spam || !bayes_was_moved(b, bayes_mail_key(&w->mail)))
            bayes_learn(b, &w->mail, spam);
        *mark = uid;
        b->dirty = true;
        done++;
    }
}

/* Files what the provider (or the user) put in the spam folder into our moved
 * folder, so everything detected as spam is in one place.  Only messages at or
 * below the learning mark go: they have already trained the filter. */
static void sweep_spam_folder(App *app, Runtime *rt)
{
    const Account *a = rt->acct;
    uint32_t mark = rt->bayes.spam_mark;
    if (mark == 0 || strcmp(a->spam_folder, a->moved_folder) == 0)
        return;

    Work *w = &app->work;
    char crit[48];
    (void)snprintf(crit, sizeof crit, "UID 1:%u", (unsigned)mark);
    size_t n = 0;
    if (imap_search(&rt->imap, a->spam_folder, crit, nullptr, w->search, sizeof w->search,
                    w->list, SWEEP_PER_CYCLE, &n) != E_OK || n == 0)
        return;
    if (app->dry_run) {
        util_log(a->name, "%zu message(s) in %s would move to %s - dry run", n, a->spam_folder, a->moved_folder);
        return;
    }

    size_t moved = 0;
    for (size_t i = 0; i < n && !g_stop; i++) {
        if (imap_move_to_spam(&rt->imap, a->spam_folder, w->list[i]) != E_OK) {
            util_log(a->name, "sweep of %s failed: %s", a->spam_folder, imap_error(&rt->imap));
            break; /* retry next cycle */
        }
        moved++;
    }
    if (moved)
        util_log(a->name, "moved %zu message(s) from %s -> %s", moved, a->spam_folder, a->moved_folder);
}

static void save_filter(Runtime *rt)
{
    if (!rt->bayes.dirty)
        return;
    if (bayes_save(&rt->bayes, rt->acct->bayes_file) != E_OK) {
        if (!rt->save_warned)
            util_log(rt->acct->name, "warning: cannot save filter data to %s (learning continues in memory)",
                     rt->acct->bayes_file);
        rt->save_warned = true;
    } else {
        rt->save_warned = false;
    }
}

static void poll_account(App *app, Runtime *rt)
{
    const char *name = rt->acct->name;
    uint32_t uids[MAX_PER_CYCLE];
    size_t n = 0;

    if (credentials_apply(rt, false) != E_OK)
        return;
    int rc = imap_search(&rt->imap, "INBOX", "UNSEEN", &rt->seen, app->work.search,
                         sizeof app->work.search, uids, MAX_PER_CYCLE, &n);
    if (rc == E_AUTH && rt->use_oauth) { /* token revoked early? refresh once and retry */
        if (credentials_apply(rt, true) != E_OK)
            return;
        rc = imap_search(&rt->imap, "INBOX", "UNSEEN", &rt->seen, app->work.search,
                         sizeof app->work.search, uids, MAX_PER_CYCLE, &n);
    }
    if (rc != E_OK) {
        util_log(name, "imap error: %s", imap_error(&rt->imap));
        return;
    }
    for (size_t i = 0; i < n && !g_stop; i++)
        process_uid(app, rt, uids[i]);

    /* Learning comes after classification so new mail is never delayed by it. */
    if (!g_stop)
        train_folder(app, rt, rt->acct->spam_folder, true);
    if (!g_stop)
        train_folder(app, rt, "INBOX", false);
    save_filter(rt);
    if (!g_stop)
        sweep_spam_folder(app, rt);
}

/* ------------------------------------------------------------------------ */
/* Entry points                                                             */
/* ------------------------------------------------------------------------ */

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void install_signals(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
}

static int env_int(const char *name, int def, int lo, int hi)
{
    const char *v = getenv(name);
    if (!v || !*v)
        return def;
    char *end;
    long x = strtol(v, &end, 10);
    if (*end != '\0' || x < lo || x > hi)
        return def;
    return (int)x;
}

static const char *env_or(const char *name, const char *def)
{
    const char *v = getenv(name);
    return (v && *v) ? v : def;
}

/* `spamd --auth NAME`: interactive OAuth2 login, saves the refresh token. */
static int run_auth(const Config *cfg, const char *name)
{
    const Account *a = config_find(cfg, name);
    if (!a) {
        fprintf(stderr, "no account [%s] in the config\n", name);
        return 2;
    }
    if (a->auth == AUTH_PASSWORD) {
        fprintf(stderr, "account [%s] uses a password; nothing to log in to\n", name);
        return 2;
    }

    static OAuth o;  /* static: keeps ~6 KB of secrets off the stack */
    if (oauth_init(&o, a, cfg->ca_path) != E_OK)
        return 2;
    int rc = oauth_login(&o, a->email, stdin, stdout);
    if (rc == E_OK) {
        printf("\nLogged in. Refresh token saved to %s\n", a->token_file);
    } else {
        fprintf(stderr, "\nlogin failed%s%s\n", o.err[0] ? ": " : "", o.err);
        if (rc == E_IO)
            fprintf(stderr, "could not write %s (does the directory exist and is it writable?)\n",
                    a->token_file);
    }
    oauth_free(&o);
    return rc == E_OK ? 0 : 1;
}

static int run_daemon(App *app, const char *model, bool model_required, int interval, int threads)
{
    int started = 0;
    for (int i = 0; i < app->cfg.n; i++) {
        account_start(&app->cfg, &app->rt[i], &app->cfg.acct[i]);
        started += app->rt[i].ready;
    }
    if (started == 0) {
        fputs("no account could be started\n", stderr);
        return 2;
    }

    if (strcmp(model, "none") == 0 || (!model_required && access(model, R_OK) != 0)) {
        util_log("spamd", "no language model: using the learning filter only "
                          "(nothing is moved until it has learned from %u spam and %u ham)",
                 BAYES_MIN_MSGS, BAYES_MIN_MSGS);
    } else if (llm_init(&app->llm, model, threads) != E_OK) {
        return 1;
    } else {
        app->have_llm = true;
    }

    util_log("spamd", "watching %d account(s), every %ds%s", started, interval,
             app->dry_run ? " (dry run: nothing will be moved)" : "");
    while (!g_stop) {
        for (int i = 0; i < app->cfg.n && !g_stop; i++)
            if (app->rt[i].ready)
                poll_account(app, &app->rt[i]);
        for (int s = 0; s < interval && !g_stop; s++)
            sleep(1);
    }
    for (int i = 0; i < app->cfg.n; i++)
        if (app->rt[i].ready)
            save_filter(&app->rt[i]);
    return 0;
}

static void app_free(App *app)
{
    for (int i = 0; i < app->cfg.n; i++) {
        imap_free(&app->rt[i].imap);
        oauth_free(&app->rt[i].oauth);
    }
    llm_free(&app->llm);
    config_scrub(&app->cfg);
}

int main(int argc, char **argv)
{
    static App app;

    const char *auth_name = nullptr;
    int ai = 1;
    if (argc > 1 && strcmp(argv[1], "--auth") == 0) {
        if (argc < 3) {
            fputs("usage: spamd [config] | spamd --auth ACCOUNT [config]\n", stderr);
            return 2;
        }
        auth_name = argv[2];
        ai = 3;
    }
    const char *cfg_path = argc > ai ? argv[ai] : env_or("SPAMD_CONFIG", "accounts.conf");

    config_init(&app.cfg, env_or("SPAMD_CA_FILE", "/etc/ssl/certs/ca-certificates.crt"),
                env_or("SPAMD_TOKEN_DIR", "/var/lib/spamd"));
    if (config_load(&app.cfg, cfg_path) != E_OK) {
        if (auth_name || config_from_env(&app.cfg) != E_OK) {
            fprintf(stderr, "no usable accounts: fix %s or set SPAMD_HOST/EMAIL/PASSWORD/SPAM_FOLDER\n",
                    cfg_path);
            return 2;
        }
    }

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
        return 1;

    int rc;
    if (auth_name) {
        rc = run_auth(&app.cfg, auth_name);
    } else {
        install_signals();
        const char *model = getenv("SPAMD_MODEL");
        app.dry_run = env_int("SPAMD_DRY_RUN", 0, 0, 1) == 1;
        rc = run_daemon(&app, (model && *model) ? model : "model.gguf", model && *model,
                        env_int("SPAMD_INTERVAL", DEFAULT_INTERVAL, 5, 86400),
                        env_int("SPAMD_THREADS", 4, 1, 64));
    }

    app_free(&app);
    curl_global_cleanup();
    return rc;
}
