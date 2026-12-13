# AGENTS.md

Guidance for humans and AI agents working on **spamd**: a tiny IMAP spam-filter
daemon. It polls several mailboxes, classifies unread mail with a local GGUF
model (llama.cpp), and moves spam to the account's spam folder. It ships as one
static binary in a `FROM scratch` container run read-only.

## Hard constraints (do not break)

- **C23**, built with `-Wall -Wextra -Werror`, stack protector, FORTIFY, static-pie.
  Zero warnings, always.
- **No `malloc`/`free` in our code.** Working memory is fixed-size and owned by
  context structs that `main` creates once (one `static App` in `main()`).
  Third-party libs (curl, llama) may allocate internally.
- **Mail content is hostile.** Never trust length, encoding, nesting or NUL
  termination. Never put it in a shell, a URL, an IMAP command or a log line
  unescaped. The model prompt treats it as data (see `llm.c`).
- **Config values that reach IMAP commands/URLs are validated** (`config.c`:
  no control chars, quotes, backslashes). Keep it that way for new keys.
- **Never move on doubt.** Any error, unsure score or unexpected model output
  means "ham". Bayes decides only when confident (>=0.95 spam, <=0.05 ham); the
  LLM is optional and only breaks ties.
- **Never learn from our own verdicts.** Messages spamd moved are recorded
  (`bayes_note_moved`) and skipped when training from the spam folder; unread
  mail is never learned as ham.
- **Secrets**: never log passwords or tokens; never commit `accounts.conf` or
  token files; token files are mode `0600`, written atomically (tmp + rename);
  scrub secrets with `explicit_bzero` at exit.
- Dependencies are libcurl and llama.cpp only (SHA-256 for PKCE is in
  `sha256.c`). Do not add more without asking. **llama.cpp is pinned to a
  release tag** (`LLAMA_REF` in the Dockerfile) because its C API changes
  constantly; bump it deliberately and re-test.

## Layout

```
src/
  util.[ch]     error codes (enum SpamdErr), logging, bounded string/UTF-8 helpers
  config.[ch]   accounts.conf / env parsing and validation -> Config
  mime.[ch]     RFC 2047 / base64 / QP decode, MIME walk -> Mail   (pure, fuzzed)
  json.[ch]     minimal top-level JSON lookup for OAuth replies (pure)
  sha256.[ch]   SHA-256 for the PKCE challenge (pure)
  seen.[ch]     ring of already-classified UIDs (pure)
  bayes.[ch]    per-mailbox self-training Bayesian filter + save/load (pure core)
  http.[ch]     HTTPS form POST + URL helpers (libcurl), into caller buffers
  oauth.[ch]    token store, refresh, interactive login for Google + Microsoft
  imap.[ch]     IMAP over libcurl: search, fetch, move (password or XOAUTH2)
  llm.[ch]      llama.cpp wrapper: llm_init / llm_classify / llm_free
  spamd.c       main(): wiring, poll loop, signals, `--auth <account>` subcommand
tests/          test_main.c (unit tests, `make check`), fuzz_mime.c (`make fuzz`)
```

## The pattern: modules with explicit contexts

1. **One module = one `.h` + one `.c`.** The header is the contract: it states
   what the module owns, who frees what, and the error semantics. Include only
   what the header needs; forward-declare otherwise.
2. **Prefix every public symbol with the module name:** `imap_fetch`,
   `mime_parse`, `oauth_refresh`. Types are `PascalCase` (`ImapSession`),
   functions/variables `snake_case`, constants `UPPER_CASE`. Everything not in
   the header is `static`.
3. **No file-scope mutable state.** State lives in a context struct passed as the
   first argument: `int imap_fetch(Imap *im, ...)`. The only permitted global is
   `volatile sig_atomic_t g_stop` in `spamd.c`; big contexts are a `static`
   local in `main()` (or in a one-shot command like `run_auth`) rather than on
   the stack.
4. **Explicit lifecycle.** Each context has `X_init` / `X_free`; `X_free` is safe
   on a zeroed or half-initialised struct and zeroes it afterwards. Callers
   own the storage.
5. **Errors are `int`, not `bool`.** Return `0` on success and a negative value
   from the shared `enum SpamdErr` (`E_IO`, `E_PARSE`, `E_AUTH`, `E_RANGE`,
   `E_CONFIG`, ...) on failure. Results come back through out-parameters. The
   *caller* decides whether and how to log; library modules do not `exit()`.
   (`config_load` is the one exception: it logs line-numbered diagnostics the
   operator must act on. Modules that need to explain a failure keep a
   `last error` string in their context, e.g. `Imap.err`, `OAuth.err`.)
6. **Bounded buffers only.** Functions that write take `(char *out, size_t cap)`
   and always NUL-terminate on success; functions that read untrusted bytes take
   `(const char *p, size_t len)` and never assume a terminator. Use `snprintf`
   and check for truncation. No `strcpy`, `strcat`, `sprintf`, `gets`.
7. **Single exit for cleanup.** A function that acquires more than one resource
   uses `goto out;` with one cleanup block, in reverse acquisition order.
8. **Const-correctness and ownership in the name or comment.** Pointers into a
   caller's buffer are `const` and valid only until the next call on that
   context; say so in the header.
9. **Pure core, thin shell.** Parsing and decoding (`mime`, `json`, `config`)
   do no I/O and are unit tested; `imap`, `http`, `llm` are thin wrappers over
   their libraries and are tested by hand or against a fake.
10. **Small functions.** If a function needs a comment block to explain its
    sections, split it. Prefer `constexpr` / `static_assert` to macros.

## Build and test

```
make llama        # once: static llama.cpp (needs cmake, C++ toolchain)
make              # build ./spamd
make check        # unit tests under ASan+UBSan (no llama.cpp needed)
make fuzz         # optional: libFuzzer on the MIME parser (needs clang)
```

The static link (`make`) needs static libcurl dependencies, so it is normally
done in the Alpine build stage of the `Dockerfile`; on a glibc dev box use
`make check` and compile-check with `make build/spamd.o`.

A change is done when `make` (or the Docker build) and `make check` are clean. Add a test in `tests/`
for any new behaviour in a pure module; add a regression test for every parser
bug fixed.

## OAuth2 (Gmail and Outlook)

`auth=google|microsoft|password` is chosen per account in `accounts.conf`.

- **Microsoft** (personal accounts): public client, device-code flow, no
  secret. Authority `consumers`, scopes
  `https://outlook.office.com/IMAP.AccessAsUser.All offline_access`.
  Refresh tokens rotate: always persist the new one.
- **Google**: "Desktop app" client + authorization-code flow with PKCE, redirect
  `http://127.0.0.1` (the device-code flow does not allow the Gmail scope).
  Scope `https://mail.google.com/`. The consent screen must be set to
  *In production* (unverified is fine for personal use); in *Testing* mode
  refresh tokens expire after 7 days.
- Log in once with `spamd --auth <account>`; the daemon then only refreshes.
  Access tokens live in memory; the refresh token lives in the account's
  `token_file` (needs a writable volume, e.g. `-v spamd-tokens:/var/lib/spamd`).
- IMAP uses curl's `CURLOPT_XOAUTH2_BEARER`. On an auth failure refresh the
  token once and retry; if that fails, log it and skip the account this cycle.

## Learning (Bayes)

- Spam folder => spam; *read* inbox mail => ham. Progress is a UID high-water
  mark per folder stored in the `.bayes` file, advanced as messages are handled.
- Bounded work per poll (`TRAIN_PER_CYCLE`); classification of new mail always
  runs first. The first run looks back `BOOT_DAYS` and uses the newest
  `BOOT_MESSAGES`.
- The `.bayes` file is a raw dump guarded by a magic/version/size header; an
  incompatible file is ignored (start fresh), never trusted. Bump `DB_VERSION`
  in `bayes.c` when the layout changes.
- When changing features or scoring, extend `test_bayes` in `tests/`.

## Style

- 4-space indent, braces on their own line for functions, K&R for control flow.
- Comments explain *why*, not what. No commented-out code.
- Keep log lines short and prefixed with the account name or module.
