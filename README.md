# spamd

A tiny IMAP spam filter for a home server. It polls the inboxes you give it and
moves spam to each account's spam folder. Each mailbox has its own **Bayesian
filter that learns from your own mail**; an optional small local language model
(llama.cpp, GGUF) is only asked about messages the filter is unsure of. Nothing
leaves your machine except the IMAP traffic itself. Contributor conventions are
in [AGENTS.md](AGENTS.md).

## How it learns

Per mailbox, spamd learns from what you already have:

- everything in the **spam folder** is spam (whether you or your provider put it
  there), and **read mail in the inbox** is ham;
- the first run looks back 60 days (newest 300 messages per folder) and catches
  up 20 messages per folder per poll, then keeps learning as new mail arrives;
- it never learns from its own verdicts: messages spamd moved are skipped, and
  unread mail is not counted as ham, so mistakes cannot reinforce themselves;
- **to correct it**, move a wrongly filtered message back to the inbox and read
  it (ham), or drag missed spam into the spam folder (spam).

Until the filter has seen 30 spam and 30 ham it moves nothing on its own (unread
mail is simply looked at again later); with a language model loaded, the model
judges in the meantime. Once trained, a score of 95% or more moves a message,
5% or less keeps it, and anything in between goes to the model (or stays).
Learned data lives in `<name>.bayes` next to the token files (about 2 MB per
mailbox).

**Try it safely first:** run with `SPAMD_DRY_RUN=1`. It logs what it would move
and moves nothing, while still learning.

## Accounts

Each mailbox is a `[section]` in `accounts.conf` (see `accounts.conf.example`).

| Provider | `auth=` | One-time setup |
|---|---|---|
| Gmail | `google` | create a Google OAuth client (below), then `spamd --auth NAME` |
| Outlook.com / Hotmail | `microsoft` | register an Azure app (below), then `spamd --auth NAME` |
| Yahoo, iCloud, Fastmail, ... | `password` | generate an app password |

Family members share **one** client registration per provider; each person only
approves a login once for their own account.

### Outlook.com (Microsoft)

Microsoft no longer allows passwords for IMAP on personal accounts, so OAuth2 is required.

1. Go to <https://entra.microsoft.com> > App registrations > New registration
   (a free tenant is created if you have none).
2. Supported account types: **Personal Microsoft accounts only** (or *Any Entra
   ID tenant + personal Microsoft accounts*). Choose it when creating the app:
   it is hard to change afterwards, and a single-tenant app fails with
   `AADSTS700016` because spamd signs in against the `consumers` authority.
3. Authentication > **Allow public client flows: Yes**. No client secret is needed.
4. API permissions > add `IMAP.AccessAsUser.All` (Delegated). The portal may list
   it under *Microsoft Graph* rather than *Office 365 Exchange Online* (which only
   appears if your tenant has Exchange); it is the same IMAP permission and does
   not grant Graph REST access. `offline_access` is requested automatically.
5. Copy the **Application (client) ID** (not the Object ID) into
   `SPAMD_MICROSOFT_CLIENT_ID`.

Also enable IMAP in Outlook.com (Settings > Mail > Sync email).

Login: `spamd --auth mum-outlook` prints a URL and a short code. Open the URL on
any device, sign in as that person, enter the code.

### Gmail (Google)

1. <https://console.cloud.google.com> > new project > enable the **Gmail API**.
2. OAuth consent screen: *External*; add the scope `https://mail.google.com/`.
3. **Publish the app (status "In production").** In "Testing" status Google
   expires refresh tokens after 7 days. An unverified app is fine for personal
   use (up to 100 users); each person clicks *Advanced > Go to app* on the
   warning screen once.
4. Credentials > Create credentials > OAuth client ID > type **Desktop app**.
   Put the client ID and secret into `SPAMD_GOOGLE_CLIENT_ID` and
   `SPAMD_GOOGLE_CLIENT_SECRET` (Google treats a desktop client's secret as
   non-confidential).

Login: `spamd --auth dad-gmail` prints a URL. Open it, approve access, and the
browser will fail to load `http://127.0.0.1:8085/?code=...`. That is expected:
copy the whole address from the address bar and paste it back into the terminal.

### Where tokens live

The refresh token is stored in `token_file` (default
`$SPAMD_TOKEN_DIR/<name>.token`, mode 0600). The daemon only ever refreshes it.
If a token stops working (password change, access revoked) the log says to run
`spamd --auth NAME` again.

## Running

```
make llama && make            # or build the Docker image
./spamd accounts.conf         # daemon
./spamd --auth NAME accounts.conf
```

The container runs as uid 65532, so `accounts.conf` must be readable by it
(`chmod 644`; OAuth accounts keep no secrets in it).

With Docker, mount a *writable* volume for tokens and keep the rest read-only:

```
docker run --read-only -v $PWD/accounts.conf:/etc/spamd/accounts.conf:ro \
           -v spamd-tokens:/var/lib/spamd spamd

docker run --rm -it -v $PWD/accounts.conf:/etc/spamd/accounts.conf:ro \
           -v spamd-tokens:/var/lib/spamd spamd --auth NAME
```

Environment: `SPAMD_CONFIG`, `SPAMD_MODEL` (path to a GGUF file, or `none` to
use the learning filter only; if unset and `model.gguf` is missing, the model is
skipped), `SPAMD_INTERVAL` (seconds, default 60), `SPAMD_THREADS`,
`SPAMD_CA_FILE`, `SPAMD_TOKEN_DIR`, `SPAMD_DRY_RUN`, `SPAMD_MOVED_FOLDER`
(default `spamd`: the folder spamd moves detected spam into, created if missing;
override per account with `moved_folder=`).

Spam that the provider already filed in the account's spam folder
(`spam_folder`) is swept into the same folder, a few messages per poll and only
after the filter has learned from them, so everything detected is in one place.
Nothing moves in dry run.

The language model is optional. A ChatML instruct model such as
Qwen2.5-1.5B-Instruct (Q4_K_M) works with the built-in prompt.
