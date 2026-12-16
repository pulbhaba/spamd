/* Unit tests for the pure modules and helpers.  Run with `make check`.
 * No framework: CHECK() counts failures and main() returns non-zero if any. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bayes.h"
#include "config.h"
#include "http.h"
#include "imap.h"
#include "json.h"
#include "mime.h"
#include "oauth.h"
#include "seen.h"
#include "sha256.h"
#include "util.h"

static int g_fail;
static int g_checks;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

#define CHECK_STR(got, want) do { \
    g_checks++; \
    if (strcmp((got), (want)) != 0) { \
        g_fail++; \
        fprintf(stderr, "FAIL %s:%d: got \"%s\" want \"%s\"\n", __FILE__, __LINE__, (got), (want)); \
    } \
} while (0)

static void hex(const unsigned char *d, char out[65])
{
    for (int i = 0; i < 32; i++)
        (void)snprintf(out + 2 * i, 3, "%02x", d[i]);
}

/* ---------------------------------------------------------------- util */

static void test_util(void)
{
    char buf[8];
    CHECK(util_copy(buf, sizeof buf, "1234567") == E_OK);
    CHECK(util_copy(buf, sizeof buf, "12345678") == E_RANGE);
    CHECK_STR(buf, "1234567"); /* untouched on failure */

    char t[] = "  \t hi there \r\n";
    util_trim(t);
    CHECK_STR(t, "hi there");

    CHECK(util_ci_prefix("Content-TYPE: x", "content-type"));
    CHECK(!util_ci_prefix("Con", "content"));

    char u[] = "ok \xff bad \x01 ctl \xe2\x82\xac end \xe2\x82";
    util_utf8_clean(u);
    CHECK_STR(u, "ok ? bad   ctl \xe2\x82\xac end ");

    char tr[] = "a\xe2\x82\xac" "bc";
    util_utf8_truncate(tr, 2); /* would split the euro sign */
    CHECK_STR(tr, "a");
}

/* -------------------------------------------------------------- sha256 */

static void test_sha256(void)
{
    char h[65];
    unsigned char d[SHA256_LEN];

    sha256("", 0, d); hex(d, h);
    CHECK_STR(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    sha256("abc", 3, d); hex(d, h);
    CHECK_STR(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256(m, strlen(m), d); hex(d, h);
    CHECK_STR(h, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    /* padding boundaries: 55 fits one block, 56..63 need two, 64/65 spill */
    static const struct { size_t n; const char *want; } v[] = {
        { 55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318" },
        { 56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a" },
        { 63, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34" },
        { 64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb" },
        { 65, "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0" },
    };
    char a[65];
    memset(a, 'a', sizeof a);
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
        sha256(a, v[i].n, d); hex(d, h);
        CHECK_STR(h, v[i].want);
    }
}

/* ---------------------------------------------------------------- json */

static void test_json(void)
{
    const char *js = "{\"nested\":{\"access_token\":\"WRONG\",\"a\":[1,\"x\\\"}\"]},"
                     "\"access_token\":\"abc.def\\/ghi\",\"expires_in\":3599,"
                     "\"other\":\"7200\",\"neg\":-5,\"msg\":\"line1\\nline2 \\u00e9\"}";
    size_t n = strlen(js);
    char out[64];
    long v;

    CHECK(json_get_string(js, n, "access_token", out, sizeof out) == E_OK);
    CHECK_STR(out, "abc.def/ghi"); /* top-level key wins over the nested one */
    CHECK(json_get_long(js, n, "expires_in", &v) == E_OK && v == 3599);
    CHECK(json_get_long(js, n, "other", &v) == E_OK && v == 7200);
    CHECK(json_get_long(js, n, "neg", &v) == E_OK && v == -5);
    CHECK(json_get_string(js, n, "msg", out, sizeof out) == E_OK);
    CHECK_STR(out, "line1\nline2 ?");
    CHECK(json_get_string(js, n, "missing", out, sizeof out) == E_PARSE);
    CHECK(json_get_string(js, n, "expires_in", out, sizeof out) == E_PARSE); /* not a string */
    CHECK(json_get_string(js, n, "access_token", out, 5) == E_RANGE);
    CHECK(json_get_string("not json", 8, "a", out, sizeof out) == E_PARSE);
    CHECK(json_get_string("{\"a\":\"unterminated", 18, "a", out, sizeof out) == E_PARSE);
    CHECK(json_get_string("{\"a\":", 5, "a", out, sizeof out) == E_PARSE);
    CHECK(json_get_string("{", 1, "a", out, sizeof out) == E_PARSE);
}

/* ---------------------------------------------------------------- http */

static void test_http(void)
{
    char out[64];
    CHECK(http_urlencode("a b&c=d/~-._", out, sizeof out) == E_OK);
    CHECK_STR(out, "a%20b%26c%3Dd%2F~-._");
    CHECK(http_urlencode("a b", out, 4) == E_RANGE);

    char form[64];
    size_t len = 0;
    CHECK(http_form_add(form, sizeof form, &len, "k1", "v 1") == E_OK);
    CHECK(http_form_add(form, sizeof form, &len, "k2", "v2") == E_OK);
    CHECK_STR(form, "k1=v%201&k2=v2");
    CHECK(len == strlen(form));
    CHECK(http_form_add(form, 20, &len, "key3", "long value here") == E_RANGE);

    const char *url = "http://127.0.0.1:8085/?state=ab-_&code=4%2F0AX%2Bz+q&scope=x";
    CHECK(http_query_param(url, "code", out, sizeof out) == E_OK);
    CHECK_STR(out, "4/0AX+z q");
    CHECK(http_query_param(url, "state", out, sizeof out) == E_OK);
    CHECK_STR(out, "ab-_");
    CHECK(http_query_param(url, "cod", out, sizeof out) == E_PARSE); /* no prefix match */
    CHECK(http_query_param(url, "code", out, 3) == E_RANGE);
}

/* ---------------------------------------------------------------- seen */

static void test_seen(void)
{
    static SeenSet s;
    seen_init(&s);
    CHECK(!seen_has(&s, 1));
    seen_add(&s, 1);
    CHECK(seen_has(&s, 1));
    for (uint32_t i = 2; i <= SEEN_MAX + 1; i++)
        seen_add(&s, i);
    CHECK(!seen_has(&s, 1));          /* oldest evicted */
    CHECK(seen_has(&s, 2));
    CHECK(seen_has(&s, SEEN_MAX + 1));
    CHECK(s.n == SEEN_MAX);
}

/* ---------------------------------------------------------------- imap */

static void test_imap_parse(void)
{
    static SeenSet s;
    seen_init(&s);
    seen_add(&s, 7);
    uint32_t u[8];

    const char *r = "* SEARCH 5 7 9 12\r\nA1 OK done\r\n";
    size_t n = imap_parse_search(r, strlen(r), false, &s, u, 8);
    CHECK(n == 3 && u[0] == 5 && u[1] == 9 && u[2] == 12);

    n = imap_parse_search(r, strlen(r), false, &s, u, 2);
    CHECK(n == 2); /* capped */

    const char *cut = "* SEARCH 5 9 123"; /* reply cut mid-number */
    n = imap_parse_search(cut, strlen(cut), true, &s, u, 8);
    CHECK(n == 2 && u[1] == 9);
    n = imap_parse_search(cut, strlen(cut), false, &s, u, 8);
    CHECK(n == 3);

    n = imap_parse_search(r, strlen(r), false, nullptr, u, 8); /* no seen filter */
    CHECK(n == 4 && u[1] == 7);

    CHECK(imap_parse_search("A1 OK nothing\r\n", 15, false, &s, u, 8) == 0);
    const char *big = "* SEARCH 99999999999 0 3\r\n";
    n = imap_parse_search(big, strlen(big), false, &s, u, 8);
    CHECK(n == 1 && u[0] == 3); /* overflow and zero ignored */
}

/* ---------------------------------------------------------------- mime */

static Mail g_mail;

static void parse(const char *hdr, const char *body)
{
    mime_parse(hdr, strlen(hdr), body, strlen(body), &g_mail);
}

static void test_mime(void)
{
    parse("From: Bob <bob@example.com>\r\nSubject: Hello\r\n world\r\n\r\n", "Hi  there,\r\n\r\n  you.\r\n");
    CHECK_STR(g_mail.from, "Bob <bob@example.com>");
    CHECK_STR(g_mail.subject, "Hello world");
    CHECK_STR(g_mail.body, "Hi there, you.");

    parse("Message-ID: <abc123@mail.example.com>\r\nFrom: a@b.c\r\n\r\n", "x");
    CHECK_STR(g_mail.message_id, "<abc123@mail.example.com>");

    parse("Subject: =?UTF-8?B?SGVsbG8g8J+Zgg==?= =?utf-8?Q?_and_caf=C3=A9?=\r\n\r\n", "");
    CHECK_STR(g_mail.subject, "Hello \xf0\x9f\x99\x82 and caf\xc3\xa9");

    /* multipart/alternative: prefer text/plain over text/html */
    parse("Content-Type: multipart/alternative; boundary=\"XX\"\r\n\r\n",
          "preamble\r\n--XX\r\nContent-Type: text/html\r\n\r\n<p>HTML</p>\r\n"
          "--XX\r\nContent-Type: text/plain\r\n\r\nPLAIN text\r\n--XX--\r\n");
    CHECK_STR(g_mail.body, "PLAIN text");

    /* html only: tags and script/style removed */
    parse("Content-Type: text/html\r\n\r\n",
          "<style>p{x:y}</style><p>Buy <b>now</b></p><script>alert(1)</script>!");
    CHECK_STR(g_mail.body, "Buy now !");

    parse("Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n", "SGVsbG8gd29ybGQ=\r\n");
    CHECK_STR(g_mail.body, "Hello world");

    parse("Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n",
          "caf=C3=A9 soft=\r\nbreak =3D");
    CHECK_STR(g_mail.body, "caf\xc3\xa9 softbreak =");

    /* attachment text parts are ignored */
    parse("Content-Type: multipart/mixed; boundary=B\r\n\r\n",
          "--B\r\nContent-Type: text/plain\r\nContent-Disposition: attachment\r\n\r\nSECRET\r\n"
          "--B\r\nContent-Type: text/plain\r\n\r\nvisible\r\n--B--\r\n");
    CHECK_STR(g_mail.body, "visible");

    /* body cut off mid-part (partial fetch) must not crash or loop */
    parse("Content-Type: multipart/alternative; boundary=Q\r\n\r\n", "--Q\r\nContent-Type: text/pla");
    CHECK(strlen(g_mail.body) == 0);

    /* body is bounded and stays valid UTF-8 */
    static char big[8000];
    memset(big, 0, sizeof big);
    for (size_t i = 0; i + 3 < sizeof big - 1; i += 3)
        memcpy(big + i, "\xe2\x82\xac", 3);
    parse("Content-Type: text/plain\r\n\r\n", big);
    CHECK(strlen(g_mail.body) <= MIME_BODY_CHARS);
    CHECK(strlen(g_mail.body) % 3 == 0);

    /* hostile nesting terminates */
    static char deep[4096];
    deep[0] = '\0';
    for (int i = 0; i < 40; i++)
        strcat(deep, "--B\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n");
    parse("Content-Type: multipart/mixed; boundary=B\r\n\r\n", deep);
    CHECK(strlen(g_mail.body) == 0);

    /* no headers at all, NUL-free but weird bytes */
    mime_parse("", 0, "\xff\xfe\x01", 3, &g_mail);
    CHECK(strlen(g_mail.body) <= MIME_BODY_CHARS);

    char dw[64];
    mime_decode_words("=?UTF-8?Q?a?= =?UTF-8?Q?b?= plain", dw, sizeof dw);
    CHECK_STR(dw, "ab plain");
    mime_decode_words("=?UTF-8?Q?abcdefghijkl?=", dw, 5); /* tiny buffer */
    CHECK(strlen(dw) == 4);
}

/* -------------------------------------------------------------- config */

static char g_path[] = "/tmp/spamd-test-XXXXXX";

static void write_conf(const char *text)
{
    int fd = mkstemp(g_path);
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    CHECK(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
    close(fd);
}

static int load(const char *text, Config *c)
{
    config_init(c, "/ca.pem", "/tokens");
    write_conf(text);
    int rc = config_load(c, g_path);
    unlink(g_path);
    strcpy(g_path, "/tmp/spamd-test-XXXXXX");
    return rc;
}

static void test_config(void)
{
    static Config c;
    setenv("SPAMD_GOOGLE_CLIENT_ID", "gid", 1);
    setenv("SPAMD_GOOGLE_CLIENT_SECRET", "gsec", 1);
    setenv("SPAMD_MICROSOFT_CLIENT_ID", "mid", 1);
    setenv("TEST_PW", "pw-from-env", 1);
    unsetenv("TEST_MISSING");

    int rc = load(
        "# comment\n"
        "[home-imap]\nhost=mail.example.com\nport=143\nemail=a@example.com\n"
        "password_env=TEST_PW\nspam_folder=Junk Mail\nmoved_folder=Filtered\n"
        "\n[mum_g]\nauth=google\nemail=mum@gmail.com\n"
        "\n[dad-ms]\nauth=microsoft\nemail=dad@outlook.com\ntoken_file=/custom/dad.tok\nclient_id=own\n",
        &c);
    CHECK(rc == E_OK);
    CHECK(c.n == 3);
    CHECK_STR(c.acct[0].password, "pw-from-env");
    CHECK(c.acct[0].port == 143 && c.acct[0].auth == AUTH_PASSWORD);
    CHECK_STR(c.acct[0].spam_folder, "Junk Mail");
    CHECK_STR(c.acct[0].moved_folder, "Filtered");

    CHECK(c.acct[1].auth == AUTH_GOOGLE);
    CHECK_STR(c.acct[1].host, "imap.gmail.com");
    CHECK_STR(c.acct[1].spam_folder, "[Gmail]/Spam");
    CHECK_STR(c.acct[1].moved_folder, "spamd");   /* default */
    CHECK_STR(c.acct[1].client_id, "gid");
    CHECK_STR(c.acct[1].client_secret, "gsec");
    CHECK_STR(c.acct[1].token_file, "/tokens/mum_g.token");
    CHECK(c.acct[1].port == 993);

    CHECK_STR(c.acct[2].host, "outlook.office365.com");
    CHECK_STR(c.acct[2].spam_folder, "Junk");
    CHECK_STR(c.acct[2].client_id, "own");        /* explicit beats env default */
    CHECK_STR(c.acct[2].token_file, "/custom/dad.tok");
    CHECK_STR(c.acct[0].bayes_file, "/tokens/home-imap.bayes");
    CHECK_STR(c.acct[2].bayes_file, "/tokens/dad-ms.bayes");

    CHECK(config_find(&c, "dad-ms") == &c.acct[2]);
    CHECK(config_find(&c, "nope") == nullptr);

    /* rejections */
    CHECK(load("[a]\nhost=h\nemail=e@x\npassword=p\nspam_folder=S\nbogus=1\n", &c) == E_CONFIG);
    CHECK(load("[../evil]\nauth=google\nemail=e@x\n", &c) == E_CONFIG);          /* path traversal */
    CHECK(load("[a]\nhost=h\nemail=e@x\npassword=p\nspam_folder=S\"; x\n", &c) == E_CONFIG);
    CHECK(load("[a]\nhost=h h\nemail=e@x\npassword=p\nspam_folder=S\n", &c) == E_CONFIG);
    CHECK(load("[a]\nhost=h\nemail=e@x\nspam_folder=S\n", &c) == E_CONFIG);       /* no password */
    CHECK(load("[a]\nhost=h\nemail=e@x\npassword_env=TEST_MISSING\nspam_folder=S\n", &c) == E_CONFIG);
    CHECK(load("[a]\nhost=h\nport=99999\nemail=e@x\npassword=p\nspam_folder=S\n", &c) == E_CONFIG);
    CHECK(load("[a]\nauth=magic\nemail=e@x\n", &c) == E_CONFIG);
    CHECK(load("host=h\n", &c) == E_CONFIG);                                       /* key outside section */
    CHECK(load("", &c) == E_CONFIG);                                               /* no accounts */
    unsetenv("SPAMD_GOOGLE_CLIENT_SECRET");
    CHECK(load("[g]\nauth=google\nemail=e@gmail.com\n", &c) == E_CONFIG);          /* google needs a secret */

    char many[2048] = "";
    for (int i = 0; i < MAX_ACCOUNTS + 1; i++) {
        char sec[160];
        (void)snprintf(sec, sizeof sec, "[a%d]\nhost=h\nemail=e@x\npassword=p\nspam_folder=S\n", i);
        strcat(many, sec);
    }
    CHECK(load(many, &c) == E_CONFIG);                                             /* too many */

    config_scrub(&c);
    CHECK(c.n == 0 && c.acct[0].password[0] == '\0');
}


/* --------------------------------------------------------------- bayes */

static Mail mk(const char *from, const char *subject, const char *body, const char *id)
{
    Mail m;
    memset(&m, 0, sizeof m);
    (void)util_copy(m.from, sizeof m.from, from);
    (void)util_copy(m.subject, sizeof m.subject, subject);
    (void)util_copy(m.body, sizeof m.body, body);
    (void)util_copy(m.message_id, sizeof m.message_id, id);
    return m;
}

static void test_bayes(void)
{
    static Bayes b, b2;
    bayes_init(&b);
    Mail probe = mk("x@y.z", "hello", "meeting tomorrow", "<p@x>");
    CHECK(bayes_score(&b, &probe) == 0.5);          /* nothing known */
    CHECK(!bayes_ready(&b));

    /* a tiny but separable corpus; digits in subjects vary the messages */
    for (int i = 0; i < 40; i++) {
        char subj[64], body[160];
        (void)snprintf(subj, sizeof subj, "WIN FREE prize %d claim now", i);
        (void)snprintf(body, sizeof body,
                       "Congratulations winner! Claim your free casino bonus and cheap pills today, "
                       "click http://promo%d.example.biz/offer limited time", i);
        Mail m = mk("Promo <deals@spamsender.biz>", subj, body, "");
        bayes_learn(&b, &m, true);

        (void)snprintf(subj, sizeof subj, "Project meeting notes %d", i);
        (void)snprintf(body, sizeof body,
                       "Hi team, attached are the notes from the project meeting. Please review the "
                       "schedule and send comments before Friday. Thanks, Sam %d", i);
        Mail h = mk("Sam Jones <sam@work.example.com>", subj, body, "");
        bayes_learn(&b, &h, false);
    }
    CHECK(b.n_spam == 40 && b.n_ham == 40);
    CHECK(bayes_ready(&b));
    CHECK(b.dirty);

    Mail spam = mk("Offers <offers@spamsender.biz>", "Claim your FREE prize now",
                   "Congratulations, you are a winner, click to claim the casino bonus", "");
    Mail ham = mk("Alex <alex@work.example.com>", "Notes from the meeting",
                  "Please review the project schedule and send comments", "");
    Mail novel = mk("someone@else.org", "zebra quantum", "lunch cafe zebra quantum", "");
    Mail mixed = mk("someone@else.org", "zebra quantum", "casino meeting", "");
    double ps = bayes_score(&b, &spam), ph = bayes_score(&b, &ham);
    CHECK(ps > 0.95);
    CHECK(ph < 0.05);
    CHECK(bayes_score(&b, &novel) == 0.5);          /* nothing known about these words */
    double pm = bayes_score(&b, &mixed);
    CHECK(pm > 0.05 && pm < 0.95);                  /* conflicting evidence stays unsure */

    /* learning from a correction moves the score: this domain is actually ham */
    for (int i = 0; i < 40; i++) {
        char subj[64];
        (void)snprintf(subj, sizeof subj, "Special deal %d from the shop", i);
        Mail m = mk("Shop <news@spamsender.biz>", subj, "your order has shipped, tracking inside", "");
        bayes_learn(&b, &m, false);
    }
    Mail order = mk("Shop <news@spamsender.biz>", "Special deal", "your order has shipped, tracking inside", "");
    CHECK(bayes_score(&b, &order) < 0.5);

    /* self-move memory */
    Mail moved = mk("a@b.c", "s", "b", "<moved-1@x>");
    uint64_t k = bayes_mail_key(&moved);
    CHECK(k != 0 && !bayes_was_moved(&b, k));
    bayes_note_moved(&b, k);
    CHECK(bayes_was_moved(&b, k));
    Mail noid1 = mk("a@b.c", "subject one", "b", ""), noid2 = mk("a@b.c", "subject two", "b", "");
    CHECK(bayes_mail_key(&noid1) != bayes_mail_key(&noid2)); /* falls back to from+subject */
    for (size_t i = 0; i < BAYES_MOVED; i++)
        bayes_note_moved(&b, 1000 + i);
    CHECK(!bayes_was_moved(&b, k));                          /* ring evicts the oldest */

    /* hostile input: huge token count and long words are bounded */
    static Mail big;
    memset(&big, 0, sizeof big);
    for (size_t i = 0; i + 9 < sizeof big.body; i += 9)
        memcpy(big.body + i, "ab12 cd34 ", 9);
    memset(big.subject, 'x', sizeof big.subject - 1);
    bayes_learn(&b, &big, true);
    double pb = bayes_score(&b, &big);
    CHECK(pb >= 0.0 && pb <= 1.0);

    /* persistence round trip, atomic and private */
    b.spam_mark = 77;
    b.ham_mark = 88;
    char path[] = "/tmp/spamd-bayes-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    close(fd);
    CHECK(bayes_save(&b, path) == E_OK);
    CHECK(!b.dirty);
    struct stat st;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(bayes_load(&b2, path) == E_OK);
    CHECK(b2.n_spam == b.n_spam && b2.spam_mark == 77 && b2.ham_mark == 88);
    CHECK(bayes_score(&b2, &spam) == ps);
    CHECK(!b2.dirty);

    /* incompatible / truncated file is ignored, not trusted */
    CHECK(truncate(path, 100) == 0);
    CHECK(bayes_load(&b2, path) == E_PARSE);
    CHECK(b2.n_spam == 0 && b2.spam_mark == 0);
    unlink(path);
    CHECK(bayes_load(&b2, path) == E_IO);                    /* missing: start fresh */
    bayes_note_moved(&b, 4242);                              /* marks it dirty */
    CHECK(b.dirty);
    CHECK(bayes_save(&b, "/nonexistent-dir/x.bayes") == E_IO);
    CHECK(b.dirty);                                          /* a failed save keeps it dirty */
}

/* --------------------------------------------------------------- oauth */

static void test_oauth(void)
{
    char ch[64];
    CHECK(oauth_pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", ch, sizeof ch) == E_OK);
    CHECK_STR(ch, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"); /* RFC 7636 appendix B */
    CHECK(oauth_pkce_challenge("x", ch, 10) == E_RANGE);

    static Account a;
    memset(&a, 0, sizeof a);
    CHECK(oauth_init(&(OAuth){ 0 }, &a, "/ca") == E_CONFIG); /* password accounts have no OAuth */

    char dir[] = "/tmp/spamd-tok-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    a.auth = AUTH_MICROSOFT;
    strcpy(a.client_id, "cid");
    (void)snprintf(a.token_file, sizeof a.token_file, "%s/t.token", dir);

    static OAuth o;
    CHECK(oauth_init(&o, &a, "/ca") == E_OK);
    CHECK(oauth_load(&o) == E_IO); /* nothing saved yet */

    /* first reply: access + refresh token -> saved with mode 0600 */
    const char *r1 = "{\"token_type\":\"Bearer\",\"access_token\":\"AT1\",\"expires_in\":3599,"
                     "\"refresh_token\":\"RT1\"}";
    CHECK(oauth_apply_reply(&o, r1, strlen(r1), 1000) == E_OK);
    CHECK_STR(o.access, "AT1");
    CHECK(o.expires == 1000 + 3599);
    CHECK(!o.save_failed);
    struct stat st;
    CHECK(stat(a.token_file, &st) == 0 && (st.st_mode & 0777) == 0600);

    static OAuth o2;
    CHECK(oauth_init(&o2, &a, "/ca") == E_OK && oauth_load(&o2) == E_OK);
    CHECK_STR(o2.refresh, "RT1");

    /* still fresh: ensure() must not touch the network */
    CHECK(oauth_ensure(&o, 1000 + 3000, false) == E_OK);

    /* rotated refresh token replaces the file; absent one leaves it alone */
    const char *r2 = "{\"access_token\":\"AT2\",\"expires_in\":3600,\"refresh_token\":\"RT2\"}";
    CHECK(oauth_apply_reply(&o, r2, strlen(r2), 5000) == E_OK);
    CHECK(oauth_load(&o2) == E_OK && strcmp(o2.refresh, "RT2") == 0);
    const char *r3 = "{\"access_token\":\"AT3\",\"expires_in\":3600}";
    CHECK(oauth_apply_reply(&o, r3, strlen(r3), 9000) == E_OK);
    CHECK_STR(o.access, "AT3");
    CHECK_STR(o.refresh, "RT2");
    CHECK(oauth_load(&o2) == E_OK && strcmp(o2.refresh, "RT2") == 0);

    /* server errors */
    const char *bad = "{\"error\":\"invalid_grant\",\"error_description\":\"AADSTS70008: expired\\r\\nTrace ID: x\"}";
    CHECK(oauth_apply_reply(&o, bad, strlen(bad), 1) == E_AUTH);
    CHECK_STR(o.err, "invalid_grant: AADSTS70008: expired");
    const char *temp = "{\"error\":\"temporarily_unavailable\"}";
    CHECK(oauth_apply_reply(&o, temp, strlen(temp), 1) == E_NET);
    CHECK(oauth_apply_reply(&o, "garbage", 7, 1) == E_NET);
    CHECK_STR(o.access, "AT3"); /* failures keep the previous token */

    /* unwritable token dir: access still works, flag raised */
    (void)snprintf(o.token_file, sizeof o.token_file, "%s/missing/t.token", dir);
    const char *r4 = "{\"access_token\":\"AT4\",\"refresh_token\":\"RT4\"}";
    CHECK(oauth_apply_reply(&o, r4, strlen(r4), 1) == E_OK);
    CHECK(o.save_failed);
    CHECK_STR(o.access, "AT4");

    oauth_free(&o);
    CHECK(o.access[0] == '\0' && o.refresh[0] == '\0');

    char cmd[128];
    (void)snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
    CHECK(system(cmd) == 0);
}

int main(void)
{
    test_util();
    test_sha256();
    test_json();
    test_http();
    test_seen();
    test_imap_parse();
    test_mime();
    test_bayes();
    test_config();
    test_oauth();

    printf("%d checks, %d failed\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
