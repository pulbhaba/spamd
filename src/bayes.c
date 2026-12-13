/* bayes.c - see bayes.h. */
#include "bayes.h"

#include <ctype.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "util.h"

constexpr uint32_t DB_MAGIC   = 0x53594142; /* "BAYS" */
constexpr uint32_t DB_VERSION = 1;
constexpr int      TOP_FEATURES = 24;       /* most telling features used per score */
constexpr size_t   MIN_TOKEN = 3;
constexpr size_t   MAX_TOKEN = 24;

typedef struct {
    uint32_t idx[BAYES_MAX_TOKENS];
    int      n;
} Features;

static uint64_t fnv1a(uint64_t h, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void feat_add(Features *f, char ns, const char *tok, size_t n)
{
    if (f->n >= BAYES_MAX_TOKENS)
        return;
    uint64_t h = fnv1a(14695981039346656037ULL, (const unsigned char *)&ns, 1);
    h = fnv1a(h, (const unsigned char *)tok, n);
    f->idx[f->n++] = (uint32_t)((h ^ (h >> 32)) & (BAYES_BUCKETS - 1));
}

static bool is_word(unsigned char c)
{
    return isalnum(c) || c >= 0x80 || c == '$';
}

/* Splits s into lower-cased words; pure-digit and very short/long words are
 * dropped (numbers and noise carry little signal and bloat the table). */
static void tokenize(Features *f, char ns, const char *s)
{
    char tok[MAX_TOKEN];
    size_t len = 0;
    bool has_alpha = false;

    for (const char *p = s;; p++) {
        unsigned char c = (unsigned char)*p;
        if (c && is_word(c)) {
            if (len < MAX_TOKEN)
                tok[len] = (char)(c < 0x80 ? tolower(c) : c);
            len++;
            if (!isdigit(c))
                has_alpha = true;
            continue;
        }
        if (len >= MIN_TOKEN && len <= MAX_TOKEN && has_alpha)
            feat_add(f, ns, tok, len);
        len = 0;
        has_alpha = false;
        if (!c)
            break;
    }
}

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

static void extract(const Mail *m, Features *f)
{
    f->n = 0;
    tokenize(f, 'S', m->subject);
    tokenize(f, 'B', m->body);
    tokenize(f, 'N', m->from);

    const char *at = strrchr(m->from, '@');
    if (at) {
        char dom[96];
        size_t n = 0;
        for (const char *p = at + 1; *p && *p != '>' && *p != ' ' && n < sizeof dom; p++)
            dom[n++] = (char)tolower((unsigned char)*p);
        if (n > 0)
            feat_add(f, 'F', dom, n);
    }

    /* each feature counts once per message */
    qsort(f->idx, (size_t)f->n, sizeof f->idx[0], cmp_u32);
    int u = 0;
    for (int i = 0; i < f->n; i++)
        if (u == 0 || f->idx[i] != f->idx[u - 1])
            f->idx[u++] = f->idx[i];
    f->n = u;
}

void bayes_init(Bayes *b)
{
    memset(b, 0, sizeof *b);
}

bool bayes_ready(const Bayes *b)
{
    return b->n_spam >= BAYES_MIN_MSGS && b->n_ham >= BAYES_MIN_MSGS;
}

void bayes_learn(Bayes *b, const Mail *m, bool spam)
{
    Features f;
    extract(m, &f);
    for (int i = 0; i < f.n; i++) {
        uint32_t *c = spam ? &b->cell[f.idx[i]].spam : &b->cell[f.idx[i]].ham;
        if (*c < UINT32_MAX)
            (*c)++;
    }
    uint32_t *n = spam ? &b->n_spam : &b->n_ham;
    if (*n < UINT32_MAX)
        (*n)++;
    b->dirty = true;
}

typedef struct {
    double dev;    /* |f - 0.5|: how telling this feature is */
    double logit;
} Evidence;

static int cmp_evidence(const void *a, const void *b)
{
    double x = ((const Evidence *)a)->dev, y = ((const Evidence *)b)->dev;
    return (x < y) - (x > y); /* descending */
}

double bayes_score(const Bayes *b, const Mail *m)
{
    if (b->n_spam == 0 || b->n_ham == 0)
        return 0.5;

    Features f;
    extract(m, &f);

    Evidence ev[BAYES_MAX_TOKENS];
    int ne = 0;
    for (int i = 0; i < f.n; i++) {
        const BayesCell *c = &b->cell[f.idx[i]];
        if (c->spam == 0 && c->ham == 0)
            continue;
        double ps = (double)c->spam / b->n_spam;
        double ph = (double)c->ham / b->n_ham;
        double p = ps / (ps + ph);
        double n = (double)c->spam + c->ham;
        double w = (0.5 + n * p) / (1.0 + n);  /* pull rare features toward 0.5 */
        if (w < 0.01) w = 0.01;
        if (w > 0.99) w = 0.99;
        ev[ne].dev = fabs(w - 0.5);
        ev[ne].logit = log(w / (1.0 - w));
        ne++;
    }
    if (ne == 0)
        return 0.5;

    qsort(ev, (size_t)ne, sizeof ev[0], cmp_evidence);
    double sum = 0;
    for (int i = 0; i < ne && i < TOP_FEATURES; i++)
        sum += ev[i].logit;
    return 1.0 / (1.0 + exp(-sum));
}

uint64_t bayes_mail_key(const Mail *m)
{
    uint64_t h = 14695981039346656037ULL;
    if (m->message_id[0]) {
        h = fnv1a(h, (const unsigned char *)m->message_id, strlen(m->message_id));
    } else {
        h = fnv1a(h, (const unsigned char *)m->from, strlen(m->from));
        h = fnv1a(h, (const unsigned char *)"\n", 1);
        h = fnv1a(h, (const unsigned char *)m->subject, strlen(m->subject));
    }
    return h ? h : 1;
}

void bayes_note_moved(Bayes *b, uint64_t key)
{
    b->moved[b->moved_pos % BAYES_MOVED] = key;
    b->moved_pos = (b->moved_pos + 1) % BAYES_MOVED;
    b->dirty = true;
}

bool bayes_was_moved(const Bayes *b, uint64_t key)
{
    for (size_t i = 0; i < BAYES_MOVED; i++)
        if (b->moved[i] == key)
            return true;
    return false;
}

/* ------------------------------------------------------------------------ */
/* Persistence                                                              */
/* ------------------------------------------------------------------------ */

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t size;  /* sizeof(Bayes): rejects a database from an incompatible build */
} DbHeader;

static bool write_all(int fd, const void *p, size_t n)
{
    const char *c = p;
    while (n > 0) {
        ssize_t w = write(fd, c, n);
        if (w <= 0)
            return false;
        c += w;
        n -= (size_t)w;
    }
    return true;
}

int bayes_load(Bayes *b, const char *path)
{
    bayes_init(b);
    FILE *f = fopen(path, "rb");
    if (!f)
        return E_IO;

    DbHeader h;
    int rc = E_PARSE;
    if (fread(&h, sizeof h, 1, f) == 1 && h.magic == DB_MAGIC && h.version == DB_VERSION
        && h.size == sizeof(Bayes) && fread(b, sizeof *b, 1, f) == 1 && fgetc(f) == EOF)
        rc = E_OK;
    fclose(f);
    if (rc != E_OK)
        bayes_init(b);
    b->dirty = false;
    return rc;
}

int bayes_save(Bayes *b, const char *path)
{
    char tmp[512];
    int n = snprintf(tmp, sizeof tmp, "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof tmp)
        return E_RANGE;

    (void)unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return E_IO;

    DbHeader h = { DB_MAGIC, DB_VERSION, sizeof(Bayes) };
    bool was_dirty = b->dirty;
    b->dirty = false;
    int rc = E_IO;
    if (write_all(fd, &h, sizeof h) && write_all(fd, b, sizeof *b) && fsync(fd) == 0)
        rc = E_OK;
    if (close(fd) != 0)
        rc = E_IO;
    if (rc == E_OK && rename(tmp, path) != 0)
        rc = E_IO;
    if (rc != E_OK) {
        (void)unlink(tmp);
        b->dirty = was_dirty;
    }
    return rc;
}
