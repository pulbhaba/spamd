/* bayes.h - a small self-training Bayesian spam classifier (one per mailbox).
 *
 * Word statistics are kept in a fixed hash table (no allocation, a few MB).
 * Features: subject words, body words, sender domain and display name; each
 * counted once per message.  The score combines the most telling features in
 * log-odds space (Graham/Robinson style).  Everything here is pure except
 * bayes_load/bayes_save.
 *
 * Learning is driven by the caller from the user's own mail: messages in the
 * spam folder are spam, read messages in the inbox are ham.  The struct also
 * remembers how far each folder has been learned (UID high-water marks) and
 * which messages spamd itself moved, so it never trains on its own verdicts. */
#pragma once

#include <stdint.h>

#include "mime.h"

constexpr size_t BAYES_BUCKETS   = 1u << 18;  /* hash slots (2 MiB per mailbox) */
constexpr size_t BAYES_MOVED     = 256;       /* remembered self-moved messages */
constexpr int    BAYES_MAX_TOKENS = 512;      /* features considered per message */
constexpr uint32_t BAYES_MIN_MSGS = 30;       /* per class, before scores are trusted */

typedef struct {
    uint32_t spam, ham;
} BayesCell;

typedef struct {
    uint32_t  n_spam, n_ham;        /* messages learned */
    uint32_t  spam_mark, ham_mark;  /* last UID learned in the spam folder / inbox */
    uint32_t  moved_pos;
    uint64_t  moved[BAYES_MOVED];   /* keys of messages spamd moved to spam */
    bool      dirty;                /* changed since the last save */
    BayesCell cell[BAYES_BUCKETS];
} Bayes;

void bayes_init(Bayes *b);

/* True once enough spam and ham have been learned to trust bayes_score. */
bool bayes_ready(const Bayes *b);

/* Learns one message as spam or ham. */
void bayes_learn(Bayes *b, const Mail *m, bool spam);

/* Probability (0..1) that m is spam; 0.5 when nothing is known. */
double bayes_score(const Bayes *b, const Mail *m);

/* Stable identity of a message (Message-ID, else sender+subject); never 0. */
uint64_t bayes_mail_key(const Mail *m);
void bayes_note_moved(Bayes *b, uint64_t key);
bool bayes_was_moved(const Bayes *b, uint64_t key);

/* Persistence.  bayes_load: E_IO if the file does not exist (start fresh),
 * E_PARSE if it is not a compatible database (ignored; b is left initialised).
 * bayes_save writes atomically with mode 0600 and clears b->dirty. */
int bayes_load(Bayes *b, const char *path);
int bayes_save(Bayes *b, const char *path);
