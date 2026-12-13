/* seen.c - see seen.h. */
#include "seen.h"

#include <string.h>

void seen_init(SeenSet *s)
{
    memset(s, 0, sizeof *s);
}

bool seen_has(const SeenSet *s, uint32_t uid)
{
    for (size_t i = 0; i < s->n; i++)
        if (s->uid[i] == uid)
            return true;
    return false;
}

void seen_add(SeenSet *s, uint32_t uid)
{
    s->uid[s->pos] = uid;
    s->pos = (s->pos + 1) % SEEN_MAX;
    if (s->n < SEEN_MAX)
        s->n++;
}
