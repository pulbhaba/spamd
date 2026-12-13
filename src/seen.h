/* seen.h - fixed-size ring of UIDs already classified, so a message left in
 * the inbox (ham) is not classified again on every poll. */
#pragma once

#include <stddef.h>
#include <stdint.h>

constexpr size_t SEEN_MAX = 2048;

typedef struct {
    uint32_t uid[SEEN_MAX];
    size_t   n;    /* valid entries */
    size_t   pos;  /* next slot to overwrite */
} SeenSet;

void seen_init(SeenSet *s);
bool seen_has(const SeenSet *s, uint32_t uid);
/* Remembers uid, evicting the oldest entry when full. */
void seen_add(SeenSet *s, uint32_t uid);
