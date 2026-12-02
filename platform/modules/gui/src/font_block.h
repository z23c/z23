/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: decode the wallet's bounded LZ4 block of embedded Inter font bytes. */
#ifndef GUI_FONT_BLOCK_H
#define GUI_FONT_BLOCK_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A single LZ4 block with a known output size. Reject truncated input,
 * invalid back-references and any sequence that would exceed the destination. */
static bool font_run(const uint8_t **p, const uint8_t *end, size_t *n, size_t space)
{
    if (*n == 15) {
        unsigned more;
        do {
            if (*p == end) return false;
            more = *(*p)++;
            if (*n > space || more > space - *n) return false;
            *n += more;
        } while (more == 255);
    }
    return *n <= space;
}

static bool font_block_decode(const uint8_t *p, size_t size, uint8_t *out, size_t capacity)
{
    const uint8_t *end = p + size;
    size_t pos = 0;
    while (p < end) {
        uint8_t token = *p++;
        size_t n = token >> 4;
        if (!font_run(&p, end, &n, capacity - pos) || n > (size_t)(end - p)) return false;
        memcpy(out + pos, p, n);
        pos += n;
        p += n;
        if (p == end) return pos == capacity;
        if (end - p < 2 || capacity - pos < 4) return false;
        size_t back = p[0] | ((size_t)p[1] << 8);
        p += 2;
        n = token & 15;
        if (!back || back > pos || !font_run(&p, end, &n, capacity - pos - 4)) return false;
        for (size_t i = 0; i < n + 4; i++, pos++) out[pos] = out[pos - back];
    }
    return false;
}
#endif
