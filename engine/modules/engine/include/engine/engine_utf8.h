/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Keep engine prompt slices and request text valid UTF-8. */
#ifndef ZCL_ENGINE_UTF8_H
#define ZCL_ENGINE_UTF8_H

#include "zutf8/zutf8.h"

static inline bool engine_utf8_continuation(unsigned char byte)
{
    return byte >= 0x80 && byte <= 0xbf;
}

/* Include only complete scalars at the cut. Malformed bytes are handled
 * separately so that a bad byte before the cut retains its position. */
static inline size_t engine_utf8_head(const char *text, size_t len, size_t max)
{
    if (len <= max)
        return len;
    size_t start = max;
    while (start > 0 && max - start < 3 &&
           engine_utf8_continuation((unsigned char)text[start]))
        start--;
    uint32_t scalar;
    size_t width;
    if (start < max &&
        zutf8_decode_n(text + start, len - start, &scalar, &width) == ZUTF8_OK &&
        width > max - start)
        return start;
    return max;
}

static inline size_t engine_utf8_tail_start(const char *text, size_t len,
                                             size_t max)
{
    if (len <= max)
        return 0;
    size_t start = len - max;
    while (start < len && engine_utf8_continuation((unsigned char)text[start]))
        start++;
    return start;
}

/* Replace malformed bytes one for one, preserving byte budgets and offsets. */
static inline void engine_utf8_sanitize(char *text, size_t len)
{
    for (size_t i = 0; i < len;) {
        if ((unsigned char)text[i] < 0x80) {
            i++;
            continue;
        }
        uint32_t scalar;
        size_t width;
        if (zutf8_decode_n(text + i, len - i, &scalar, &width) != ZUTF8_OK)
            text[i++] = '?';
        else
            i += width;
    }
}

#endif
