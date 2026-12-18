/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZREP_INTERNAL_H
#define ZREP_INTERNAL_H

#include "zreplay/zreplay.h"

#define ZRP_SEED UINT64_C(14695981039346656037)

uint64_t zrp_fold(uint64_t hash, const uint8_t *data, size_t bytes);
size_t zrp_frames(uint32_t ticks, uint32_t interval);
bool zrp_fits(const zrp_log *log, uint32_t ticks, uint32_t runs);

#include <string.h>

enum {
    ZREPLAY_OP_LIT = 1,
    ZREPLAY_OP_RLE = 2,
    ZREPLAY_OP_DLT = 3,
    ZREPLAY_OP_KEY = 4,
    ZREPLAY_OP_MRK = 5
};

static inline uint16_t peek_u16(const uint8_t *b) {
    return (uint16_t)((uint16_t)b[0] | ((uint16_t)b[1] << 8));
}

static inline uint32_t peek_u32(const uint8_t *b) {
    uint32_t v = (uint32_t)b[0];
    v |= (uint32_t)b[1] << 8;
    v |= (uint32_t)b[2] << 16;
    v |= (uint32_t)b[3] << 24;
    return v;
}

static inline uint64_t peek_u64(const uint8_t *b) {
    uint64_t v = 0;
    uint32_t i = 0;
    while (i < 8) {
        v |= (uint64_t)b[i] << (8 * i);
        i++;
    }
    return v;
}

static inline int span(uint32_t pos, uint32_t len, uint32_t n) {
    if (pos > len) {
        return ZREPLAY_ERR_FORMAT;
    }
    if (n > len - pos) {
        return ZREPLAY_ERR_FORMAT;
    }
    return ZREPLAY_OK;
}

static inline uint64_t digest_of(const uint8_t *buf, uint32_t len) {
    uint64_t h = zrp_fold(ZRP_SEED, buf, 28);
    if (len > (uint32_t)ZREPLAY_HEADER_BYTES) {
        h = zrp_fold(h, buf + ZREPLAY_HEADER_BYTES,
                     len - (uint32_t)ZREPLAY_HEADER_BYTES);
    }
    return h;
}

static inline int load_input(const uint8_t *b, struct zreplay_input *in) {
    in->buttons = peek_u32(b);
    in->axis_x = (int16_t)peek_u16(b + 4);
    in->axis_y = (int16_t)peek_u16(b + 6);
    return ZREPLAY_OK;
}

static inline int apply_delta(struct zreplay_input *cur, int8_t dx, int8_t dy) {
    int32_t x = (int32_t)cur->axis_x + (int32_t)dx;
    int32_t y = (int32_t)cur->axis_y + (int32_t)dy;
    if (x > 32767 || x < -32768) {
        return ZREPLAY_ERR_FORMAT;
    }
    if (y > 32767 || y < -32768) {
        return ZREPLAY_ERR_FORMAT;
    }
    cur->axis_x = (int16_t)x;
    cur->axis_y = (int16_t)y;
    return ZREPLAY_OK;
}

int zrp_find_key_tick(const uint8_t *buf, uint32_t len, uint32_t index, uint32_t *tick_out);
#endif
