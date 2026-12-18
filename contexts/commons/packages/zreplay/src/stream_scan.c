/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"

struct zreplay_scan {
    const uint8_t *buf;
    uint32_t len;
    uint32_t pos;
    uint32_t keys;
    uint32_t keyframe_every;
    uint64_t ticks;
    uint64_t state_hash;
    struct zreplay_input prev;
    int have_prev;
    int have_hash;
};

static int add_ticks(struct zreplay_scan *s, uint32_t n) {
    if (n == 0 || s->ticks > (uint64_t)UINT32_MAX - (uint64_t)n) {
        return ZREPLAY_ERR_FORMAT;
    }
    s->ticks += n;
    return ZREPLAY_OK;
}

static void remember_hash(struct zreplay_scan *s, uint64_t hash) {
    s->state_hash = hash;
    s->have_hash = 1;
}

static int key_matches(const struct zreplay_scan *s, uint32_t tick,
                       uint64_t hash) {
    uint64_t ord;
    uint64_t span;
    if (s->ticks == 0 || tick + 1ull != s->ticks) {
        return 0;
    }
    if (!s->have_hash || hash != s->state_hash) {
        return 0;
    }
    if (s->keyframe_every == 0) {
        return 0;
    }
    /* Next keyframe ordinal, widened so seen_keys + 1 cannot wrap. */
    ord = (uint64_t)s->keys + 1ull;
    if (ord > UINT64_MAX / (uint64_t)s->keyframe_every) {
        return 0;
    }
    span = ord * (uint64_t)s->keyframe_every;
    if ((uint64_t)tick != span - 1ull) {
        return 0;
    }
    return 1;
}

static int keys_complete(const struct zreplay_scan *s, uint32_t frames) {
    uint32_t expect = 0;
    if (s->ticks != (uint64_t)frames) {
        return 0;
    }
    if (s->keyframe_every != 0) {
        expect = frames / s->keyframe_every;
    }
    if (s->keys != expect) {
        return 0;
    }
    return 1;
}

static int scan_lit(struct zreplay_scan *s) {
    int rc = span(s->pos, s->len, 17);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    load_input(s->buf + s->pos + 1, &s->prev);
    remember_hash(s, peek_u64(s->buf + s->pos + 9));
    s->have_prev = 1;
    s->pos += 17;
    return add_ticks(s, 1);
}

static int scan_rle(struct zreplay_scan *s) {
    uint8_t n;
    int rc = span(s->pos, s->len, 18);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    n = s->buf[s->pos + 1];
    if (n < 2) {
        return ZREPLAY_ERR_FORMAT;
    }
    load_input(s->buf + s->pos + 2, &s->prev);
    remember_hash(s, peek_u64(s->buf + s->pos + 10));
    s->have_prev = 1;
    s->pos += 18;
    return add_ticks(s, n);
}

static int scan_dlt(struct zreplay_scan *s) {
    int8_t dx;
    int8_t dy;
    int rc = span(s->pos, s->len, 11);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    if (!s->have_prev) {
        return ZREPLAY_ERR_FORMAT;
    }
    dx = (int8_t)s->buf[s->pos + 1];
    dy = (int8_t)s->buf[s->pos + 2];
    rc = apply_delta(&s->prev, dx, dy);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    remember_hash(s, peek_u64(s->buf + s->pos + 3));
    s->pos += 11;
    return add_ticks(s, 1);
}

static int scan_key(struct zreplay_scan *s) {
    uint32_t tick;
    uint64_t hash;
    int rc = span(s->pos, s->len, 13);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    tick = peek_u32(s->buf + s->pos + 1);
    hash = peek_u64(s->buf + s->pos + 5);
    if (!key_matches(s, tick, hash)) {
        return ZREPLAY_ERR_FORMAT;
    }
    if (s->keys == UINT32_MAX) {
        return ZREPLAY_ERR_FORMAT;
    }
    s->pos += 13;
    s->keys++;
    return ZREPLAY_OK;
}

static int scan_mark(struct zreplay_scan *s) {
    uint32_t tick;
    int rc = span(s->pos, s->len, 7);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    tick = peek_u32(s->buf + s->pos + 3);
    if (s->ticks == 0) {
        if (tick != 0) {
            return ZREPLAY_ERR_FORMAT;
        }
    } else if (tick != s->ticks - 1) {
        return ZREPLAY_ERR_FORMAT;
    }
    s->pos += 7;
    return ZREPLAY_OK;
}

static int scan_one(struct zreplay_scan *s) {
    uint8_t op = s->buf[s->pos];
    if (op == (uint8_t)ZREPLAY_OP_LIT) {
        return scan_lit(s);
    }
    if (op == (uint8_t)ZREPLAY_OP_RLE) {
        return scan_rle(s);
    }
    if (op == (uint8_t)ZREPLAY_OP_DLT) {
        return scan_dlt(s);
    }
    if (op == (uint8_t)ZREPLAY_OP_KEY) {
        return scan_key(s);
    }
    if (op == (uint8_t)ZREPLAY_OP_MRK) {
        return scan_mark(s);
    }
    return ZREPLAY_ERR_FORMAT;
}

static int scan_payload(const uint8_t *buf, uint32_t len, uint32_t frames,
                        uint32_t every) {
    struct zreplay_scan s;
    memset(&s, 0, sizeof s);
    s.buf = buf;
    s.len = len;
    s.pos = (uint32_t)ZREPLAY_HEADER_BYTES;
    s.keyframe_every = every;
    while (s.pos < s.len) {
        int rc = scan_one(&s);
        if (rc != ZREPLAY_OK) {
            return rc;
        }
    }
    if (!keys_complete(&s, frames)) {
        return ZREPLAY_ERR_FORMAT;
    }
    return ZREPLAY_OK;
}

static int read_info(const uint8_t *buf, uint32_t len, struct zreplay_info *info) {
    uint32_t payload;
    uint64_t stored;
    uint64_t got;
    if (buf == NULL || info == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    if (len < (uint32_t)ZREPLAY_HEADER_BYTES) {
        return ZREPLAY_ERR_FORMAT;
    }
    if (peek_u32(buf) != (uint32_t)ZREPLAY_MAGIC) {
        return ZREPLAY_ERR_FORMAT;
    }
    if (peek_u16(buf + 4) != (uint16_t)ZREPLAY_VERSION) {
        return ZREPLAY_ERR_FORMAT;
    }
    payload = peek_u32(buf + 24);
    if (payload != len - (uint32_t)ZREPLAY_HEADER_BYTES) {
        return ZREPLAY_ERR_FORMAT;
    }
    stored = peek_u64(buf + 28);
    got = digest_of(buf, len);
    if (stored != got) {
        return ZREPLAY_ERR_DIGEST;
    }
    info->version = peek_u16(buf + 4);
    info->tick_rate = peek_u16(buf + 6);
    info->seed = peek_u64(buf + 8);
    info->frame_count = peek_u32(buf + 16);
    info->keyframe_every = peek_u32(buf + 20);
    info->payload_bytes = payload;
    info->digest = stored;
    if (info->tick_rate == 0) {
        return ZREPLAY_ERR_FORMAT;
    }
    return scan_payload(buf, len, info->frame_count, info->keyframe_every);
}

int zreplay_validate_stream(const uint8_t *buf, uint32_t len,
                            struct zreplay_info *info) {
    struct zreplay_info tmp;
    struct zreplay_info *dst = info;
    int rc;
    if (dst == NULL) {
        dst = &tmp;
    }
    rc = read_info(buf, len, dst);
    return rc;
}

int zrp_find_key_tick(const uint8_t *buf, uint32_t len, uint32_t index,
                         uint32_t *tick_out) {
    struct zreplay_scan s;
    uint32_t frames;
    uint32_t found_tick = 0;
    int found = 0;
    memset(&s, 0, sizeof s);
    s.buf = buf;
    s.len = len;
    s.pos = (uint32_t)ZREPLAY_HEADER_BYTES;
    s.keyframe_every = peek_u32(buf + 20);
    frames = peek_u32(buf + 16);
    while (s.pos < s.len) {
        uint8_t op = s.buf[s.pos];
        int rc = scan_one(&s);
        if (rc != ZREPLAY_OK) {
            return rc;
        }
        if (op == (uint8_t)ZREPLAY_OP_KEY && s.keys - 1u == index) {
            found_tick = (uint32_t)(s.ticks - 1ull);
            found = 1;
        }
    }
    if (!keys_complete(&s, frames)) {
        return ZREPLAY_ERR_FORMAT;
    }
    if (!found) {
        return ZREPLAY_ERR_RANGE;
    }
    *tick_out = found_tick;
    return ZREPLAY_OK;
}
