/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"

static void poke_u16(uint8_t *b, uint16_t v) {
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
}

static void poke_u32(uint8_t *b, uint32_t v) { b[0] = (uint8_t)v; b[1] = (uint8_t)(v >> 8); b[2] = (uint8_t)(v >> 16); b[3] = (uint8_t)(v >> 24); }

static void poke_u64(uint8_t *b, uint64_t v) {
    uint32_t i = 0;
    while (i < 8) {
        b[i] = (uint8_t)(v >> (8 * i));
        i++;
    }
}

static int room(const struct zreplay_recorder *rec, uint32_t n) {
    if (rec->len > rec->cap) {
        return ZREPLAY_ERR_NOSPACE;
    }
    if (n > rec->cap - rec->len) {
        return ZREPLAY_ERR_NOSPACE;
    }
    return ZREPLAY_OK;
}

static void write_header(struct zreplay_recorder *rec, uint32_t payload,
                         uint64_t digest) {
    uint8_t *b = rec->buf;
    poke_u32(b + 0, (uint32_t)ZREPLAY_MAGIC);
    poke_u16(b + 4, (uint16_t)ZREPLAY_VERSION);
    poke_u16(b + 6, rec->tick_rate);
    poke_u64(b + 8, rec->seed);
    poke_u32(b + 16, rec->frames);
    poke_u32(b + 20, rec->keyframe_every);
    poke_u32(b + 24, payload);
    poke_u64(b + 28, digest);
}

static int same_input(const struct zreplay_input *a,
                      const struct zreplay_input *b) {
    if (a->buttons != b->buttons) {
        return 0;
    }
    if (a->axis_x != b->axis_x) {
        return 0;
    }
    if (a->axis_y != b->axis_y) {
        return 0;
    }
    return 1;
}

static int delta_of(const struct zreplay_input *next,
                    const struct zreplay_input *prev, int8_t *dx, int8_t *dy) {
    int32_t x = (int32_t)next->axis_x - (int32_t)prev->axis_x;
    int32_t y = (int32_t)next->axis_y - (int32_t)prev->axis_y;
    if (next->buttons != prev->buttons) {
        return 0;
    }
    if (x > 127 || x < -128) {
        return 0;
    }
    if (y > 127 || y < -128) {
        return 0;
    }
    *dx = (int8_t)x;
    *dy = (int8_t)y;
    return 1;
}

static int emit_lit(struct zreplay_recorder *rec) {
    int rc = room(rec, 17);
    uint8_t *b;
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    b = rec->buf + rec->len;
    b[0] = (uint8_t)ZREPLAY_OP_LIT;
    poke_u32(b + 1, rec->pend.buttons);
    poke_u16(b + 5, (uint16_t)rec->pend.axis_x);
    poke_u16(b + 7, (uint16_t)rec->pend.axis_y);
    poke_u64(b + 9, rec->pend_hash);
    rec->len += 17;
    return ZREPLAY_OK;
}

static int emit_rle(struct zreplay_recorder *rec) {
    int rc = room(rec, 18);
    uint8_t *b;
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    b = rec->buf + rec->len;
    b[0] = (uint8_t)ZREPLAY_OP_RLE;
    b[1] = (uint8_t)rec->run;
    poke_u32(b + 2, rec->pend.buttons);
    poke_u16(b + 6, (uint16_t)rec->pend.axis_x);
    poke_u16(b + 8, (uint16_t)rec->pend.axis_y);
    poke_u64(b + 10, rec->pend_hash);
    rec->len += 18;
    return ZREPLAY_OK;
}

static int emit_dlt(struct zreplay_recorder *rec, int8_t dx, int8_t dy) {
    int rc = room(rec, 11);
    uint8_t *b;
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    b = rec->buf + rec->len;
    b[0] = (uint8_t)ZREPLAY_OP_DLT;
    b[1] = (uint8_t)dx;
    b[2] = (uint8_t)dy;
    poke_u64(b + 3, rec->pend_hash);
    rec->len += 11;
    return ZREPLAY_OK;
}

static int emit_key(struct zreplay_recorder *rec, uint32_t tick) {
    int rc = room(rec, 13);
    uint8_t *b;
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    b = rec->buf + rec->len;
    b[0] = (uint8_t)ZREPLAY_OP_KEY;
    poke_u32(b + 1, tick);
    poke_u64(b + 5, rec->pend_hash);
    rec->len += 13;
    return ZREPLAY_OK;
}

static int emit_mark(struct zreplay_recorder *rec, uint16_t tag, uint32_t tick) {
    int rc = room(rec, 7);
    uint8_t *b;
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    b = rec->buf + rec->len;
    b[0] = (uint8_t)ZREPLAY_OP_MRK;
    poke_u16(b + 1, tag);
    poke_u32(b + 3, tick);
    rec->len += 7;
    return ZREPLAY_OK;
}

static int flush_run(struct zreplay_recorder *rec) {
    int8_t dx = 0;
    int8_t dy = 0;
    int rc;
    if (!rec->pend_on) {
        return ZREPLAY_OK;
    }
    if (rec->run >= 2) {
        rc = emit_rle(rec);
    } else if (rec->last_on &&
               delta_of(&rec->pend, &rec->last, &dx, &dy)) {
        rc = emit_dlt(rec, dx, dy);
    } else {
        rc = emit_lit(rec);
    }
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    rec->last = rec->pend;
    rec->last_on = 1;
    rec->pend_on = 0;
    rec->run = 0;
    return ZREPLAY_OK;
}

static int due_key(const struct zreplay_recorder *rec) {
    if (rec->keyframe_every == 0) {
        return 0;
    }
    if (rec->frames == 0) {
        return 0;
    }
    if ((rec->frames % rec->keyframe_every) != 0) {
        return 0;
    }
    return 1;
}

static int fail_rec(struct zreplay_recorder *rec, int rc) {
    rec->failed = 1;
    return rc;
}

static int begin_frame(struct zreplay_recorder *rec,
                       const struct zreplay_input *in, uint64_t state_hash) {
    int extend = rec->pend_on && rec->run < 255 &&
                 rec->pend_hash == state_hash && same_input(&rec->pend, in);
    int rc;
    if (extend) {
        rec->run++;
        return ZREPLAY_OK;
    }
    rc = flush_run(rec);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    rec->pend = *in;
    rec->pend_hash = state_hash;
    rec->pend_on = 1;
    rec->run = 1;
    return ZREPLAY_OK;
}

static int commit_key(struct zreplay_recorder *rec, uint64_t state_hash) {
    int rc;
    if (!due_key(rec)) {
        return ZREPLAY_OK;
    }
    rc = flush_run(rec);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    rec->pend_hash = state_hash;
    return emit_key(rec, rec->frames - 1);
}

int zreplay_recorder_init(struct zreplay_recorder *rec, uint8_t *buf,
                          uint32_t cap, uint16_t tick_rate, uint64_t seed,
                          uint32_t keyframe_every) {
    if (rec == NULL || buf == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    if (tick_rate == 0) {
        return ZREPLAY_ERR_ARG;
    }
    if (cap < (uint32_t)ZREPLAY_HEADER_BYTES) {
        return ZREPLAY_ERR_NOSPACE;
    }
    memset(rec, 0, sizeof *rec);
    rec->buf = buf;
    rec->cap = cap;
    rec->tick_rate = tick_rate;
    rec->seed = seed;
    rec->keyframe_every = keyframe_every;
    rec->len = (uint32_t)ZREPLAY_HEADER_BYTES;
    rec->active = 1;
    write_header(rec, 0, 0);
    return ZREPLAY_OK;
}

int zreplay_recorder_tick(struct zreplay_recorder *rec,
                          const struct zreplay_input *in,
                          uint64_t state_hash) {
    int rc;
    if (rec == NULL || in == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    if (rec->failed) {
        return ZREPLAY_ERR_NOSPACE;
    }
    if (!rec->active) {
        return ZREPLAY_ERR_ARG;
    }
    if (rec->frames == UINT32_MAX) {
        return fail_rec(rec, ZREPLAY_ERR_NOSPACE);
    }
    rc = begin_frame(rec, in, state_hash);
    if (rc != ZREPLAY_OK) {
        return fail_rec(rec, rc);
    }
    rec->frames++;
    rc = commit_key(rec, state_hash);
    if (rc != ZREPLAY_OK) {
        return fail_rec(rec, rc);
    }
    return ZREPLAY_OK;
}

int zreplay_recorder_marker(struct zreplay_recorder *rec, uint16_t tag) {
    uint32_t tick;
    int rc;
    if (rec == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    if (rec->failed) {
        return ZREPLAY_ERR_NOSPACE;
    }
    if (!rec->active) {
        return ZREPLAY_ERR_ARG;
    }
    rc = flush_run(rec);
    if (rc != ZREPLAY_OK) {
        return fail_rec(rec, rc);
    }
    tick = 0;
    if (rec->frames > 0) {
        tick = rec->frames - 1;
    }
    rc = emit_mark(rec, tag, tick);
    if (rc != ZREPLAY_OK) {
        return fail_rec(rec, rc);
    }
    return ZREPLAY_OK;
}

int zreplay_recorder_finish(struct zreplay_recorder *rec, uint32_t *out_len) {
    uint32_t payload;
    uint64_t digest;
    int rc;
    if (rec == NULL || out_len == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    if (rec->failed) {
        return ZREPLAY_ERR_NOSPACE;
    }
    if (!rec->active) {
        return ZREPLAY_ERR_ARG;
    }
    rc = flush_run(rec);
    if (rc != ZREPLAY_OK) {
        return fail_rec(rec, rc);
    }
    payload = rec->len - (uint32_t)ZREPLAY_HEADER_BYTES;
    write_header(rec, payload, 0);
    digest = digest_of(rec->buf, rec->len);
    write_header(rec, payload, digest);
    rec->active = 0;
    *out_len = rec->len;
    return ZREPLAY_OK;
}
