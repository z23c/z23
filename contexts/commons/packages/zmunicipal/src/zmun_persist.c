/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmun_internal.h"

#include <math.h>
#include <string.h>

/* Explicit little-endian binary wire codec. */
enum {
    ZMUN_HDR_BYTES = 20,
    ZMUN_FIXED_BODY_BYTES = 80,
    ZMUN_SEG_BYTES = 96,
    ZMUN_MIS_BYTES = 48
};

struct zmun_wire_out {
    uint8_t *buf;
    size_t cap;
    size_t pos;
    bool overflow;
};

struct zmun_wire_in {
    const uint8_t *buf;
    size_t size;
    size_t pos;
    bool underflow;
};

static void put_u32(struct zmun_wire_out *w, uint32_t v)
{
    if (w->pos + 4u > w->cap) {
        w->overflow = true;
        return;
    }
    for (size_t i = 0; i < 4u; ++i)
        w->buf[w->pos++] = (uint8_t)((v >> (i * 8u)) & 0xffu);
}

static void put_u64(struct zmun_wire_out *w, uint64_t v)
{
    if (w->pos + 8u > w->cap) {
        w->overflow = true;
        return;
    }
    for (size_t i = 0; i < 8u; ++i)
        w->buf[w->pos++] = (uint8_t)((v >> (i * 8u)) & 0xffu);
}

static void put_f64(struct zmun_wire_out *w, double v)
{
    uint64_t bits = 0;
    double norm = (v == 0.0) ? 0.0 : v;
    memcpy(&bits, &norm, sizeof bits);
    put_u64(w, bits);
}

static uint32_t get_u32(struct zmun_wire_in *r)
{
    uint32_t v = 0;
    if (r->pos + 4u > r->size) {
        r->underflow = true;
        return 0;
    }
    for (size_t i = 0; i < 4u; ++i)
        v |= ((uint32_t)r->buf[r->pos++]) << (i * 8u);
    return v;
}

static uint64_t get_u64(struct zmun_wire_in *r)
{
    uint64_t v = 0;
    if (r->pos + 8u > r->size) {
        r->underflow = true;
        return 0;
    }
    for (size_t i = 0; i < 8u; ++i)
        v |= ((uint64_t)r->buf[r->pos++]) << (i * 8u);
    return v;
}

static double get_f64(struct zmun_wire_in *r)
{
    uint64_t bits = get_u64(r);
    double v = 0.0;
    memcpy(&v, &bits, sizeof v);
    return v;
}

static void encode_segment(struct zmun_wire_out *w, const zmun_segment *s)
{
    put_u32(w, s->id);
    put_u32(w, (uint32_t)s->priority);
    put_u32(w, s->passes);
    put_u32(w, 0u);
    put_f64(w, s->x0);
    put_f64(w, s->z0);
    put_f64(w, s->x1);
    put_f64(w, s->z1);
    put_f64(w, s->length_m);
    put_f64(w, s->width_m);
    put_f64(w, s->snow_depth_m);
    put_f64(w, s->cleared_frac);
    put_f64(w, s->salted_frac);
    put_f64(w, s->target_clear_frac);
}

static bool decode_segment(struct zmun_wire_in *r, zmun_segment *s)
{
    uint32_t reserved;
    s->id = get_u32(r);
    s->priority = (zmun_priority)get_u32(r);
    s->passes = get_u32(r);
    reserved = get_u32(r);
    s->x0 = get_f64(r);
    s->z0 = get_f64(r);
    s->x1 = get_f64(r);
    s->z1 = get_f64(r);
    s->length_m = get_f64(r);
    s->width_m = get_f64(r);
    s->snow_depth_m = get_f64(r);
    s->cleared_frac = get_f64(r);
    s->salted_frac = get_f64(r);
    s->target_clear_frac = get_f64(r);
    return reserved == 0u;
}

static void encode_mission(struct zmun_wire_out *w, const zmun_mission *m)
{
    put_u32(w, m->id);
    put_u32(w, (uint32_t)m->kind);
    put_u32(w, m->segment_mask);
    put_u32(w, (uint32_t)m->state);
    put_f64(w, m->target_clear_pct);
    put_f64(w, m->time_limit_s);
    put_f64(w, m->elapsed_s);
    put_f64(w, m->payout_credits);
}

static void decode_mission(struct zmun_wire_in *r, zmun_mission *m)
{
    m->id = get_u32(r);
    m->kind = (zmun_mission_kind)get_u32(r);
    m->segment_mask = get_u32(r);
    m->state = (zmun_mission_state)get_u32(r);
    m->target_clear_pct = get_f64(r);
    m->time_limit_s = get_f64(r);
    m->elapsed_s = get_f64(r);
    m->payout_credits = get_f64(r);
}

static uint64_t compute_checksum(const uint8_t *buf, size_t total_len)
{
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    (void)zcontract_digest_update(&d, buf, 12u);
    if (total_len > ZMUN_HDR_BYTES)
        (void)zcontract_digest_update(&d, buf + ZMUN_HDR_BYTES, total_len - ZMUN_HDR_BYTES);
    return zcontract_digest_finish(&d);
}

static void write_u64_le(uint8_t *dst, uint64_t v)
{
    for (size_t i = 0; i < 8u; ++i)
        dst[i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
}

static void encode_fixed_body(struct zmun_wire_out *w, const zmun_ops *ops)
{
    uint32_t flags = 0u;
    if (ops->loadout.brine_prewet) flags |= 1u;
    if (ops->loadout.spreader_active) flags |= 2u;

    put_u32(w, ops->segment_count);
    put_u32(w, ops->mission_count);
    put_u64(w, ops->tick_count);
    put_f64(w, ops->storm_accum_mps);
    put_f64(w, ops->total_plowed_m);
    put_f64(w, ops->total_salt_kg);
    put_f64(w, ops->budget_credits);
    put_u32(w, (uint32_t)ops->loadout.blade_type);
    put_u32(w, flags);
    put_f64(w, ops->loadout.salt_rate_kg_km);
    put_f64(w, ops->loadout.hopper_capacity_kg);
    put_f64(w, ops->loadout.hopper_kg);
}

size_t zmun_snapshot_size(void)
{
    return (size_t)ZMUN_HDR_BYTES + (size_t)ZMUN_FIXED_BODY_BYTES +
           (size_t)ZMUN_MAX_SEGMENTS * (size_t)ZMUN_SEG_BYTES +
           (size_t)ZMUN_MAX_MISSIONS * (size_t)ZMUN_MIS_BYTES;
}

enum zcontract_err zmun_save_snapshot(const zmun_ops *ops, uint8_t *buf,
                                      size_t capacity, size_t *out_written)
{
    struct zmun_wire_out w;
    size_t body_len;
    uint64_t sum;

    if (!ops || !buf || !out_written) return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (ops->segment_count > ZMUN_MAX_SEGMENTS ||
        ops->mission_count > ZMUN_MAX_MISSIONS)
        return ZCONTRACT_CORRUPT;

    body_len = (size_t)ZMUN_FIXED_BODY_BYTES +
               (size_t)ops->segment_count * (size_t)ZMUN_SEG_BYTES +
               (size_t)ops->mission_count * (size_t)ZMUN_MIS_BYTES;
    if (capacity < (size_t)ZMUN_HDR_BYTES + body_len) return ZCONTRACT_CAPACITY;

    w = (struct zmun_wire_out){buf, capacity, 0u, false};
    put_u32(&w, ZMUN_SNAP_MAGIC);
    put_u32(&w, ZMUN_SNAP_VERSION);
    put_u32(&w, (uint32_t)body_len);
    put_u64(&w, 0u);
    encode_fixed_body(&w, ops);

    for (uint32_t i = 0; i < ops->segment_count; ++i)
        encode_segment(&w, &ops->segments[i]);
    for (uint32_t i = 0; i < ops->mission_count; ++i)
        encode_mission(&w, &ops->missions[i]);

    if (w.overflow || w.pos != (size_t)ZMUN_HDR_BYTES + body_len)
        return ZCONTRACT_OVERFLOW;

    sum = compute_checksum(buf, w.pos);
    write_u64_le(buf + 12u, sum);
    *out_written = w.pos;
    return ZCONTRACT_OK;
}

static bool ops_counters_ok(const zmun_ops *s)
{
    if (!isfinite(s->storm_accum_mps) || s->storm_accum_mps < 0.0 ||
        s->storm_accum_mps > 0.01)
        return false;
    if (!isfinite(s->total_plowed_m) || s->total_plowed_m < 0.0) return false;
    if (!isfinite(s->total_salt_kg) || s->total_salt_kg < 0.0) return false;
    if (!isfinite(s->budget_credits) || s->budget_credits < 0.0) return false;
    return true;
}

static enum zcontract_err validate_staged_ops(const zmun_ops *s)
{
    enum zcontract_err err;
    if (!ops_counters_ok(s)) return ZCONTRACT_CORRUPT;
    err = zmun_validate_loadout(&s->loadout);
    if (err != ZCONTRACT_OK) return err;
    for (uint32_t i = 0; i < s->segment_count; ++i) {
        if (s->segments[i].id != i) return ZCONTRACT_CORRUPT;
        err = zmun_validate_segment(&s->segments[i]);
        if (err != ZCONTRACT_OK) return err;
    }
    for (uint32_t i = 0; i < s->mission_count; ++i) {
        if (s->missions[i].id != i) return ZCONTRACT_CORRUPT;
        err = zmun_validate_mission(&s->missions[i], s->segment_count);
        if (err != ZCONTRACT_OK) return err;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err verify_snapshot_header(struct zmun_wire_in *r,
                                                 const uint8_t *buf, size_t size,
                                                 uint32_t *out_body_len)
{
    uint32_t magic, ver, body_len;
    uint64_t stored_sum, calc_sum;

    if (size < (size_t)ZMUN_HDR_BYTES + (size_t)ZMUN_FIXED_BODY_BYTES)
        return ZCONTRACT_CORRUPT;
    magic = get_u32(r);
    ver = get_u32(r);
    body_len = get_u32(r);
    stored_sum = get_u64(r);
    if (magic != ZMUN_SNAP_MAGIC || ver != ZMUN_SNAP_VERSION)
        return ZCONTRACT_CORRUPT;
    if (size < (size_t)ZMUN_HDR_BYTES ||
        (size_t)body_len != size - (size_t)ZMUN_HDR_BYTES)
        return ZCONTRACT_CORRUPT;
    calc_sum = compute_checksum(buf, size);
    if (calc_sum != stored_sum) return ZCONTRACT_CORRUPT;
    *out_body_len = body_len;
    return ZCONTRACT_OK;
}

static enum zcontract_err decode_snapshot_body(struct zmun_wire_in *r,
                                               uint32_t body_len,
                                               zmun_ops *staged)
{
    uint32_t flags;
    size_t expected_body;

    staged->segment_count = get_u32(r);
    staged->mission_count = get_u32(r);
    if (staged->segment_count > ZMUN_MAX_SEGMENTS ||
        staged->mission_count > ZMUN_MAX_MISSIONS)
        return ZCONTRACT_CORRUPT;
    expected_body = (size_t)ZMUN_FIXED_BODY_BYTES +
                    (size_t)staged->segment_count * (size_t)ZMUN_SEG_BYTES +
                    (size_t)staged->mission_count * (size_t)ZMUN_MIS_BYTES;
    if ((size_t)body_len != expected_body) return ZCONTRACT_CORRUPT;

    staged->tick_count = get_u64(r);
    staged->storm_accum_mps = get_f64(r);
    staged->total_plowed_m = get_f64(r);
    staged->total_salt_kg = get_f64(r);
    staged->budget_credits = get_f64(r);
    staged->loadout.blade_type = (zmun_blade_type)get_u32(r);
    flags = get_u32(r);
    if ((flags & ~3u) != 0u) return ZCONTRACT_CORRUPT;
    staged->loadout.brine_prewet = (flags & 1u) != 0u;
    staged->loadout.spreader_active = (flags & 2u) != 0u;
    staged->loadout.salt_rate_kg_km = get_f64(r);
    staged->loadout.hopper_capacity_kg = get_f64(r);
    staged->loadout.hopper_kg = get_f64(r);

    for (uint32_t i = 0; i < staged->segment_count; ++i)
        if (!decode_segment(r, &staged->segments[i])) return ZCONTRACT_CORRUPT;
    for (uint32_t i = 0; i < staged->mission_count; ++i)
        decode_mission(r, &staged->missions[i]);

    if (r->underflow || r->pos != r->size) return ZCONTRACT_CORRUPT;
    return ZCONTRACT_OK;
}

enum zcontract_err zmun_load_snapshot(zmun_ops *ops, const uint8_t *buf, size_t size)
{
    struct zmun_wire_in r;
    zmun_ops staged;
    uint32_t body_len = 0;
    enum zcontract_err err;

    if (!ops || !buf) return ZCONTRACT_INVALID_ARG;
    r = (struct zmun_wire_in){buf, size, 0u, false};
    err = verify_snapshot_header(&r, buf, size, &body_len);
    if (err != ZCONTRACT_OK) return err;

    memset(&staged, 0, sizeof staged);
    staged.magic = ZMUN_OPS_MAGIC;
    err = decode_snapshot_body(&r, body_len, &staged);
    if (err != ZCONTRACT_OK) return err;
    err = validate_staged_ops(&staged);
    if (err != ZCONTRACT_OK) return ZCONTRACT_CORRUPT;

    *ops = staged;
    return ZCONTRACT_OK;
}
