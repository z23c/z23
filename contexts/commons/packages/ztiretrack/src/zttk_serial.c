/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zttk_internal.h"

void zttk_put_u32_le(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

void zttk_put_u64_le(uint8_t *dst, uint64_t v)
{
    zttk_put_u32_le(dst, (uint32_t)(v & 0xFFFFFFFFu));
    zttk_put_u32_le(dst + 4, (uint32_t)(v >> 32));
}

void zttk_put_i32_le(uint8_t *dst, int32_t v)
{
    zttk_put_u32_le(dst, (uint32_t)v);
}

void zttk_put_f32_le(uint8_t *dst, float v)
{
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    zttk_put_u32_le(dst, bits);
}

void zttk_put_f64_le(uint8_t *dst, double v)
{
    uint64_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    zttk_put_u64_le(dst, bits);
}

uint32_t zttk_get_u32_le(const uint8_t *src)
{
    return (uint32_t)src[0] | ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
}

uint64_t zttk_get_u64_le(const uint8_t *src)
{
    return (uint64_t)zttk_get_u32_le(src) |
           ((uint64_t)zttk_get_u32_le(src + 4) << 32);
}

int32_t zttk_get_i32_le(const uint8_t *src)
{
    return (int32_t)zttk_get_u32_le(src);
}

float zttk_get_f32_le(const uint8_t *src)
{
    uint32_t bits = zttk_get_u32_le(src);
    float v = 0.0f;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

double zttk_get_f64_le(const uint8_t *src)
{
    uint64_t bits = zttk_get_u64_le(src);
    double v = 0.0;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

void zttk_digest_u32(struct zcontract_digest *d, uint32_t v)
{
    uint8_t b[4];
    zttk_put_u32_le(b, v);
    (void)zcontract_digest_update(d, b, sizeof(b));
}

void zttk_digest_i64(struct zcontract_digest *d, int64_t v)
{
    uint8_t b[8];
    zttk_put_u64_le(b, (uint64_t)v);
    (void)zcontract_digest_update(d, b, sizeof(b));
}

void zttk_digest_f64(struct zcontract_digest *d, double v)
{
    if (!isfinite(v)) {
        zttk_digest_i64(d, 0);
        return;
    }
    double scaled = v * ZTTK_QUANT_SCALE;
    const double limit = 4.0e15;
    if (scaled > limit) scaled = limit;
    if (scaled < -limit) scaled = -limit;
    int64_t q = (int64_t)llround(scaled);
    zttk_digest_i64(d, q);
}

static uint32_t zttk_count_stored_quads(const struct zttk_world *world)
{
    uint32_t total = 0;
    for (uint32_t c = 0; c < ZTTK_MAX_CELLS; ++c) {
        if (world->cells[c].occupied) {
            uint32_t cnt = world->cells[c].count;
            total += (cnt <= ZTTK_CELL_QUADS) ? cnt : ZTTK_CELL_QUADS;
        }
    }
    return total;
}

size_t zttk_serialize_size(const struct zttk_world *world)
{
    if (!zttk_world_valid(world)) return 0;
    uint32_t quads = zttk_count_stored_quads(world);
    /* Header(32) + config(48) + quads * 56 + checksum(8). */
    return (size_t)ZTTK_HEADER_BYTES + (size_t)ZTTK_CONFIG_SERIAL_BYTES +
           (size_t)quads * (size_t)ZTTK_QUAD_SERIAL_BYTES + 8u;
}

static void zttk_encode_quad(const struct zttk_track_quad *q, uint8_t *dst)
{
    zttk_put_f32_le(dst + 0, q->cx);
    zttk_put_f32_le(dst + 4, q->cz);
    zttk_put_f32_le(dst + 8, q->heading_rad);
    zttk_put_f32_le(dst + 12, q->length_m);
    zttk_put_f32_le(dst + 16, q->width_m);
    zttk_put_f32_le(dst + 20, q->depth_m);
    zttk_put_f32_le(dst + 24, q->compaction);
    zttk_put_f32_le(dst + 28, q->timestamp_s);
    zttk_put_f32_le(dst + 32, q->u_start);
    zttk_put_f32_le(dst + 36, q->u_end);
    dst[40] = q->axle_index;
    dst[41] = q->tread;
    dst[42] = q->side_flags;
    dst[43] = 0;
    memset(dst + 44, 0, 12);
}

static void zttk_decode_quad(const uint8_t *src, struct zttk_track_quad *q)
{
    memset(q, 0, sizeof(*q));
    q->cx = zttk_get_f32_le(src + 0);
    q->cz = zttk_get_f32_le(src + 4);
    q->heading_rad = zttk_get_f32_le(src + 8);
    q->length_m = zttk_get_f32_le(src + 12);
    q->width_m = zttk_get_f32_le(src + 16);
    q->depth_m = zttk_get_f32_le(src + 20);
    q->compaction = zttk_get_f32_le(src + 24);
    q->timestamp_s = zttk_get_f32_le(src + 28);
    q->u_start = zttk_get_f32_le(src + 32);
    q->u_end = zttk_get_f32_le(src + 36);
    q->axle_index = src[40];
    q->tread = src[41];
    q->side_flags = src[42];
    q->reserved = 0;
}

enum zcontract_err zttk_serialize(const struct zttk_world *world,
                                  uint8_t *buf, size_t cap,
                                  size_t *out_written)
{
    if (!zttk_world_valid(world) || !buf || !out_written) {
        return ZCONTRACT_INVALID_ARG;
    }
    size_t need = zttk_serialize_size(world);
    if (cap < need) return ZCONTRACT_CAPACITY;

    uint32_t quad_count = zttk_count_stored_quads(world);
    memset(buf, 0, need);
    zttk_put_u32_le(buf + 0, ZTTK_SERIAL_MAGIC);
    zttk_put_u32_le(buf + 4, ZTTK_SERIAL_VERSION);
    zttk_put_u32_le(buf + 8, quad_count);
    zttk_put_u32_le(buf + 12, world->active_cells);
    zttk_put_u64_le(buf + 16, world->total_quads_recorded);
    zttk_put_f64_le(buf + 24, world->last_timestamp_s);

    uint8_t *p = buf + ZTTK_HEADER_BYTES;
    zttk_put_f64_le(p + 0, world->cfg.cell_size_m);
    zttk_put_f64_le(p + 8, world->cfg.max_rut_depth_m);
    zttk_put_f64_le(p + 16, world->cfg.base_snow_crr);
    zttk_put_f64_le(p + 24, world->cfg.rut_crr_per_m);
    zttk_put_f64_le(p + 32, world->cfg.dual_spacing_m);
    zttk_put_f64_le(p + 40, world->cfg.tandem_spacing_m);
    p += ZTTK_CONFIG_SERIAL_BYTES;

    for (uint32_t c = 0; c < ZTTK_MAX_CELLS; ++c) {
        if (!world->cells[c].occupied) continue;
        for (uint32_t i = 0; i < world->cells[c].count; ++i) {
            zttk_encode_quad(&world->cells[c].quads[i], p);
            p += ZTTK_QUAD_SERIAL_BYTES;
        }
    }

    struct zcontract_digest dig;
    zcontract_digest_init(&dig);
    (void)zcontract_digest_update(&dig, buf, need - 8u);
    zttk_put_u64_le(buf + (need - 8u), zcontract_digest_finish(&dig));
    *out_written = need;
    return ZCONTRACT_OK;
}

static bool zttk_verify_serial_header(const uint8_t *buf, size_t size, uint32_t *out_quads)
{
    size_t min_size = (size_t)ZTTK_HEADER_BYTES + (size_t)ZTTK_CONFIG_SERIAL_BYTES + 8u;
    if (size < min_size) return false;
    if (zttk_get_u32_le(buf + 0) != ZTTK_SERIAL_MAGIC ||
        zttk_get_u32_le(buf + 4) != ZTTK_SERIAL_VERSION) {
        return false;
    }
    uint32_t quad_count = zttk_get_u32_le(buf + 8);
    if (quad_count > (uint32_t)(ZTTK_MAX_CELLS * ZTTK_CELL_QUADS)) return false;
    size_t expected = min_size + (size_t)quad_count * (size_t)ZTTK_QUAD_SERIAL_BYTES;
    if (size != expected) return false;

    struct zcontract_digest dig;
    zcontract_digest_init(&dig);
    (void)zcontract_digest_update(&dig, buf, size - 8u);
    if (zcontract_digest_finish(&dig) != zttk_get_u64_le(buf + size - 8u)) return false;
    *out_quads = quad_count;
    return true;
}

enum zcontract_err zttk_deserialize(const uint8_t *buf, size_t size,
                                    struct zttk_world *out_world)
{
    if (!buf || !out_world) return ZCONTRACT_INVALID_ARG;
    uint32_t quad_count = 0;
    if (!zttk_verify_serial_header(buf, size, &quad_count)) {
        return ZCONTRACT_CORRUPT;
    }

    uint64_t total_recorded = zttk_get_u64_le(buf + 16);
    double last_ts = zttk_get_f64_le(buf + 24);
    if (total_recorded < (uint64_t)quad_count || !isfinite(last_ts) || last_ts < 0.0) {
        return ZCONTRACT_CORRUPT;
    }

    struct zttk_config cfg;
    const uint8_t *p = buf + ZTTK_HEADER_BYTES;
    cfg.cell_size_m = zttk_get_f64_le(p + 0);
    cfg.max_rut_depth_m = zttk_get_f64_le(p + 8);
    cfg.base_snow_crr = zttk_get_f64_le(p + 16);
    cfg.rut_crr_per_m = zttk_get_f64_le(p + 24);
    cfg.dual_spacing_m = zttk_get_f64_le(p + 32);
    cfg.tandem_spacing_m = zttk_get_f64_le(p + 40);
    p += ZTTK_CONFIG_SERIAL_BYTES;

    struct zttk_world staged;
    enum zcontract_err err = zttk_init(&staged, &cfg);
    if (err != ZCONTRACT_OK) return ZCONTRACT_CORRUPT;

    for (uint32_t i = 0; i < quad_count; ++i) {
        struct zttk_track_quad q;
        zttk_decode_quad(p, &q);
        p += ZTTK_QUAD_SERIAL_BYTES;
        if (zttk_record_quad(&staged, &q) != ZCONTRACT_OK) return ZCONTRACT_CORRUPT;
    }
    staged.total_quads_recorded = total_recorded;
    staged.last_timestamp_s = last_ts;
    *out_world = staged;
    return ZCONTRACT_OK;
}

static void zttk_digest_quad(struct zcontract_digest *d, const struct zttk_track_quad *q)
{
    zttk_digest_f64(d, (double)q->cx);
    zttk_digest_f64(d, (double)q->cz);
    zttk_digest_f64(d, (double)q->heading_rad);
    zttk_digest_f64(d, (double)q->length_m);
    zttk_digest_f64(d, (double)q->width_m);
    zttk_digest_f64(d, (double)q->depth_m);
    zttk_digest_f64(d, (double)q->compaction);
    zttk_digest_f64(d, (double)q->timestamp_s);
    zttk_digest_u32(d, (uint32_t)q->axle_index);
    zttk_digest_u32(d, (uint32_t)q->tread);
    zttk_digest_u32(d, (uint32_t)q->side_flags);
}

enum zcontract_err zttk_world_digest(const struct zttk_world *world,
                                     uint64_t *out_digest)
{
    if (!zttk_world_valid(world) || !out_digest) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zttk_digest_f64(&d, world->cfg.cell_size_m);
    zttk_digest_f64(&d, world->cfg.max_rut_depth_m);
    zttk_digest_f64(&d, world->cfg.base_snow_crr);
    zttk_digest_f64(&d, world->cfg.rut_crr_per_m);
    zttk_digest_u32(&d, world->active_cells);
    zttk_digest_i64(&d, (int64_t)world->total_quads_recorded);
    for (uint32_t c = 0; c < ZTTK_MAX_CELLS; ++c) {
        if (!world->cells[c].occupied) continue;
        zttk_digest_u32(&d, (uint32_t)world->cells[c].cell_x);
        zttk_digest_u32(&d, (uint32_t)world->cells[c].cell_z);
        zttk_digest_u32(&d, world->cells[c].count);
        for (uint32_t i = 0; i < world->cells[c].count; ++i) {
            zttk_digest_quad(&d, &world->cells[c].quads[i]);
        }
    }
    *out_digest = zcontract_digest_finish(&d);
    return ZCONTRACT_OK;
}
