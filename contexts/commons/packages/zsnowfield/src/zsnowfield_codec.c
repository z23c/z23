/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zsnowfield_internal.h"

#include <math.h>
#include <string.h>

enum {
    ZSNF_CODEC_MAGIC = 0x464E535Au, /* "ZSNF" little-endian */
    ZSNF_CODEC_VER = 1u,
    ZSNF_HDR_BYTES = 88u,
    ZSNF_OP_DELTA = 0x80u,
    ZSNF_OP_FULL = 0x81u
};

struct zsnf_qcell {
    uint32_t depth_q;  /* 0.01 mm units */
    uint16_t dens_q;   /* 0.1 kg/m^3 units */
    uint16_t comp_q;   /* 0..65535 */
    int16_t temp_q;    /* 0.01 C units */
    uint8_t liq_q;     /* 0..255 */
    uint8_t flags;
};

struct zsnf_wire_buf {
    uint8_t *wbuf;
    const uint8_t *rbuf;
    size_t cap;
    size_t pos;
};

static bool put_u8(struct zsnf_wire_buf *c, uint8_t v)
{
    if (c->pos >= c->cap) return false;
    c->wbuf[c->pos++] = v;
    return true;
}

static bool put_u16(struct zsnf_wire_buf *c, uint16_t v)
{
    return put_u8(c, (uint8_t)(v & 0xFFu))
        && put_u8(c, (uint8_t)((v >> 8) & 0xFFu));
}

static bool put_u32(struct zsnf_wire_buf *c, uint32_t v)
{
    return put_u16(c, (uint16_t)(v & 0xFFFFu))
        && put_u16(c, (uint16_t)((v >> 16) & 0xFFFFu));
}

static bool put_f64(struct zsnf_wire_buf *c, double v)
{
    uint64_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    return put_u32(c, (uint32_t)(bits & 0xFFFFFFFFu))
        && put_u32(c, (uint32_t)((bits >> 32) & 0xFFFFFFFFu));
}

static bool get_u8(struct zsnf_wire_buf *c, uint8_t *out)
{
    if (c->pos >= c->cap) return false;
    *out = c->rbuf[c->pos++];
    return true;
}

static bool get_u16(struct zsnf_wire_buf *c, uint16_t *out)
{
    uint8_t lo = 0, hi = 0;
    if (!get_u8(c, &lo) || !get_u8(c, &hi)) return false;
    *out = (uint16_t)((uint16_t)lo | ((uint16_t)hi << 8));
    return true;
}

static bool get_u32(struct zsnf_wire_buf *c, uint32_t *out)
{
    uint16_t lo = 0, hi = 0;
    if (!get_u16(c, &lo) || !get_u16(c, &hi)) return false;
    *out = (uint32_t)lo | ((uint32_t)hi << 16);
    return true;
}

static bool get_f64(struct zsnf_wire_buf *c, double *out)
{
    uint32_t lo = 0, hi = 0;
    if (!get_u32(c, &lo) || !get_u32(c, &hi)) return false;
    uint64_t bits = (uint64_t)lo | ((uint64_t)hi << 32);
    memcpy(out, &bits, sizeof(*out));
    return true;
}

static struct zsnf_qcell quantize_cell(const struct zsnf_cell *c)
{
    double d = zsnf_clamp(c->depth_m * 1.0e5, 0.0, 2.0e6);
    double r = zsnf_clamp(c->density_kg_m3 * 10.0, 0.0, 7500.0);
    double k = zsnf_clamp(c->compaction * 65535.0, 0.0, 65535.0);
    double t = zsnf_clamp(c->temp_c * 100.0, -8000.0, 0.0);
    double w = zsnf_clamp(c->liquid_water * 255.0, 0.0, 255.0);
    return (struct zsnf_qcell){
        .depth_q = (uint32_t)llround(d),
        .dens_q = (uint16_t)llround(r),
        .comp_q = (uint16_t)llround(k),
        .temp_q = (int16_t)llround(t),
        .liq_q = (uint8_t)llround(w),
        .flags = c->flags
    };
}

static void dequantize_cell(struct zsnf_qcell q, struct zsnf_cell *out)
{
    double depth = (double)q.depth_q * 1.0e-5;
    double dens = (double)q.dens_q * 0.1;
    double comp = (double)q.comp_q / 65535.0;
    double temp = (double)q.temp_q * 0.01;
    double liq = (double)q.liq_q / 255.0;
    if (depth <= 0.0 || dens < 80.0) {
        *out = (struct zsnf_cell){ .flags = q.flags };
        return;
    }
    *out = (struct zsnf_cell){
        .depth_m = depth,
        .density_kg_m3 = zsnf_clamp(dens, 80.0, 750.0),
        .compaction = zsnf_clamp(comp, 0.0, 1.0),
        .temp_c = zsnf_clamp(temp, -80.0, 0.0),
        .liquid_water = zsnf_clamp(liq, 0.0, 1.0),
        .albedo = zsnf_clamp(0.85 - 0.30 * comp, 0.55, 0.85),
        .flags = q.flags
    };
}

static bool qcell_equal(struct zsnf_qcell a, struct zsnf_qcell b)
{
    return a.depth_q == b.depth_q && a.dens_q == b.dens_q
        && a.comp_q == b.comp_q && a.temp_q == b.temp_q
        && a.liq_q == b.liq_q && a.flags == b.flags;
}

static bool can_delta(struct zsnf_qcell prev, struct zsnf_qcell cur)
{
    if (cur.comp_q != prev.comp_q || cur.temp_q != prev.temp_q
        || cur.liq_q != prev.liq_q)
        return false;
    int64_t dd = (int64_t)cur.depth_q - (int64_t)prev.depth_q;
    int32_t dr = (int32_t)cur.dens_q - (int32_t)prev.dens_q;
    return dd >= -32768 && dd <= 32767 && dr >= -128 && dr <= 127;
}

static bool write_header(struct zsnf_wire_buf *c, const struct zsnf_field *f)
{
    bool ok = put_u32(c, ZSNF_CODEC_MAGIC)
           && put_u16(c, ZSNF_CODEC_VER)
           && put_u16(c, 0u)
           && put_u32(c, f->cfg.width)
           && put_u32(c, f->cfg.height)
           && put_f64(c, f->cfg.cell_size_m)
           && put_f64(c, f->cfg.origin_x_m)
           && put_f64(c, f->cfg.origin_y_m)
           && put_f64(c, f->cfg.exposed_threshold_m)
           && put_f64(c, f->ledger.initial_mass_kg)
           && put_f64(c, f->ledger.current_mass_kg)
           && put_f64(c, f->ledger.added_snowfall_kg)
           && put_f64(c, f->ledger.melted_runoff_kg)
           && put_f64(c, f->ledger.exported_mass_kg);
    return ok;
}

static bool write_full_qcell(struct zsnf_wire_buf *c, struct zsnf_qcell q)
{
    return put_u8(c, ZSNF_OP_FULL)
        && put_u32(c, q.depth_q)
        && put_u16(c, q.dens_q)
        && put_u16(c, q.comp_q)
        && put_u16(c, (uint16_t)q.temp_q)
        && put_u8(c, q.liq_q)
        && put_u8(c, q.flags);
}

static bool write_delta_qcell(struct zsnf_wire_buf *c,
                              struct zsnf_qcell prev,
                              struct zsnf_qcell q)
{
    int16_t dd = (int16_t)((int64_t)q.depth_q - (int64_t)prev.depth_q);
    int8_t dr = (int8_t)((int32_t)q.dens_q - (int32_t)prev.dens_q);
    return put_u8(c, ZSNF_OP_DELTA)
        && put_u16(c, (uint16_t)dd)
        && put_u8(c, (uint8_t)dr)
        && put_u8(c, q.flags);
}

static uint8_t count_repeat_run(const struct zsnf_cell *cells,
                                size_t i, size_t count,
                                struct zsnf_qcell prev)
{
    uint8_t run = 0;
    while (i + 1u + run < count && run < 127u) {
        if (!qcell_equal(prev, quantize_cell(&cells[i + 1u + run]))) break;
        run++;
    }
    return run;
}

enum zcontract_err zsnf_serialize(const struct zsnf_field *field,
                                  uint8_t *out_buf,
                                  size_t out_capacity,
                                  size_t *out_written)
{
    if (!zsnf_field_valid(field) || !out_buf || !out_written)
        return ZCONTRACT_INVALID_ARG;
    if (out_capacity < ZSNF_HDR_BYTES) return ZCONTRACT_CAPACITY;

    struct zsnf_wire_buf cur = { .wbuf = out_buf, .cap = out_capacity, .pos = 0 };
    if (!write_header(&cur, field)) return ZCONTRACT_CAPACITY;

    size_t count = (size_t)field->cfg.width * (size_t)field->cfg.height;
    struct zsnf_qcell prev = {0};
    bool has_prev = false;
    size_t i = 0;

    while (i < count) {
        struct zsnf_qcell q = quantize_cell(&field->cells[i]);
        if (has_prev && qcell_equal(prev, q)) {
            uint8_t run = count_repeat_run(field->cells, i, count, prev);
            if (!put_u8(&cur, run)) return ZCONTRACT_CAPACITY;
            i += (size_t)run + 1u;
            continue;
        }
        bool ok = (has_prev && can_delta(prev, q))
                ? write_delta_qcell(&cur, prev, q)
                : write_full_qcell(&cur, q);
        if (!ok) return ZCONTRACT_CAPACITY;
        prev = q;
        has_prev = true;
        i++;
    }

    *out_written = cur.pos;
    return ZCONTRACT_OK;
}

static bool read_header_cfg(struct zsnf_wire_buf *c, struct zsnf_config *cfg)
{
    uint32_t magic = 0;
    uint16_t ver = 0, reserved = 0;
    if (!get_u32(c, &magic) || !get_u16(c, &ver) || !get_u16(c, &reserved))
        return false;
    if (magic != ZSNF_CODEC_MAGIC || ver != ZSNF_CODEC_VER || reserved != 0u)
        return false;
    *cfg = zsnf_default_config(1, 1, 1.0);
    if (!get_u32(c, &cfg->width) || !get_u32(c, &cfg->height)) return false;
    if (!get_f64(c, &cfg->cell_size_m) || !get_f64(c, &cfg->origin_x_m)) return false;
    if (!get_f64(c, &cfg->origin_y_m) || !get_f64(c, &cfg->exposed_threshold_m))
        return false;
    return zsnf_validate_config(cfg) == ZCONTRACT_OK;
}

static bool get_nonneg_f64(struct zsnf_wire_buf *c, double *out)
{
    return get_f64(c, out) && isfinite(*out) && *out >= 0.0;
}

static bool read_header_ledger(struct zsnf_wire_buf *c, struct zsnf_ledger *ledger)
{
    return get_nonneg_f64(c, &ledger->initial_mass_kg)
        && get_nonneg_f64(c, &ledger->current_mass_kg)
        && get_nonneg_f64(c, &ledger->added_snowfall_kg)
        && get_nonneg_f64(c, &ledger->melted_runoff_kg)
        && get_nonneg_f64(c, &ledger->exported_mass_kg);
}

static bool read_header(struct zsnf_wire_buf *c,
                        struct zsnf_config *cfg,
                        struct zsnf_ledger *ledger)
{
    return read_header_cfg(c, cfg) && read_header_ledger(c, ledger);
}

static bool qcell_in_bounds(const struct zsnf_qcell *q)
{
    return q->depth_q <= 2000000u && q->dens_q <= 7500u
        && q->temp_q <= 0 && q->temp_q >= -8000;
}

static bool read_full_qcell(struct zsnf_wire_buf *c, struct zsnf_qcell *out)
{
    uint16_t temp_u = 0;
    if (!get_u32(c, &out->depth_q) || !get_u16(c, &out->dens_q)
        || !get_u16(c, &out->comp_q) || !get_u16(c, &temp_u)
        || !get_u8(c, &out->liq_q) || !get_u8(c, &out->flags))
        return false;
    out->temp_q = (int16_t)temp_u;
    return qcell_in_bounds(out);
}

static bool decode_delta_op(struct zsnf_wire_buf *cur, struct zsnf_qcell *prev)
{
    uint16_t ddu = 0;
    uint8_t dru = 0, fl = 0;
    if (!get_u16(cur, &ddu) || !get_u8(cur, &dru) || !get_u8(cur, &fl))
        return false;
    int64_t nd = (int64_t)prev->depth_q + (int64_t)(int16_t)ddu;
    int64_t nr = (int64_t)prev->dens_q + (int64_t)(int8_t)dru;
    if (nd < 0 || nd > 2000000 || nr < 0 || nr > 7500) return false;
    if (prev->temp_q > 0 || prev->temp_q < -8000) return false;
    prev->depth_q = (uint32_t)nd;
    prev->dens_q = (uint16_t)nr;
    prev->flags = fl;
    return true;
}

static bool decode_one_op(struct zsnf_wire_buf *cur,
                          struct zsnf_cell *cells,
                          size_t count,
                          size_t *idx,
                          struct zsnf_qcell *prev,
                          bool *has_prev)
{
    uint8_t op = 0;
    if (!get_u8(cur, &op)) return false;
    if ((op & 0x80u) == 0u) {
        size_t run = (size_t)op + 1u;
        if (!*has_prev || *idx + run > count) return false;
        for (size_t k = 0; k < run; ++k) dequantize_cell(*prev, &cells[(*idx)++]);
        return true;
    }
    if (op == ZSNF_OP_DELTA) {
        if (!*has_prev || !decode_delta_op(cur, prev)) return false;
        dequantize_cell(*prev, &cells[(*idx)++]);
        return true;
    }
    if (op == ZSNF_OP_FULL) {
        if (!read_full_qcell(cur, prev)) return false;
        *has_prev = true;
        dequantize_cell(*prev, &cells[(*idx)++]);
        return true;
    }
    return false;
}

enum zcontract_err zsnf_deserialize(const uint8_t *bytes,
                                    size_t byte_size,
                                    struct zsnf_cell *cells,
                                    size_t cell_capacity,
                                    struct zsnf_field *out_field)
{
    if (!bytes || !cells || !out_field) return ZCONTRACT_INVALID_ARG;
    if (byte_size < ZSNF_HDR_BYTES) return ZCONTRACT_CORRUPT;

    struct zsnf_wire_buf cur = { .rbuf = bytes, .cap = byte_size, .pos = 0 };
    struct zsnf_config cfg = {0};
    struct zsnf_ledger ledger = {0};
    if (!read_header(&cur, &cfg, &ledger)) return ZCONTRACT_CORRUPT;

    size_t count = (size_t)cfg.width * (size_t)cfg.height;
    if (cell_capacity < count) return ZCONTRACT_CAPACITY;

    struct zsnf_qcell prev = {0};
    bool has_prev = false;
    size_t idx = 0;
    while (idx < count) {
        if (!decode_one_op(&cur, cells, count, &idx, &prev, &has_prev))
            return ZCONTRACT_CORRUPT;
    }
    if (cur.pos != byte_size) return ZCONTRACT_CORRUPT;

    *out_field = (struct zsnf_field){
        .cfg = cfg,
        .cells = cells,
        .cell_capacity = cell_capacity,
        .ledger = ledger
    };
    return zsnf_recompute_mass(out_field);
}
