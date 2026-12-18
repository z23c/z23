/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zttk_internal.h"

static double zttk_clamp(double v, double lo, double hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static bool zttk_finite_range(double v, double lo, double hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

bool zttk_cfg_valid(const struct zttk_config *cfg)
{
    if (!cfg) return false;
    if (!zttk_finite_range(cfg->cell_size_m, 1.0, 256.0)) return false;
    if (!zttk_finite_range(cfg->max_rut_depth_m, 0.02, 2.0)) return false;
    if (!zttk_finite_range(cfg->base_snow_crr, 0.005, 0.5)) return false;
    if (!zttk_finite_range(cfg->rut_crr_per_m, 0.0, 2.0)) return false;
    if (!zttk_finite_range(cfg->dual_spacing_m, 0.05, 1.5)) return false;
    if (!zttk_finite_range(cfg->tandem_spacing_m, 0.5, 4.0)) return false;
    return true;
}

bool zttk_coord_valid(double coord)
{
    return isfinite(coord) && fabs(coord) <= ZTTK_MAX_COORD_M;
}

bool zttk_world_valid(const struct zttk_world *world)
{
    if (!world || !zttk_cfg_valid(&world->cfg)) return false;
    if (!isfinite(world->last_timestamp_s) || world->last_timestamp_s < 0.0) return false;
    for (uint32_t i = 0; i < ZTTK_MAX_CELLS; ++i) {
        const struct zttk_cell *c = &world->cells[i];
        if (c->count > ZTTK_CELL_QUADS || c->write_head >= ZTTK_CELL_QUADS) {
            return false;
        }
    }
    return true;
}

bool zttk_quad_valid(const struct zttk_track_quad *q)
{
    if (!q) return false;
    bool pos_ok = zttk_coord_valid((double)q->cx) && zttk_coord_valid((double)q->cz) &&
                  isfinite(q->heading_rad);
    bool uv_ok = isfinite(q->u_start) && isfinite(q->u_end);
    if (!pos_ok || !uv_ok) return false;
    if (!zttk_finite_range((double)q->length_m, 1e-4, 32.0)) return false;
    if (!zttk_finite_range((double)q->width_m, 0.02, 4.0)) return false;
    if (!zttk_finite_range((double)q->depth_m, 0.0, 2.0)) return false;
    if (!zttk_finite_range((double)q->compaction, 0.0, 1.0)) return false;
    if (!isfinite(q->timestamp_s) || q->timestamp_s < 0.0f) return false;
    return q->axle_index < ZTTK_MAX_AXLES && q->tread < ZTTK_TREAD_COUNT;
}

int32_t zttk_coord_to_cell(double coord, double cell_size_m)
{
    double safe_coord = zttk_clamp(coord, -ZTTK_MAX_COORD_M, ZTTK_MAX_COORD_M);
    double safe_size = (isfinite(cell_size_m) && cell_size_m >= 1.0) ? cell_size_m : 1.0;
    return (int32_t)floor(safe_coord / safe_size);
}

int32_t zttk_find_cell(const struct zttk_world *world, int32_t cx, int32_t cz)
{
    for (uint32_t i = 0; i < ZTTK_MAX_CELLS; ++i) {
        if (world->cells[i].occupied &&
            world->cells[i].cell_x == cx &&
            world->cells[i].cell_z == cz) {
            return (int32_t)i;
        }
    }
    return -1;
}

static struct zttk_cell *zttk_acquire_cell(struct zttk_world *world, int32_t cx, int32_t cz)
{
    int32_t idx = zttk_find_cell(world, cx, cz);
    if (idx >= 0) return &world->cells[idx];
    for (uint32_t i = 0; i < ZTTK_MAX_CELLS; ++i) {
        if (!world->cells[i].occupied) {
            struct zttk_cell *c = &world->cells[i];
            memset(c, 0, sizeof(*c));
            c->occupied = 1;
            c->cell_x = cx;
            c->cell_z = cz;
            world->active_cells++;
            return c;
        }
    }
    uint32_t evict = world->cell_evict_cursor % ZTTK_MAX_CELLS;
    world->cell_evict_cursor = (evict + 1u) % ZTTK_MAX_CELLS;
    struct zttk_cell *c = &world->cells[evict];
    memset(c, 0, sizeof(*c));
    c->occupied = 1;
    c->cell_x = cx;
    c->cell_z = cz;
    return c;
}

enum zcontract_err zttk_default_config(struct zttk_config *out)
{
    if (!out) return ZCONTRACT_INVALID_ARG;
    out->cell_size_m = 16.0;
    out->max_rut_depth_m = 0.45;
    out->base_snow_crr = 0.045;
    out->rut_crr_per_m = 0.35;
    out->dual_spacing_m = 0.36;
    out->tandem_spacing_m = 1.40;
    return ZCONTRACT_OK;
}

enum zcontract_err zttk_init(struct zttk_world *world, const struct zttk_config *cfg)
{
    if (!world || !zttk_cfg_valid(cfg)) return ZCONTRACT_INVALID_ARG;
    memset(world, 0, sizeof(*world));
    world->cfg = *cfg;
    return ZCONTRACT_OK;
}

enum zcontract_err zttk_record_quad(struct zttk_world *world,
                                    const struct zttk_track_quad *quad)
{
    if (!zttk_world_valid(world) || !zttk_quad_valid(quad)) {
        return ZCONTRACT_INVALID_ARG;
    }
    int32_t cx = zttk_coord_to_cell((double)quad->cx, world->cfg.cell_size_m);
    int32_t cz = zttk_coord_to_cell((double)quad->cz, world->cfg.cell_size_m);
    struct zttk_cell *cell = zttk_acquire_cell(world, cx, cz);
    struct zttk_track_quad clamped = *quad;
    if ((double)clamped.depth_m > world->cfg.max_rut_depth_m) {
        clamped.depth_m = (float)world->cfg.max_rut_depth_m;
    }
    cell->quads[cell->write_head] = clamped;
    cell->write_head = (cell->write_head + 1u) % ZTTK_CELL_QUADS;
    if (cell->count < ZTTK_CELL_QUADS) cell->count++;
    world->total_quads_recorded++;
    if ((double)clamped.timestamp_s > world->last_timestamp_s) {
        world->last_timestamp_s = (double)clamped.timestamp_s;
    }
    return ZCONTRACT_OK;
}

static bool zttk_stamp_valid(const struct zttk_axle_stamp *s)
{
    if (!s) return false;
    if (!zttk_coord_valid(s->x) || !zttk_coord_valid(s->z) || !isfinite(s->heading_rad)) return false;
    if (!zttk_finite_range(s->speed_mps, 0.0, 80.0)) return false;
    if (!zttk_finite_range(s->track_width_m, 0.08, 1.2)) return false;
    if (!zttk_finite_range(s->axle_half_span_m, 0.3, 2.5)) return false;
    if (!zttk_finite_range(s->snow_depth_m, 0.0, 2.0)) return false;
    if (!zttk_finite_range(s->normal_load_n, 0.0, 400000.0)) return false;
    if (!isfinite(s->timestamp_s) || s->timestamp_s < 0.0) return false;
    if (s->axle_index >= ZTTK_MAX_AXLES) return false;
    if (s->wheel_config >= ZTTK_WHEEL_CONFIG_COUNT) return false;
    if (s->tread >= ZTTK_TREAD_COUNT) return false;
    return true;
}

static double zttk_tread_compaction_gain(enum zttk_tread_pattern tread)
{
    static const double k_gain[ZTTK_TREAD_COUNT] = { 0.88, 1.05, 0.96, 1.18 };
    return k_gain[tread];
}

static void zttk_compute_sinkage(const struct zttk_world *world,
                                 const struct zttk_axle_stamp *s,
                                 double wheel_count,
                                 double *out_depth,
                                 double *out_compaction)
{
    double load_per_wheel = s->normal_load_n / wheel_count;
    double contact_area = s->track_width_m * 0.32;
    double pressure_kpa = (load_per_wheel / contact_area) * 0.001;
    double tread_gain = zttk_tread_compaction_gain(s->tread);
    double compact = zttk_clamp((pressure_kpa / 260.0) * tread_gain, 0.05, 0.96);
    double sink = s->snow_depth_m * (0.28 + 0.62 * compact);
    *out_depth = zttk_clamp(sink, 0.0, world->cfg.max_rut_depth_m);
    *out_compaction = compact;
}

struct zttk_axle_geom {
    double seg_len;
    double depth;
    double compaction;
    float u0;
    float u1;
};

static bool zttk_build_pair(const struct zttk_axle_stamp *s,
                            const struct zttk_axle_geom *g,
                            double fore_offset,
                            double lat_offset,
                            uint8_t base_flag,
                            struct zttk_track_quad *out_quads,
                            uint32_t *count)
{
    double fwd_x = sin(s->heading_rad);
    double fwd_z = -cos(s->heading_rad);
    double right_x = cos(s->heading_rad);
    double right_z = sin(s->heading_rad);
    for (int side = -1; side <= 1; side += 2) {
        struct zttk_track_quad q;
        memset(&q, 0, sizeof(q));
        double lat = (double)side * lat_offset;
        q.cx = (float)(s->x + fwd_x * fore_offset + right_x * lat);
        q.cz = (float)(s->z + fwd_z * fore_offset + right_z * lat);
        q.heading_rad = (float)s->heading_rad;
        q.length_m = (float)g->seg_len;
        q.width_m = (float)s->track_width_m;
        q.depth_m = (float)g->depth;
        q.compaction = (float)g->compaction;
        q.timestamp_s = (float)s->timestamp_s;
        q.u_start = g->u0;
        q.u_end = g->u1;
        q.axle_index = s->axle_index;
        q.tread = (uint8_t)s->tread;
        q.side_flags = (uint8_t)(base_flag | (side > 0 ? 1u : 0u));
        if (!zttk_quad_valid(&q)) return false;
        out_quads[*count] = q;
        (*count)++;
    }
    return true;
}

static bool zttk_preview_step_length(const struct zttk_world *world,
                                     const struct zttk_axle_stamp *s,
                                     double *out_len,
                                     float *out_u0, float *out_u1)
{
    uint8_t ax = s->axle_index;
    double len = 0.55;
    if (world->has_prev[ax]) {
        if (!zttk_coord_valid(world->prev_x[ax]) ||
            !zttk_coord_valid(world->prev_z[ax]) ||
            !isfinite(world->prev_u[ax])) {
            return false;
        }
        double dx = s->x - world->prev_x[ax];
        double dz = s->z - world->prev_z[ax];
        double dist = hypot(dx, dz);
        len = zttk_clamp(dist, 0.25, 4.0);
    }
    float u0 = world->has_prev[ax] ? world->prev_u[ax] : 0.0f;
    float u1 = u0 + (float)len;
    if (!isfinite(u0) || !isfinite(u1)) return false;
    *out_len = len;
    *out_u0 = u0;
    *out_u1 = u1;
    return true;
}

static bool zttk_stage_axle_quads(const struct zttk_world *world,
                                  const struct zttk_axle_stamp *stamp,
                                  const struct zttk_axle_geom *geom,
                                  struct zttk_track_quad quads[8],
                                  uint32_t *out_count)
{
    uint32_t count = 0;
    double half_dual = 0.5 * world->cfg.dual_spacing_m;
    double half_tandem = 0.5 * world->cfg.tandem_spacing_m;
    int rows = (stamp->wheel_config == ZTTK_WHEEL_TANDEM_DUAL) ? 2 : 1;
    bool dual = (stamp->wheel_config != ZTTK_WHEEL_SINGLE);

    for (int r = 0; r < rows; ++r) {
        double fore = (rows == 2) ? ((r == 0) ? half_tandem : -half_tandem) : 0.0;
        if (!dual) {
            if (!zttk_build_pair(stamp, geom, fore, stamp->axle_half_span_m,
                                 0u, quads, &count)) {
                return false;
            }
        } else {
            if (!zttk_build_pair(stamp, geom, fore, stamp->axle_half_span_m - half_dual,
                                 2u, quads, &count)) {
                return false;
            }
            if (!zttk_build_pair(stamp, geom, fore, stamp->axle_half_span_m + half_dual,
                                 4u, quads, &count)) {
                return false;
            }
        }
    }
    *out_count = count;
    return true;
}

enum zcontract_err zttk_record_axle(struct zttk_world *world,
                                    const struct zttk_axle_stamp *stamp,
                                    uint32_t *out_quads_added)
{
    if (!zttk_world_valid(world) || !zttk_stamp_valid(stamp)) {
        return ZCONTRACT_INVALID_ARG;
    }
    double wheels = 2.0;
    if (stamp->wheel_config == ZTTK_WHEEL_DUAL) wheels = 4.0;
    if (stamp->wheel_config == ZTTK_WHEEL_TANDEM_DUAL) wheels = 8.0;

    struct zttk_axle_geom geom;
    memset(&geom, 0, sizeof(geom));
    if (!zttk_preview_step_length(world, stamp, &geom.seg_len, &geom.u0, &geom.u1)) {
        return ZCONTRACT_INVALID_ARG;
    }
    zttk_compute_sinkage(world, stamp, wheels, &geom.depth, &geom.compaction);

    struct zttk_track_quad staged[8];
    uint32_t count = 0;
    if (!zttk_stage_axle_quads(world, stamp, &geom, staged, &count)) {
        return ZCONTRACT_INVALID_ARG;
    }
    for (uint32_t i = 0; i < count; ++i) {
        enum zcontract_err err = zttk_record_quad(world, &staged[i]);
        if (err != ZCONTRACT_OK) return err;
    }
    uint8_t ax = stamp->axle_index;
    world->prev_x[ax] = stamp->x;
    world->prev_z[ax] = stamp->z;
    world->prev_u[ax] = geom.u1;
    world->has_prev[ax] = 1;
    if (out_quads_added) *out_quads_added = count;
    return ZCONTRACT_OK;
}

const char *zttk_tread_name(enum zttk_tread_pattern tread)
{
    static const char *const k_names[ZTTK_TREAD_COUNT] = {
        "rib", "lug", "winter_sipe", "chains"
    };
    if (tread >= ZTTK_TREAD_COUNT) return "unknown";
    return k_names[tread];
}
