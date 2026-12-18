/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwrd_internal.h"

double zwrd_clamp(double v, double lo, double hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

bool zwrd_finite_range(double v, double lo, double hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

bool zwrd_cell_valid(const struct zwrd_cell *c)
{
    if (!c) return false;
    if (!zwrd_finite_range(c->snow_kg_m2, 0.0, 500.0)) return false;
    if (!zwrd_finite_range(c->slush_kg_m2, 0.0, 500.0)) return false;
    if (!zwrd_finite_range(c->water_kg_m2, 0.0, 500.0)) return false;
    if (!zwrd_finite_range(c->black_ice_kg_m2, 0.0, 500.0)) return false;
    if (!zwrd_finite_range(c->salt_g_m2, 0.0, 2000.0)) return false;
    if (!zwrd_finite_range(c->surface_temp_c, -60.0, 60.0)) return false;
    if (!zwrd_finite_range(c->drainage_rate_s, 0.0, 1.0)) return false;
    return true;
}

bool zwrd_env_valid(const struct zwrd_env *e)
{
    if (!e) return false;
    if (!zwrd_finite_range(e->air_temp_c, -60.0, 50.0)) return false;
    if (!zwrd_finite_range(e->road_subbase_temp_c, -40.0, 40.0)) return false;
    if (!zwrd_finite_range(e->snowfall_rate_kg_m2_s, 0.0, 1.0)) return false;
    if (!zwrd_finite_range(e->solar_w_m2, 0.0, 1400.0)) return false;
    if (!zwrd_finite_range(e->wind_mps, 0.0, 60.0)) return false;
    if (!zwrd_finite_range(e->traffic_heat_w_m2, 0.0, 500.0)) return false;
    return true;
}

bool zwrd_grid_valid(const struct zwrd_grid *g)
{
    if (!g) return false;
    if (g->width == 0 || g->height == 0 ||
        g->width > ZWRD_MAX_GRID_W || g->height > ZWRD_MAX_GRID_H) {
        return false;
    }
    if ((uint64_t)g->width * (uint64_t)g->height > ZWRD_MAX_CELLS) return false;
    if (!isfinite(g->origin_x) || !isfinite(g->origin_z)) return false;
    if (!zwrd_finite_range(g->cell_size_m, 0.25, 100.0)) return false;
    if (!isfinite(g->sim_time_s) || g->sim_time_s < 0.0) return false;
    return true;
}

enum zcontract_err zwrd_cell_init(struct zwrd_cell *cell,
                                  double surface_temp_c,
                                  double snow_kg_m2,
                                  double drainage_rate_s)
{
    if (!cell ||
        !zwrd_finite_range(surface_temp_c, -60.0, 60.0) ||
        !zwrd_finite_range(snow_kg_m2, 0.0, 500.0) ||
        !zwrd_finite_range(drainage_rate_s, 0.0, 1.0)) {
        return ZCONTRACT_INVALID_ARG;
    }
    memset(cell, 0, sizeof(*cell));
    cell->surface_temp_c = surface_temp_c;
    cell->snow_kg_m2 = snow_kg_m2;
    cell->drainage_rate_s = drainage_rate_s;
    return ZCONTRACT_OK;
}

enum zcontract_err zwrd_grid_init(struct zwrd_grid *grid,
                                  uint32_t width, uint32_t height,
                                  double origin_x, double origin_z,
                                  double cell_size_m,
                                  double init_temp_c,
                                  double init_snow_kg_m2)
{
    if (!grid || width == 0 || height == 0 ||
        width > ZWRD_MAX_GRID_W || height > ZWRD_MAX_GRID_H ||
        !isfinite(origin_x) || !isfinite(origin_z) ||
        !zwrd_finite_range(cell_size_m, 0.25, 100.0) ||
        !zwrd_finite_range(init_temp_c, -60.0, 60.0) ||
        !zwrd_finite_range(init_snow_kg_m2, 0.0, 500.0)) {
        return ZCONTRACT_INVALID_ARG;
    }
    memset(grid, 0, sizeof(*grid));
    grid->width = width;
    grid->height = height;
    grid->origin_x = origin_x;
    grid->origin_z = origin_z;
    grid->cell_size_m = cell_size_m;
    uint32_t total = width * height;
    for (uint32_t i = 0; i < total; ++i) {
        enum zcontract_err e = zwrd_cell_init(&grid->cells[i], init_temp_c, init_snow_kg_m2, 0.004);
        if (e != ZCONTRACT_OK) return e;
    }
    return ZCONTRACT_OK;
}

static void zwrd_digest_i64(struct zcontract_digest *d, int64_t v)
{
    uint8_t b[8];
    uint64_t u = (uint64_t)v;
    for (int i = 0; i < 8; ++i) b[i] = (uint8_t)((u >> (i * 8)) & 0xFFu);
    (void)zcontract_digest_update(d, b, sizeof(b));
}

static void zwrd_digest_f64(struct zcontract_digest *d, double v)
{
    if (!isfinite(v)) {
        zwrd_digest_i64(d, 0);
        return;
    }
    double scaled = v * ZWRD_QUANT_SCALE;
    const double limit = 4.0e15;
    if (scaled > limit) scaled = limit;
    if (scaled < -limit) scaled = -limit;
    zwrd_digest_i64(d, (int64_t)llround(scaled));
}

enum zcontract_err zwrd_grid_digest(const struct zwrd_grid *grid,
                                    uint64_t *out_digest)
{
    if (!zwrd_grid_valid(grid) || !out_digest) return ZCONTRACT_INVALID_ARG;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zwrd_digest_i64(&d, (int64_t)grid->width);
    zwrd_digest_i64(&d, (int64_t)grid->height);
    zwrd_digest_f64(&d, grid->origin_x);
    zwrd_digest_f64(&d, grid->origin_z);
    zwrd_digest_f64(&d, grid->cell_size_m);
    zwrd_digest_f64(&d, grid->sim_time_s);
    uint32_t total = grid->width * grid->height;
    for (uint32_t i = 0; i < total; ++i) {
        const struct zwrd_cell *c = &grid->cells[i];
        zwrd_digest_f64(&d, c->snow_kg_m2);
        zwrd_digest_f64(&d, c->slush_kg_m2);
        zwrd_digest_f64(&d, c->water_kg_m2);
        zwrd_digest_f64(&d, c->black_ice_kg_m2);
        zwrd_digest_f64(&d, c->salt_g_m2);
        zwrd_digest_f64(&d, c->surface_temp_c);
    }
    *out_digest = zcontract_digest_finish(&d);
    return ZCONTRACT_OK;
}

const char *zwrd_surface_class_name(enum zwrd_surface_class cls)
{
    static const char *const k_names[ZWRD_SURF_COUNT] = {
        "dry_asphalt", "wet_asphalt", "slush", "packed_snow", "black_ice"
    };
    if (cls >= ZWRD_SURF_COUNT) return "unknown";
    return k_names[cls];
}
