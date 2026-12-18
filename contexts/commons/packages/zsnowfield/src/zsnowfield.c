/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zsnowfield_internal.h"

#include <math.h>
#include <string.h>

double zsnf_clamp(double v, double lo, double hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

bool zsnf_finite_in(double v, double lo, double hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

double zsnf_cell_area(const struct zsnf_field *field)
{
    return field->cfg.cell_size_m * field->cfg.cell_size_m;
}

void zsnf_refresh_cell_flags(const struct zsnf_field *field, struct zsnf_cell *cell)
{
    if ((cell->flags & ZSNF_CELL_ROAD) && cell->depth_m <= field->cfg.exposed_threshold_m) {
        cell->flags |= ZSNF_CELL_EXPOSED_ROAD;
    } else {
        cell->flags &= (uint8_t)(~ZSNF_CELL_EXPOSED_ROAD);
    }
    if (cell->depth_m > 0.25 && cell->density_kg_m3 > 420.0 && cell->temp_c < -1.0) {
        cell->flags |= ZSNF_CELL_FROZEN_BANK;
    } else if (cell->depth_m <= 0.05 || cell->temp_c >= 0.0) {
        cell->flags &= (uint8_t)(~ZSNF_CELL_FROZEN_BANK);
    }
}

struct zsnf_config zsnf_default_config(uint32_t width, uint32_t height,
                                       double cell_size_m)
{
    return (struct zsnf_config){
        .width = width,
        .height = height,
        .cell_size_m = cell_size_m,
        .origin_x_m = 0.0,
        .origin_y_m = 0.0,
        .exposed_threshold_m = 0.005,
        .snowcover = zsc_defaults()
    };
}

enum zcontract_err zsnf_validate_config(const struct zsnf_config *cfg)
{
    if (!cfg) return ZCONTRACT_INVALID_ARG;
    if (cfg->width == 0 || cfg->height == 0) return ZCONTRACT_OUT_OF_RANGE;
    if (cfg->width > 16384u || cfg->height > 16384u) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(cfg->cell_size_m, 0.05, 50.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(cfg->origin_x_m, -1.0e7, 1.0e7)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(cfg->origin_y_m, -1.0e7, 1.0e7)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(cfg->exposed_threshold_m, 0.0, 0.25)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(cfg->snowcover.max_repose_deg, 1.0, 90.0))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(cfg->snowcover.full_cover_depth_m, 0.001, 10.0))
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

bool zsnf_field_valid(const struct zsnf_field *field)
{
    if (!field || !field->cells) return false;
    if (zsnf_validate_config(&field->cfg) != ZCONTRACT_OK) return false;
    size_t count = (size_t)field->cfg.width * (size_t)field->cfg.height;
    return count > 0 && field->cell_capacity >= count;
}

enum zcontract_err zsnf_init(const struct zsnf_config *cfg,
                             struct zsnf_cell *cells,
                             size_t cell_capacity,
                             struct zsnf_field *field)
{
    if (!cfg || !cells || !field) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zsnf_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;
    size_t count = (size_t)cfg->width * (size_t)cfg->height;
    if (cell_capacity < count) return ZCONTRACT_CAPACITY;

    memset(cells, 0, count * sizeof(*cells));
    *field = (struct zsnf_field){
        .cfg = *cfg,
        .cells = cells,
        .cell_capacity = cell_capacity,
        .ledger = {0}
    };
    return ZCONTRACT_OK;
}

enum zcontract_err zsnf_fill_uniform(struct zsnf_field *field,
                                     double depth_m,
                                     double density_kg_m3,
                                     double temp_c,
                                     double liquid_water)
{
    if (!zsnf_field_valid(field)) return ZCONTRACT_INVALID_ARG;
    if (!zsnf_finite_in(depth_m, 0.0, 20.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (depth_m > 0.0 && !zsnf_finite_in(density_kg_m3, 80.0, 750.0))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(temp_c, -80.0, 0.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(liquid_water, 0.0, 1.0)) return ZCONTRACT_OUT_OF_RANGE;

    size_t count = (size_t)field->cfg.width * (size_t)field->cfg.height;
    double comp = (depth_m > 0.0)
                ? zsnf_clamp((density_kg_m3 - 120.0) / 530.0, 0.0, 1.0)
                : 0.0;
    double alb = (depth_m > 0.0)
               ? zsnf_clamp(0.85 - 0.30 * comp, 0.55, 0.85)
               : 0.0;

    for (size_t i = 0; i < count; ++i) {
        uint8_t keep = field->cells[i].flags & (uint8_t)(ZSNF_CELL_ROAD | ZSNF_CELL_CURB);
        field->cells[i] = (struct zsnf_cell){
            .depth_m = depth_m,
            .density_kg_m3 = (depth_m > 0.0) ? density_kg_m3 : 0.0,
            .compaction = comp,
            .temp_c = (depth_m > 0.0) ? temp_c : 0.0,
            .liquid_water = (depth_m > 0.0) ? liquid_water : 0.0,
            .albedo = alb,
            .flags = keep
        };
        zsnf_refresh_cell_flags(field, &field->cells[i]);
    }
    field->ledger = (struct zsnf_ledger){0};
    (void)zsnf_recompute_mass(field);
    field->ledger.initial_mass_kg = field->ledger.current_mass_kg;
    return ZCONTRACT_OK;
}

enum zcontract_err zsnf_mark_road_band(struct zsnf_field *field,
                                       uint32_t x0, uint32_t y0,
                                       uint32_t x1, uint32_t y1,
                                       uint8_t flags)
{
    if (!zsnf_field_valid(field)) return ZCONTRACT_INVALID_ARG;
    if (x0 >= x1 || y0 >= y1 || x1 > field->cfg.width || y1 > field->cfg.height)
        return ZCONTRACT_OUT_OF_RANGE;

    for (uint32_t y = y0; y < y1; ++y) {
        for (uint32_t x = x0; x < x1; ++x) {
            struct zsnf_cell *c = zsnf_cell_at(field, x, y);
            c->flags |= flags;
            zsnf_refresh_cell_flags(field, c);
        }
    }
    return ZCONTRACT_OK;
}

bool zsnf_world_to_cell(const struct zsnf_field *field,
                        double wx_m, double wy_m,
                        uint32_t *out_gx, uint32_t *out_gy)
{
    if (!zsnf_field_valid(field) || !out_gx || !out_gy) return false;
    if (!isfinite(wx_m) || !isfinite(wy_m)) return false;
    double fx = floor((wx_m - field->cfg.origin_x_m) / field->cfg.cell_size_m);
    double fy = floor((wy_m - field->cfg.origin_y_m) / field->cfg.cell_size_m);
    if (fx < 0.0 || fy < 0.0) return false;
    if (fx >= (double)field->cfg.width || fy >= (double)field->cfg.height) return false;
    *out_gx = (uint32_t)fx;
    *out_gy = (uint32_t)fy;
    return true;
}

struct zsnf_cell *zsnf_cell_at(struct zsnf_field *field, uint32_t gx, uint32_t gy)
{
    if (!zsnf_field_valid(field)) return NULL;
    if (gx >= field->cfg.width || gy >= field->cfg.height) return NULL;
    return &field->cells[(size_t)gy * (size_t)field->cfg.width + (size_t)gx];
}

const struct zsnf_cell *zsnf_cell_const(const struct zsnf_field *field,
                                        uint32_t gx, uint32_t gy)
{
    if (!zsnf_field_valid(field)) return NULL;
    if (gx >= field->cfg.width || gy >= field->cfg.height) return NULL;
    return &field->cells[(size_t)gy * (size_t)field->cfg.width + (size_t)gx];
}

double zsnf_cell_mass_kg(const struct zsnf_field *field,
                         const struct zsnf_cell *cell)
{
    if (!field || !cell || cell->depth_m <= 0.0 || cell->density_kg_m3 <= 0.0)
        return 0.0;
    return cell->depth_m * cell->density_kg_m3 * zsnf_cell_area(field);
}

enum zcontract_err zsnf_deposit_mass(struct zsnf_field *field,
                                     uint32_t gx, uint32_t gy,
                                     double mass_kg,
                                     double density_kg_m3,
                                     double temp_c,
                                     double liquid_water,
                                     double compaction)
{
    if (!zsnf_field_valid(field)) return ZCONTRACT_INVALID_ARG;
    struct zsnf_cell *c = zsnf_cell_at(field, gx, gy);
    if (!c) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(mass_kg, 0.0, 1.0e9)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(density_kg_m3, 80.0, 750.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(temp_c, -80.0, 0.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(liquid_water, 0.0, 1.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(compaction, 0.0, 1.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (mass_kg <= 0.0) return ZCONTRACT_OK;

    double area = zsnf_cell_area(field);
    double old_mass = zsnf_cell_mass_kg(field, c);
    double total_mass = old_mass + mass_kg;
    double w_new = mass_kg / total_mass;
    double w_old = old_mass / total_mass;

    if (old_mass <= 0.0) {
        c->density_kg_m3 = density_kg_m3;
        c->temp_c = temp_c;
        c->liquid_water = liquid_water;
        c->compaction = compaction;
        c->albedo = zsnf_clamp(0.85 - 0.30 * compaction, 0.55, 0.85);
    } else {
        double vol = old_mass / c->density_kg_m3 + mass_kg / density_kg_m3;
        c->density_kg_m3 = zsnf_clamp(total_mass / vol, 80.0, 750.0);
        c->temp_c = zsnf_clamp(w_old * c->temp_c + w_new * temp_c, -80.0, 0.0);
        c->liquid_water = zsnf_clamp(w_old * c->liquid_water + w_new * liquid_water, 0.0, 1.0);
        c->compaction = zsnf_clamp(w_old * c->compaction + w_new * compaction, 0.0, 1.0);
        c->albedo = zsnf_clamp(0.85 - 0.30 * c->compaction, 0.55, 0.85);
    }
    c->depth_m = total_mass / (c->density_kg_m3 * area);
    zsnf_refresh_cell_flags(field, c);
    field->ledger.current_mass_kg += mass_kg;
    return ZCONTRACT_OK;
}

enum zcontract_err zsnf_extract_mass(struct zsnf_field *field,
                                     uint32_t gx, uint32_t gy,
                                     double max_mass_kg,
                                     double *out_removed_kg)
{
    if (!zsnf_field_valid(field) || !out_removed_kg) return ZCONTRACT_INVALID_ARG;
    struct zsnf_cell *c = zsnf_cell_at(field, gx, gy);
    if (!c) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnf_finite_in(max_mass_kg, 0.0, 1.0e9)) return ZCONTRACT_OUT_OF_RANGE;

    double avail = zsnf_cell_mass_kg(field, c);
    double take = fmin(avail, max_mass_kg);
    double rem = avail - take;
    if (rem <= 1.0e-12) {
        take = avail;
        c->depth_m = 0.0;
        c->density_kg_m3 = 0.0;
        c->compaction = 0.0;
        c->temp_c = 0.0;
        c->liquid_water = 0.0;
        c->albedo = 0.0;
    } else {
        c->depth_m = rem / (c->density_kg_m3 * zsnf_cell_area(field));
    }
    zsnf_refresh_cell_flags(field, c);
    field->ledger.current_mass_kg -= take;
    *out_removed_kg = take;
    return ZCONTRACT_OK;
}

enum zcontract_err zsnf_record_export(struct zsnf_field *field, double mass_kg)
{
    if (!zsnf_field_valid(field)) return ZCONTRACT_INVALID_ARG;
    if (!zsnf_finite_in(mass_kg, 0.0, 1.0e12)) return ZCONTRACT_OUT_OF_RANGE;
    field->ledger.exported_mass_kg += mass_kg;
    return ZCONTRACT_OK;
}

enum zcontract_err zsnf_recompute_mass(struct zsnf_field *field)
{
    if (!zsnf_field_valid(field)) return ZCONTRACT_INVALID_ARG;
    size_t count = (size_t)field->cfg.width * (size_t)field->cfg.height;
    double area = zsnf_cell_area(field);
    double sum = 0.0;
    double comp = 0.0;
    for (size_t i = 0; i < count; ++i) {
        zsnf_refresh_cell_flags(field, &field->cells[i]);
        double m = field->cells[i].depth_m * field->cells[i].density_kg_m3 * area;
        double y = m - comp;
        double t = sum + y;
        comp = (t - sum) - y;
        sum = t;
    }
    field->ledger.current_mass_kg = sum;
    return ZCONTRACT_OK;
}

double zsnf_conservation_error_kg(const struct zsnf_field *field)
{
    if (!zsnf_field_valid(field)) return NAN;
    double expected = field->ledger.initial_mass_kg
                    + field->ledger.added_snowfall_kg
                    - field->ledger.melted_runoff_kg
                    - field->ledger.exported_mass_kg;
    return fabs(field->ledger.current_mass_kg - expected);
}

enum zcontract_err zsnf_compute_stats(const struct zsnf_field *field,
                                      struct zsnf_stats *out)
{
    if (!zsnf_field_valid(field) || !out) return ZCONTRACT_INVALID_ARG;
    size_t count = (size_t)field->cfg.width * (size_t)field->cfg.height;
    double area = zsnf_cell_area(field);
    double mass = 0.0, max_d = 0.0, sum_d = 0.0;
    uint32_t road = 0, exposed = 0;

    for (size_t i = 0; i < count; ++i) {
        const struct zsnf_cell *c = &field->cells[i];
        mass += c->depth_m * c->density_kg_m3 * area;
        sum_d += c->depth_m;
        if (c->depth_m > max_d) max_d = c->depth_m;
        if (c->flags & ZSNF_CELL_ROAD) {
            road++;
            if (c->flags & ZSNF_CELL_EXPOSED_ROAD) exposed++;
        }
    }
    *out = (struct zsnf_stats){
        .total_mass_kg = mass,
        .max_depth_m = max_d,
        .mean_depth_m = sum_d / (double)count,
        .road_cells = road,
        .exposed_road_cells = exposed,
        .exposed_road_fraction = road > 0 ? (double)exposed / (double)road : 0.0
    };
    return ZCONTRACT_OK;
}

uint64_t zsnf_digest(const struct zsnf_field *field)
{
    if (!zsnf_field_valid(field)) return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    (void)zcontract_digest_update(&d, &field->cfg, sizeof(field->cfg));
    (void)zcontract_digest_update(&d, &field->ledger, sizeof(field->ledger));
    size_t count = (size_t)field->cfg.width * (size_t)field->cfg.height;
    (void)zcontract_digest_update(&d, field->cells, count * sizeof(*field->cells));
    return zcontract_digest_finish(&d);
}
