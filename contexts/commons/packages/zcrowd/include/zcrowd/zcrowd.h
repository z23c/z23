/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCROWD_H
#define ZCROWD_H

#include <stdbool.h>
#include <stdint.h>

struct zcr_agent {
    float x, y, vx, vy, pref_vx, pref_vy, radius, max_speed;
    uint32_t group_id;
};

struct zcr_cfg {
    float neighbor_dist, time_horizon_s, sep_weight, align_weight, coh_weight;
};

struct zcr_flow_field {
    uint32_t width, height;
    float cell_size, origin_x, origin_y;
    const float *dir_xy; /* width * height interleaved pairs */
};

enum zcr_formation {
    ZCR_FORM_GRID = 0, ZCR_FORM_WEDGE = 1, ZCR_FORM_LINE = 2, ZCR_FORM_RING = 3
};

/* count XY pairs, heading measured counterclockwise from +X. */
bool zcr_compute_formation(enum zcr_formation form, uint32_t count,
                           float center_x, float center_y, float heading_rad,
                           float spacing, float *out_xy);
bool zcr_sample_flow(const struct zcr_flow_field *field, float x, float y,
                     float out_dir[2]);
/* Two disjoint arrays of count agents. */
bool zcr_step_crowd(struct zcr_agent *agents, uint32_t count,
                    const struct zcr_cfg *cfg, float dt_s, struct zcr_agent *scratch);
uint64_t zcr_crowd_digest(const struct zcr_agent *agents, uint32_t count);

#endif
