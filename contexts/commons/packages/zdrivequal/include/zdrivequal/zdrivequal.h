/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDRIVEQUAL_H
#define ZDRIVEQUAL_H

#include <stdint.h>

enum {
    ZDQ_BRAKING = 1,
    ZDQ_SLALOM = 2,
    ZDQ_OBSTACLE = 4,
    ZDQ_CHASE = 8,
    ZDQ_ALL = 15
};

struct zdq_report {
    double peak_speed_mps, stopping_dist_m, slalom_err_m;
    uint32_t direct_hits, avoid_hits;
    double max_cam_lag_m, max_cam_jitter_m;
    uint32_t passed;
    uint64_t digest;
};

/* Select any nonempty combination. False clears the whole supplied output.
 * Camera bounds are enforced on every run, including the dedicated chase. */
bool zdq_run_suite(uint32_t scenarios, struct zdq_report *out);
bool zdq_qualify_all(struct zdq_report *out);

enum {
    ZDQ_TERRAIN_PENETRATION = 1u << 0,
    ZDQ_TERRAIN_ATTITUDE = 1u << 1,
    ZDQ_TERRAIN_LANDING = 1u << 2,
    ZDQ_TERRAIN_LINE = 1u << 3,
    ZDQ_TERRAIN_CAMERA = 1u << 4,
    ZDQ_TERRAIN_FINISH = 1u << 5,
    ZDQ_TERRAIN_GRIP = 1u << 6,
    ZDQ_TERRAIN_STEP = 1u << 7
};

struct zdq_terrain_cfg {
    double course_length_m, target_speed_mps, dt;
    double asphalt_mu, gravel_mu, wet_mu, crest_mu;
};

struct zdq_terrain_report {
    double distance_traveled_m, elevation_gain_m, peak_speed_mps;
    double max_pitch_rad, max_roll_rad, max_lateral_err_m;
    uint32_t airborne_ticks;
    double peak_vertical_g, max_cam_lag_m, max_cam_jitter_m, final_stop_speed_mps;
    uint32_t surface_transitions, fault_flags;
    bool passed;
    uint64_t digest;
};

void zdq_default_terrain_cfg(struct zdq_terrain_cfg *out);
/* False clears a supplied output on invalid arguments. A simulated run returns
 * true and sets passed and fault_flags to its qualification verdict. */
bool zdq_run_terrain_traversal(const struct zdq_terrain_cfg *cfg,
                               struct zdq_terrain_report *out);

#endif
