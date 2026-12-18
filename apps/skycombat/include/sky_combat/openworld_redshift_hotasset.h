/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: live main-thread asset hot-replacement controller (GLB, PNG livery, material, WAV SFX). */
#ifndef SKY_COMBAT_OPENWORLD_REDSHIFT_HOTASSET_H
#define SKY_COMBAT_OPENWORLD_REDSHIFT_HOTASSET_H

#include "sky_combat/openworld_redshift.h"
#include "sky_combat/openworld_redshift_rt_audio.h"

#include <stdbool.h>
#include <stdint.h>

struct rs_hotasset_ctrl {
    bool enabled;
    char dir[512];
    uint64_t asset_gen;
    bool use_rival_as_hero;
    bool has_custom_hero_glb;
    struct rs_model_gpu custom_hero_glb;
    unsigned int override_tex;
    bool has_material_override;
    float mat_albedo[3];
    float mat_metallic;
    float mat_roughness;
    bool has_custom_sfx;
    char active_aircraft_name[64];
    char last_error[160];
    /* internal mtimes/sizes */
    uint64_t mtime_glb, size_glb;
    uint64_t mtime_tex, size_tex;
    uint64_t mtime_mat, size_mat;
    uint64_t mtime_sfx, size_sfx;
};

void rs_hotasset_init(struct rs_hotasset_ctrl *c, const char *dir_override);
bool rs_hotasset_poll(struct rs_hotasset_ctrl *c, struct rs_rt_audio *audio);
bool rs_hotasset_cycle_builtin_aircraft(struct rs_hotasset_ctrl *c);
void rs_hotasset_free(struct rs_hotasset_ctrl *c);

#endif /* SKY_COMBAT_OPENWORLD_REDSHIFT_HOTASSET_H */
