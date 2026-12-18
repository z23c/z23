/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTR3_INTERNAL_H
#define ZTR3_INTERNAL_H

#include "ztrigger3d/ztrigger3d.h"

#define ZTR3_MAGIC UINT32_C(0x33545233)
#define ZTR3_HANDLE_TYPE 0x54u

struct ztr3_plan {
    double elapsed;
    double cooldown;
    bool keep;
    bool active;
    bool dwell_fired;
    bool enter;
    bool stay;
    bool exit;
    bool dwell;
};

bool ztr3_system_valid(const struct ztr3_system *sys);
size_t ztr3_volume_index(const struct ztr3_system *sys, uint64_t volume_id);
size_t ztr3_pair_index(const struct ztr3_system *sys,
                       uint64_t volume_id, uint64_t actor_id);
enum ztr3_status ztr3_lookup(struct ztr3_system *sys, zcontract_handle handle,
                             uint32_t *out_index);

bool ztr3_desc_valid(const struct ztr3_volume_desc *desc);
bool ztr3_offset(const struct ztr3_volume_desc *desc, double out[3]);
bool ztr3_inside(const struct ztr3_volume_desc *desc,
                 struct zcol_vec3 position, float pad,
                 const double offset[3]);
bool ztr3_plan_make(const struct ztr3_volume *volume,
                    const struct ztr3_pair *pair,
                    const struct ztr3_actor *actor, double dt,
                    const double offset[3], struct ztr3_plan *out);

#endif
