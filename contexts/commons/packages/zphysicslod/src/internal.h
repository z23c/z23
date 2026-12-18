/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPL_INTERNAL_H
#define ZPL_INTERNAL_H

#include "zphysicslod/zphysicslod.h"
#include <math.h>

#define ZPL_LIMIT 1e12
#define ZPL_END SIZE_MAX

typedef struct {
    zpl_world *world;
    zpl_scratch *s;
    zpl_telemetry stats;
    zss_shed_plan plan;
} zpl_tick;

bool zpl_vector_ok(zphysics_vec3 v);
bool zpl_body_ok(const zphysics_body *b);
zphysics_vec3 zpl_extent(const zphysics_body *b);
bool zpl_contact(const zphysics_body *a, const zphysics_body *b, zphysics_contact *out);
uint64_t zpl_capsule_pass(zphysics_body *bodies, size_t count, double beta,
                          unsigned iterations);
void zpl_count(zpl_world *w);
void zpl_wake_slots(zpl_slot *slots, zphysics_body *bodies, size_t index);
void zpl_assign(const zpl_config *c, zpl_slot *slot, zphysics_vec3 position,
                zphysics_vec3 observer, const zss_shed_plan *plan);
size_t zpl_root(zpl_scratch *s, size_t index);
void zpl_join(zpl_scratch *s, size_t a, size_t b);
bool zpl_overlap(const zpl_scratch *s, size_t i, size_t j);
void zpl_schedule(zpl_tick *tick);
bool zpl_solve(zpl_tick *tick);
void zpl_sleep(zpl_tick *tick);

#endif
