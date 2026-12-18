/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPHYSICSLOD_H
#define ZPHYSICSLOD_H

#include "zcell/zcell.h"
#include "zphysics/zphysics.h"
#include "zsimscale/zsimscale.h"

enum { ZPL_MAX_BODIES = 2048, ZPL_MAX_CONSTRAINTS = 4096 };

typedef enum { ZPL_FULL, ZPL_REDUCED, ZPL_PROXY, ZPL_SLEEP } zpl_tier;

typedef struct {
    double hero_radius;
    double full_enter, full_exit;
    double reduced_enter, reduced_exit;
    double sleep_energy;
    double cell_size;
    double floor_y;
    zphysics_settings physics;
    unsigned sleep_ticks, reduced_divisor, reduced_iterations;
} zpl_config;

typedef struct {
    size_t full_count, reduced_count, proxy_count, sleeping_count;
    uint64_t solver_work_units;
} zpl_telemetry;

typedef struct {
    zpl_tier tier, preferred;
    size_t root, next;
    unsigned quiet, pending;
    bool wake, grounded;
    double rest_y;
} zpl_slot;

/* Caller-owned working memory. Its contents are unspecified after a call. */
typedef struct {
    zphysics_body bodies[ZPL_MAX_BODIES], packed[ZPL_MAX_BODIES + 1];
    zphysics_constraint constraints[ZPL_MAX_CONSTRAINTS];
    zpl_slot slots[ZPL_MAX_BODIES];
    struct zphys_bounds bounds[ZPL_MAX_BODIES];
    zcell_coord low[ZPL_MAX_BODIES], high[ZPL_MAX_BODIES];
    size_t parent[ZPL_MAX_BODIES], map[ZPL_MAX_BODIES], indices[ZPL_MAX_BODIES];
    size_t sleepers[ZPL_MAX_BODIES];
    zpl_tier tier[ZPL_MAX_BODIES];
    unsigned pending[ZPL_MAX_BODIES];
    bool support[ZPL_MAX_BODIES], quiet[ZPL_MAX_BODIES], due[ZPL_MAX_BODIES];
} zpl_scratch;

/* Serialize calls. After init, read fields and bodies through this world.
 * Edit bodies through zpl_set_body and constraints through zpl_set_constraints.
 * All caller storage and input arrays must be disjoint, except that a body
 * passed to zpl_set_body may point to a body in the world. */
typedef struct {
    zpl_config config;
    zphysics_body *bodies;
    size_t count, constraint_count;
    zpl_scratch *scratch;
    zpl_slot slots[ZPL_MAX_BODIES];
    zphysics_constraint constraints[ZPL_MAX_CONSTRAINTS];
    zpl_telemetry telemetry;
} zpl_world;

zpl_config zpl_defaults(void);

/* Takes count prepopulated bodies. Static bodies do not count toward tiers. */
bool zpl_init(zpl_world *world, zpl_scratch *scratch, zphysics_body *bodies,
              size_t count, const zpl_config *config);

/* Resting height is the body's minimum centre Y, above the configured floor
 * when it has a separate proxy support surface. */
bool zpl_set_body(zpl_world *world, size_t index, const zphysics_body *body,
                  double rest_y);
bool zpl_set_constraints(zpl_world *world, const zphysics_constraint *constraints,
                         size_t count);

/* Tier assignment alone preserves every body's physical state. Sleeping
 * bodies stay asleep until disturbed. The pressure source may change each tick. */
bool zpl_focus(zpl_world *world, zphysics_vec3 observer, const zss_governor *governor);

/* One fixed base tick (dt must equal config.physics.dt). */
bool zpl_step(zpl_world *world, zphysics_vec3 observer,
              const zss_governor *governor, double dt);

/* Explicit impact or disturbance. On return the entire sleeping island is awake. */
bool zpl_wake(zpl_world *world, size_t index);
bool zpl_impulse(zpl_world *world, size_t index, zphysics_vec3 impulse);

#endif
