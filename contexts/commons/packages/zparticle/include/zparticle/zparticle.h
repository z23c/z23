/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zparticle: structure-of-arrays particle simulation for visual effects.
 *
 * All storage belongs to the caller and nothing is allocated. Positions and
 * velocities are Y-up, time is in seconds. Serialize access to each pool.
 * A call that returns a status other than ZPTC_OK leaves caller state as it
 * was.
 */
#ifndef ZPARTICLE_H
#define ZPARTICLE_H

#include <stddef.h>
#include <stdint.h>

#define ZPTC_CAPACITY_MAX (1u << 24)
#define ZPTC_DT_MAX 1.0f

/* Particle flags. BURST_ON_HIT is cleared once it has fired. */
#define ZPTC_FLAG_BURST_ON_DEATH 1u
#define ZPTC_FLAG_BURST_ON_HIT 2u

typedef enum {
    ZPTC_OK = 0,
    ZPTC_ERR_ARGS = 1,     /* NULL pointer, bad count, range or shape */
    ZPTC_ERR_NONFINITE = 2,/* NaN or infinity in an input or live particle */
    ZPTC_ERR_ALIAS = 3     /* caller buffers overlap */
} zptc_status;

/* Each array holds at least `capacity` elements; none may overlap another. */
typedef struct {
    float *pos_x, *pos_y, *pos_z;
    float *vel_x, *vel_y, *vel_z;
    float *age, *lifetime, *size;
    uint8_t (*rgba)[4];
    uint32_t *seed, *flags;
    size_t alive, capacity;
} zptc_pool;

typedef enum {
    ZPTC_SHAPE_POINT = 0,       /* at origin, velocity along direction */
    ZPTC_SHAPE_SPHERE_SHELL = 1,/* on radius, velocity radially outward */
    ZPTC_SHAPE_CONE_JET = 2,    /* at origin, within half_angle of direction */
    ZPTC_SHAPE_BOX_VOLUME = 3   /* inside +-extent, velocity along direction */
} zptc_shape;

typedef struct {
    zptc_shape shape;
    float origin[3];
    float direction[3];   /* nonzero except for the sphere shell */
    float extent[3];      /* box half extents, nonnegative */
    float radius;         /* sphere radius, nonnegative */
    float half_angle;     /* cone, radians in [0, pi] */
    float speed_min, speed_max;
    float lifetime_min, lifetime_max; /* positive */
    float size;
    uint8_t rgba[4];
    uint32_t flags;
    float rate;           /* particles per second */
} zptc_emitter_desc;

/* PRNG position and fractional particles owed by the rate. */
typedef struct {
    uint64_t rng;
    double owed;
} zptc_emitter_state;

/* Acceleration toward center; negative strength pushes away. */
typedef struct {
    float center[3];
    float strength;
    float softening;      /* positive; bounds the force at the center */
} zptc_attractor;

/* Swirl about an axis through center. */
typedef struct {
    float center[3];
    float axis[3];        /* nonzero */
    float strength;
    float softening;      /* positive */
} zptc_vortex;

typedef struct {
    float gravity[3];
    float drag;           /* exponential rate, 1/s, nonnegative */
    const zptc_attractor *attractors;
    size_t attractor_count;
    const zptc_vortex *vortices;
    size_t vortex_count;
    /* Curl noise is an advection velocity added to motion, not a force. */
    float curl_strength;
    float curl_frequency; /* positive when curl_strength is nonzero */
    uint32_t curl_seed;
} zptc_forces;

/* Solid half space dot(normal, p) < offset. */
typedef struct {
    float normal[3];      /* unit length */
    float offset;
    float restitution, friction; /* each in [0, 1] */
} zptc_plane;

typedef struct {
    float center[3];
    float radius;         /* positive */
    float restitution, friction;
} zptc_sphere;

/* Burst `count` particles at the event position (desc.origin is replaced). */
typedef struct {
    zptc_emitter_desc desc;
    size_t count;
    float min_speed;      /* slowest impact that fires a hit burst */
} zptc_sub_emitter;

typedef struct {
    float position[3];
    uint32_t kind;        /* the ZPTC_FLAG_BURST_* that fired */
} zptc_event;

typedef struct {
    zptc_forces forces;
    const zptc_plane *planes;
    size_t plane_count;
    const zptc_sphere *spheres;
    size_t sphere_count;
    const zptc_sub_emitter *on_death, *on_hit; /* either may be NULL */
    zptc_emitter_state *sub_state; /* required with a sub-emitter */
    zptc_event *events;            /* required with a sub-emitter */
    size_t event_capacity;
} zptc_world;

typedef struct {
    size_t died, hits, sub_spawned, events_dropped;
} zptc_step_stats;

/* Pool buffers distinct; every live particle finite with 0 <= age < lifetime. */
zptc_status zptc_pool_check(const zptc_pool *pool);
zptc_status zptc_emitter_seed(zptc_emitter_state *state, uint64_t seed);

/* Spawn up to `count`; a full pool drops the rest. *spawned may be NULL. */
zptc_status zptc_burst(zptc_pool *pool, const zptc_emitter_desc *desc,
                       zptc_emitter_state *state, size_t count, size_t *spawned);
/* Spawn floor(owed + rate * seconds) and carry the fraction. */
zptc_status zptc_emit(zptc_pool *pool, const zptc_emitter_desc *desc,
                      zptc_emitter_state *state, float seconds, size_t *spawned);

/* Curl of a smooth seeded vector potential by central differences. */
zptc_status zptc_curl(uint32_t seed, double frequency, const double point[3],
                      double velocity[3]);

/* Move, collide, age and swap-compact, then run queued sub-emitter bursts.
 * stats may be NULL. */
zptc_status zptc_step(zptc_pool *pool, const zptc_world *world, float seconds,
                      zptc_step_stats *stats);

/* Write live indices farthest-first from camera. order and scratch each hold
 * pool->alive entries. Equal distances keep ascending index order. */
zptc_status zptc_depth_sort(const zptc_pool *pool, const float camera[3],
                            uint32_t *order, uint32_t *scratch);

/* FNV-1a-64 over live particles in pool order, little-endian fields. */
zptc_status zptc_digest(const zptc_pool *pool, uint64_t *digest);

#endif
