/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZPHYSICS_H
#define ZPHYSICS_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zphysics_vec3;
typedef enum { ZPHYSICS_SPHERE, ZPHYSICS_AABB, ZPHYSICS_CAPSULE } zphysics_shape;
typedef enum { ZPHYSICS_STATIC, ZPHYSICS_DYNAMIC } zphysics_motion;

typedef struct {
    zphysics_vec3 position, velocity;
    double inv_mass, restitution, friction;
    zphysics_motion motion;
    zphysics_shape shape;
    zphysics_vec3 half_extents;
    double radius, half_height; /* Capsule segment runs along Y from -h to +h. */
    bool sleeping;
} zphysics_body;

typedef struct {
    zphysics_vec3 point, normal; /* Move the second body along normal to separate. */
    double penetration;
} zphysics_contact;

typedef struct {
    size_t a, b;
    double distance;
} zphysics_constraint;

typedef struct {
    double dt, damping, baumgarte;
    zphysics_vec3 gravity;
    unsigned iterations;
} zphysics_settings;

typedef struct {
    size_t index;
    double distance;
    zphysics_vec3 point, normal;
} zphysics_hit;

bool zphysics_collide_pair(const zphysics_body *a, const zphysics_body *b,
                           zphysics_contact *out);

void zphysics_step(zphysics_body *bodies, size_t count,
                   const zphysics_constraint *constraints, size_t constraint_count,
                   zphysics_settings settings);

/* Direction need not be normalized. The distance limit includes its endpoint. */
bool zphysics_raycast(const zphysics_body *bodies, size_t count,
                      zphysics_vec3 origin, zphysics_vec3 direction,
                      double max_distance, zphysics_hit *out);

/* Sweep and prune broad-phase. */
struct zphys_pair { uint32_t a, b; };
struct zphys_bounds { double min[3], max[3]; };
struct zphys_broadphase {
    struct zphys_bounds *bounds;
    uint32_t *order;
    size_t capacity;
    struct zphys_pair *pairs;
    size_t pair_capacity, count, checks;
};

/* Closed bounds. False means invalid input or insufficient space, count zero. */
bool zphys_sweep(struct zphys_broadphase *bp, size_t count);

/* Quaternion rigid bodies. */
struct zphys_body6 {
    double pos[3], vel[3], quat[4], omega[3];
    double inv_mass, inv_inertia_local[3], restitution, friction;
    bool is_static, sleeping;
    float sleep_timer;
    uint32_t island_id;
    double aabb_min[3], aabb_max[3];
    zphysics_shape shape;
    double half[3], radius, half_height;
};

struct zphys_point {
    double point[3], jn, jt1, jt2, target, mass[3];
};
struct zphys_manifold {
    struct zphys_pair pair;
    size_t next;
    double basis[3][3], depth;
    int feature;
    unsigned count;
    struct zphys_point points[4];
};
struct zphys_manifold_cache {
    struct zphys_manifold *current, *scratch;
    size_t capacity, count;
};
struct zphys_node {
    uint32_t parent, rank;
    size_t first;
    bool awake, ready;
    double inv[3][3];
};
struct zphys_world {
    struct zphys_body6 *bodies;
    size_t count;
    struct zphys_node *nodes; /* count entries */
    struct zphys_broadphase broadphase;
    struct zphys_manifold_cache cache;
    double slop, linear_energy, angular_energy, sleep_delay;
};

/* Set inv_mass first. Dimensions are half extents and segment half length. */
void zphys_body6_set_box_inertia(struct zphys_body6 *b, double x, double y, double z);
void zphys_body6_set_sphere_inertia(struct zphys_body6 *b, double r);
void zphys_body6_set_capsule_inertia(struct zphys_body6 *b, double r, double h);
void zphys_body6_inverse_inertia(const struct zphys_body6 *b, double out[3][3]);
void zphys_body6_integrate(struct zphys_body6 *b, double dt);
void zphys_body6_impulse(struct zphys_body6 *b, const double point[3], const double j[3]);
void zphys_body6_wake(struct zphys_world *world, uint32_t index);
bool zphys_step6(struct zphys_world *world, zphysics_settings settings);

#endif
