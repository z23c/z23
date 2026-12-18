/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCLOTH_H
#define ZCLOTH_H

#include <stdint.h>

struct zcl_vec3 { float x, y, z; };

/* lambda is solver scratch, reset at each substep. */
struct zcl_dist_constraint {
    uint32_t a, b;
    float rest_len, compliance;
    double lambda;
};

struct zcl_tet_constraint {
    uint32_t v[4];
    float rest_vol, compliance;
    double lambda;
};

enum zcl_collider_kind { ZCL_COL_PLANE, ZCL_COL_SPHERE, ZCL_COL_CAPSULE };

struct zcl_collider {
    enum zcl_collider_kind kind;
    struct zcl_vec3 a, b; /* plane point and normal, sphere center a, or segment */
    float radius, friction;
};

struct zcl_cloth {
    struct zcl_vec3 *pos, *prev_pos, *vel;
    float *inv_mass;
    uint32_t vert_count;
    struct zcl_dist_constraint *constraints;
    uint32_t constraint_count;
    struct zcl_tet_constraint *tets;
    uint32_t tet_count;
    float damping, gravity[3], wind[3];
};

/* Supply distinct arrays of cols * rows vertices and constraint_cap links. */
bool zcl_cloth_init_grid(struct zcl_cloth *cloth, uint32_t cols, uint32_t rows,
    float spacing, float mass_per_vert, float stretch_compliance, float bend_compliance,
    struct zcl_vec3 *pos, struct zcl_vec3 *prev_pos, struct zcl_vec3 *vel,
    float *inv_mass, struct zcl_dist_constraint *constraints, uint32_t constraint_cap);
bool zcl_cloth_pin(struct zcl_cloth *cloth, uint32_t vertex_index, bool pinned,
    float restore_inv_mass);
bool zcl_cloth_step(struct zcl_cloth *cloth, const struct zcl_collider *colliders,
    uint32_t collider_count, float dt_s, uint32_t substeps, uint32_t solver_iters);
bool zcl_cloth_compute_bounds(const struct zcl_cloth *cloth, struct zcl_vec3 *out_min,
    struct zcl_vec3 *out_max);

/* Particle thickness contacts through a fixed-size spatial hash. */
struct zcl_selfcol {
    float min_thickness, friction; /* friction 0..1 removes tangential motion */
    const struct zcl_vec3 *rest_pos; /* optional: skip pairs closer than this at rest */
    uint32_t *cell_start; /* table_size + 1 entries */
    uint32_t table_size;
    uint32_t *entries; /* vert_count entries */
    uint32_t iterations;
};

/* Triangle drag and lift. tris holds three vertex indices per triangle. */
struct zcl_aero {
    const uint32_t *tris;
    uint32_t tri_count;
    struct zcl_vec3 wind;
    float air_density, drag, lift;
};

/* Energy counts compliant links only; a hard link stores no finite energy. */
struct zcl_tear_report {
    uint32_t torn_now, torn_total;
    double released_energy_j;
};

/* Compliances are per unit rest volume (inverse stiffness, 1/Pa). */
struct zcl_nh_tet {
    uint32_t v[4];
    float inv_rest[9]; /* row-major inverse of the rest edge matrix */
    float rest_vol, dev_compliance, vol_compliance;
    double lambda_dev, lambda_vol; /* solver scratch */
};

/* A null pointer or zero tear_threshold switches that subsystem off. */
struct zcl_cloth_advanced {
    const struct zcl_aero *aero;
    const struct zcl_selfcol *selfcol;
    struct zcl_nh_tet *nh;
    uint32_t nh_count;
    float tear_threshold; /* strain ratio above 1 */
    /* constraint_count entries, nonzero = torn; the solver skips those links.
     * Required when tear_threshold is set. Zero it before first use. */
    uint8_t *torn_flags;
    struct zcl_tear_report *tear_report; /* optional; written when tearing is on */
};

/* Two triangles per grid cell: 6 * (cols-1) * (rows-1) indices. */
bool zcl_cloth_grid_triangles(uint32_t cols, uint32_t rows, uint32_t *tris,
    uint32_t tri_cap, uint32_t *out_tri_count);
/* Changes velocities only. Call before stepping. */
bool zcl_cloth_apply_aero(struct zcl_cloth *cloth, const struct zcl_aero *aero,
    float dt_s);
/* Changes positions and velocities. Call after stepping. */
bool zcl_cloth_self_collide(struct zcl_cloth *cloth, const struct zcl_selfcol *selfcol,
    uint32_t *out_contacts);
/* Sets torn_flags[i] (constraint_count entries) for every link longer than
 * rest_len * threshold. */
bool zcl_cloth_tear_links(struct zcl_cloth *cloth, float threshold,
    uint8_t *torn_flags,
    struct zcl_tear_report *report);
/* Fails for flat or negatively oriented rest tetrahedra. */
bool zcl_cloth_nh_tet_init(struct zcl_nh_tet *tet, const struct zcl_vec3 *rest_pos,
    uint32_t vert_count, const uint32_t v[4], float dev_compliance, float vol_compliance);
/* zcl_cloth_step with the enabled subsystems run in every substep. With aero
 * set, aero->wind replaces cloth->wind and the built-in particle drag. */
bool zcl_cloth_step_advanced(struct zcl_cloth *cloth,
    const struct zcl_cloth_advanced *advanced, const struct zcl_collider *colliders,
    uint32_t collider_count, float dt_s, uint32_t substeps, uint32_t solver_iters);

#endif
