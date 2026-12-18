/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDESTRUCT_H
#define ZDESTRUCT_H

#include <zcontract/zcontract.h>

#define ZDS_MAX_CELLS 64
#define ZDS_MAX_BONDS (ZDS_MAX_CELLS * (ZDS_MAX_CELLS - 1) / 2)
#define ZDS_MAX_FACES (ZDS_MAX_CELLS + 5)
#define ZDS_MAX_VERTICES 160
#define ZDS_MAX_FACE_INDICES 480

struct zds_face {
    uint16_t first_index, count;
    int16_t neighbor; /* Seed index, or -1 for a domain wall. */
};

struct zds_mesh {
    uint16_t vertex_count, face_count, index_count;
    struct zcontract_vec3d vertices[ZDS_MAX_VERTICES];
    struct zds_face faces[ZDS_MAX_FACES];
    uint16_t indices[ZDS_MAX_FACE_INDICES]; /* Outward winding. */
};

struct zds_cell {
    struct zds_mesh mesh;
    struct zcontract_vec3d min, max, centroid;
    double volume, mass;
    double inertia[3][3]; /* About the centroid in reference axes. */
    double principal_inertia[3]; /* Ascending eigenvalues. */
    bool anchored;
    uint16_t island_id; /* Zero while supported. */
};

struct zds_bond {
    uint16_t a, b; /* a < b */
    struct zcontract_vec3d centroid, normal; /* Normal points from a to b. */
    double area_ab, strength;
    bool broken;
};

struct zds_island {
    uint16_t cell_count;
    double mass, inertia[3][3]; /* About the centroid in reference axes. */
    struct zcontract_vec3d centroid, position, velocity, angular_velocity;
    struct zcontract_quatd orientation; /* Reference axes to world axes. */
    bool sleeping;
};

/* Caller owns the complete value. Inspect fields or copy the value by
 * assignment. Pass only values returned by this API to subsequent calls.
 * Cell geometry is in the reference pose. To place a detached vertex p,
 * rotate p - island.centroid by island.orientation and add island.position.
 * Island IDs index islands[id - 1] and persist until the next build. */
struct zds_structure {
    struct zcontract_vec3d domain_min, domain_max;
    size_t cell_count, bond_count, island_count;
    struct zds_cell cells[ZDS_MAX_CELLS];
    struct zds_bond bonds[ZDS_MAX_BONDS];
    struct zds_island islands[ZDS_MAX_CELLS];
};

/* Required pointers must be non-null and their full byte ranges disjoint.
 * Failed calls leave every output byte intact. Geometry and dynamics use SI
 * units. Toughness is an impulse threshold per square metre. */
enum zcontract_err zds_voronoi_build(struct zds_structure *out,
    const double min[3], const double max[3], const double seeds[][3],
    size_t count, double density, double material_toughness);

enum zcontract_err zds_apply_impact(struct zds_structure *structure,
    const double impact_pos[3], const double impact_impulse[3], double radius_m,
    size_t *out_broken_bonds, size_t *out_new_islands);

enum zcontract_err zds_step_debris(struct zds_structure *structure, double dt,
    double restitution, double friction);

/* FNV-1a-64 over ordered little-endian words. Reals round to the nearest
 * signed 1/4096 unit (ties away from zero), saturating at the integer limits.
 * Both signs of zero encode as zero. Returns zero for a null structure. */
uint64_t zds_structure_digest(const struct zds_structure *structure);

#endif
