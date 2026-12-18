/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: caller-owned parametric pool, colonnade, window, and stair meshes.
 *
 * Storage is entirely the caller's. Generators append into a mesh and, on
 * any error, roll the vertex and index counts back to the values they
 * started with. Positions are meters. UVs are meters on the face: the axis
 * of largest normal component is dropped, and the other two world axes are
 * copied through. Normals are unit length. Triangle winding follows the
 * stored normal (counter-clockwise when looking against that normal).
 *
 * Pool. The interior rectangle is x in [0, length_m], z in [0, width_m],
 * with the coping at y = 0. The shallow end is x = 0. step_count risers of
 * height (shallow_m / step_count) descend as x increases, each tread
 * step_run_m deep. Tread i (i from 0) is the plane y = -(i+1)*rise.
 * The floor then slopes in x from (step_count*step_run_m, -rise*step_count)
 * to (length_m, -deep_m). Walls are wall_m thick outside that rectangle.
 * The deck is deck_m wide beyond the walls, deck_thick_m thick, top at y = 0.
 * tile_m is the target tile edge. A span that would need more than
 * ZAM_MAX_TILES tiles is rejected.
 *
 * Colonnade. Column i is centered at (i*spacing_m, 0, 0). A square base of
 * height radius_m and a square capital of height 0.6*radius_m bookend a
 * fluted shaft. Each square's half-side is 1.15*radius_m. Crest radius is
 * radius_m. The groove radius is radius_m * (1 - flute_depth). Each arch
 * springs from the capital faces, x = i*spacing_m ± half-side, at
 * y = height_m - arch_rise_m and crowns at y = height_m. The rib is rib_m
 * thick radially and beam_depth_m thick in z, centered on z = 0. The beam
 * runs above y = height_m.
 *
 * Window. The frame occupies x in [0, width_m], y in [0, height_m],
 * z in [0, depth_m], with a border of frame_m. Mullions are mullion_m
 * thick and divide the opening into panes_x by panes_y. Glass quads sit
 * at z = depth_m/2 ± 0.002.
 *
 * Stair. The flight climbs +X. Width is along Z from 0 to width_m.
 * Step i has its riser at x = i*run_m and its tread at
 * y = (i+1)*rise_m, x in [i*run_m, (i+1)*run_m]. Stringers hang below the
 * line from (0,0) to (steps*run_m, steps*rise_m), stringer_depth_m deep
 * perpendicular to that pitch and stringer_thick_m thick, centered at
 * z = -stringer_thick_m/2 and z = width_m + stringer_thick_m/2.
 * Each handrail is a square extrusion of side handrail_m whose centerline
 * starts at (0, rise_m + handrail_height_m, z_stringer) and runs parallel
 * to (run_m, rise_m, 0) for steps * length of that vector, so the vertical
 * distance to the nosing line is handrail_height_m everywhere. Balusters
 * are vertical boxes of side baluster_m from the tread up to that centerline.
 */
#ifndef ZARCHMOD_H
#define ZARCHMOD_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZAM_OK = 0,
    ZAM_ERR_ARG = 1,
    ZAM_ERR_CAPACITY = 2,
    ZAM_ERR_AREA = 3,
    ZAM_ERR_NORMAL = 4,
    ZAM_ERR_INDEX = 5,
    ZAM_ERR_AABB = 6
};

enum {
    ZAM_PART_FLOOR = 1,
    ZAM_PART_STEP = 2,
    ZAM_PART_WALL = 3,
    ZAM_PART_DECK = 4
};

enum {
    ZAM_MAX_TILES = 64,
    ZAM_MAX_STEPS = 24,
    ZAM_MAX_COLUMNS = 12,
    ZAM_MAX_FLUTES = 16,
    ZAM_MAX_ARCH = 24,
    ZAM_MAX_PANES = 8,
    ZAM_MAX_BALUSTERS = 6
};

struct zam_vertex {
    float px, py, pz;
    float nx, ny, nz;
    float u, v;
};

struct zam_mesh {
    struct zam_vertex *vertex;
    uint32_t vertex_count;
    uint32_t vertex_capacity;
    uint32_t *index;
    uint32_t index_count;
    uint32_t index_capacity;
};

struct zam_aabb {
    float min_x, min_y, min_z;
    float max_x, max_y, max_z;
};

struct zam_collider {
    struct zam_aabb box;
    uint32_t part;
};

struct zam_pool_desc {
    float length_m;
    float width_m;
    float shallow_m;
    float deep_m;
    float wall_m;
    float deck_m;
    float deck_thick_m;
    float tile_m;
    uint32_t step_count;
    float step_run_m;
};

struct zam_colonnade_desc {
    uint32_t columns;
    float spacing_m;
    float height_m;
    float radius_m;
    float flute_depth;
    uint32_t flutes;
    uint32_t arch_segments;
    float arch_rise_m;
    float rib_m;
    float beam_height_m;
    float beam_depth_m;
};

struct zam_window_desc {
    float width_m;
    float height_m;
    float depth_m;
    float frame_m;
    float mullion_m;
    uint32_t panes_x;
    uint32_t panes_y;
};

struct zam_stair_desc {
    uint32_t steps;
    float rise_m;
    float run_m;
    float width_m;
    float stringer_thick_m;
    float stringer_depth_m;
    uint32_t balusters_per_tread;
    float baluster_m;
    float handrail_height_m;
    float handrail_m;
};

/* Append a tiled basin. desc, mesh, collider, collider_count, and bounds
 * are required. On success *collider_count is one floor box, one box per
 * step, four wall boxes, and four deck boxes, and bounds is the exact AABB
 * of the vertices this call appended. On failure the mesh counts roll back
 * and *collider_count is left unchanged. zam_mesh_validate checks every
 * vertex currently in the mesh, so start from an empty mesh when the
 * returned bounds should describe the whole mesh. */
int zam_pool_build(const struct zam_pool_desc *desc, struct zam_mesh *mesh,
                   struct zam_collider *collider, uint32_t collider_capacity,
                   uint32_t *collider_count, struct zam_aabb *bounds);

int zam_colonnade_build(const struct zam_colonnade_desc *desc,
                        struct zam_mesh *mesh, struct zam_aabb *bounds);

int zam_window_build(const struct zam_window_desc *desc, struct zam_mesh *mesh,
                     struct zam_aabb *bounds);

int zam_stair_build(const struct zam_stair_desc *desc, struct zam_mesh *mesh,
                    struct zam_aabb *bounds);

/* Whole-mesh checks, in order: arguments and capacities, index range,
 * non-zero triangle area, unit normals, then exact AABB equality with
 * `bounds` (float == on each component, no epsilon). */
int zam_mesh_validate(const struct zam_mesh *mesh, const struct zam_aabb *bounds);

/* FNV-1a over a fixed little-endian layout of the live vertices and
 * indices. The same mesh bytes produce the same value on every IEEE-754
 * host. A NULL mesh, or a non-zero count with a NULL array, returns 0.
 * The digest does not require the mesh to pass zam_mesh_validate. */
uint64_t zam_digest(const struct zam_mesh *mesh);

/* Exact AABB of vertices [0, vertex_count). Returns ZAM_ERR_ARG when the
 * mesh has no vertices. */
int zam_mesh_bounds(const struct zam_mesh *mesh, struct zam_aabb *bounds);

#endif
