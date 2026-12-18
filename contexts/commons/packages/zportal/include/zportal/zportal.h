/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zportal: indoor room/portal visibility graph.
 *
 * Rooms are axis-aligned boxes; doorways and windows are planar polygons
 * joining two rooms. Traversal from the camera's room yields, per room, a
 * conservative NDC scissor rectangle. All storage is caller-owned and no
 * function allocates. A failed call leaves its outputs unspecified but
 * never grows a graph.
 *
 * Camera convention: view_proj is row-major and maps a world point p to
 * clip = M * (p, 1). Only the x, y and w rows are read; w > 0 is in front
 * of the eye. Near and far planes are deliberately not applied, so a
 * doorway between the eye and the near plane still opens the next room.
 */
#ifndef ZPORTAL_H
#define ZPORTAL_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZPRT_MIN_VERTS = 3,
    ZPRT_MAX_VERTS = 8,
    ZPRT_MAX_DEPTH = 32,
    ZPRT_MAX_ITEMS = 65535
};

typedef enum zprt_status {
    ZPRT_OK = 0,
    ZPRT_ERR_ARG,      /* null pointer or capacity out of range */
    ZPRT_ERR_ALIAS,    /* caller buffers overlap */
    ZPRT_ERR_FULL,     /* graph capacity reached */
    ZPRT_ERR_INDEX,    /* unknown room or portal, or self-portal */
    ZPRT_ERR_NONFINITE,/* NaN or infinity in an input */
    ZPRT_ERR_GEOMETRY, /* bad box, vertex count or portal polygon */
    ZPRT_ERR_CAMERA    /* unusable camera or depth limit */
} zprt_status;

typedef struct zprt_vec3 {
    float x, y, z;
} zprt_vec3;

typedef struct zprt_aabb {
    zprt_vec3 min, max;
} zprt_aabb;

typedef struct zprt_rect {
    float min_x, min_y, max_x, max_y;
} zprt_rect;

typedef struct zprt_portal_desc {
    zprt_vec3 verts[ZPRT_MAX_VERTS];
    uint32_t vert_count;
    uint32_t cell_a, cell_b;
    bool open;
    float max_view_dist; /* 0 = unlimited */
} zprt_portal_desc;

typedef struct zprt_cell {
    zprt_aabb bounds;
    uint32_t first_portal; /* head of this room's adjacency list */
} zprt_cell;

typedef struct zprt_portal {
    zprt_portal_desc desc;
    zprt_aabb bounds;
    zprt_vec3 normal; /* unit, points from cell_a into cell_b */
    float offset;     /* plane: dot(normal, p) == offset */
    uint32_t next_a, next_b;
} zprt_portal;

typedef struct zprt_graph {
    zprt_cell *cells;
    zprt_portal *portals;
    uint32_t cell_cap, cell_count;
    uint32_t portal_cap, portal_count;
} zprt_graph;

typedef struct zprt_camera {
    float view_proj[16];
    zprt_vec3 eye;
    float near_margin; /* > 0; use at least the renderer's near distance */
    zprt_rect viewport; /* root scissor, normally -1..1 */
} zprt_camera;

typedef struct zprt_room_vis {
    zprt_rect rect; /* valid only when visible */
    uint32_t depth; /* portals crossed when first reached */
    bool visible;
    bool queued;    /* traversal scratch; false on return */
} zprt_room_vis;

typedef struct zprt_result {
    uint32_t visible_count;
    uint32_t portals_tested;
    uint32_t rounds;
    bool truncated; /* depth bound hit: reachable rooms got the viewport */
} zprt_result;

typedef struct zprt_traversal {
    zprt_room_vis *rooms; /* room_cap entries, indexed by room id */
    uint32_t room_cap;    /* >= cell_count */
    uint32_t *work;       /* traversal work list */
    uint32_t work_cap;    /* >= 2 * cell_count */
    uint32_t max_depth;   /* 1..ZPRT_MAX_DEPTH */
} zprt_traversal;

zprt_status zprt_graph_init(zprt_graph *g, zprt_cell *cells, uint32_t cell_cap,
                            zprt_portal *portals, uint32_t portal_cap);
zprt_status zprt_add_cell(zprt_graph *g, const zprt_aabb *bounds,
                          uint32_t *id_out);
/* The two room centres must lie strictly on opposite sides of the portal
 * plane; vertex winding does not matter. */
zprt_status zprt_add_portal(zprt_graph *g, const zprt_portal_desc *desc,
                            uint32_t *id_out);
zprt_status zprt_set_portal_open(zprt_graph *g, uint32_t id, bool open);
/* Lowest-numbered room containing the point. */
zprt_status zprt_locate_cell(const zprt_graph *g, zprt_vec3 point,
                             uint32_t *id_out);

/* Screen rectangle of one portal seen through `parent`. Ignores the open
 * state, facing and view distance. */
zprt_status zprt_project_portal(const zprt_camera *cam,
                                const zprt_portal *portal,
                                const zprt_rect *parent, zprt_rect *rect_out,
                                bool *visible_out);
/* Conservative box test against a room's rectangle. */
zprt_status zprt_aabb_visible(const zprt_camera *cam, const zprt_rect *rect,
                              const zprt_aabb *box, bool *visible_out);

zprt_status zprt_traverse(const zprt_graph *g, const zprt_camera *cam,
                          uint32_t start_cell, const zprt_traversal *t,
                          zprt_result *result_out);

/* FNV-1a-64 over visibility, rectangle bits, depths and counters. A
 * determinism fingerprint, not a security digest. */
zprt_status zprt_digest(const zprt_room_vis *rooms, uint32_t count,
                        const zprt_result *result, uint64_t *digest_out);
const char *zprt_status_name(zprt_status status);

#endif
