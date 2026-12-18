/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHLOD_H
#define ZHLOD_H

#include <stddef.h>
#include <stdint.h>

/*
 * zhlod: Spatial partition Hierarchical Level-of-Detail (HLOD)
 * proxy clustering for static world actors.
 *
 * Tier 0          detailed source actors (the authored meshes).
 * Tier 1  block proxies: actors merged per spatial cell into one draw.
 * Tier 2 district impostors: block proxies merged per coarser grid cell.
 *
 * zhlod_build groups actors into per-cell clusters carrying the exact
 * merged AABB, a conservative bounding sphere, and enforced triangle,
 * draw-call and child budgets.  zhlod_select walks the tiers top-down with
 * per-tier screen-size cutoffs and a hysteresis margin, emitting each
 * visible cell exactly once: either its source actors or its parent proxy,
 * never both and never neither, and reports the exact draw-call reduction
 * ratio (source / actual).
 *
 * All state lives in caller-provided storage: no heap allocation anywhere.
 * Selection math uses squared distances and IEEE basic operations only, so
 * results (including the FNV-1a digest helpers) are deterministic.  Every
 * entry point strictly returns ZHLOD_OK (zero) on success and a negative
 * ZHLOD_E_* code on failure, leaving caller outputs untouched on failure.
 */

#define ZHLOD_MAX_ACTORS   256u /* hard capacity of zhlod_world::actors      */
#define ZHLOD_MAX_CLUSTERS 512u /* tier-1 + tier-2; each cluster >= 1 child  */
#define ZHLOD_NO_PARENT    UINT32_MAX

#define ZHLOD_OK            0
#define ZHLOD_E_ARGS      (-1) /* null pointer, bad coordinate or config     */
#define ZHLOD_E_CAPACITY  (-2) /* actor, cluster or draw-list capacity hit   */
#define ZHLOD_E_BUDGET    (-3) /* a cluster would exceed its budget          */
#define ZHLOD_E_STATE     (-4) /* selection attempted before a valid build   */

typedef enum {
    ZHLOD_DRAW_ACTOR    = 0, /* render source actor .index directly       */
    ZHLOD_DRAW_PROXY    = 1, /* render tier-1 block proxy clusters[.index]*/
    ZHLOD_DRAW_IMPOSTOR = 2  /* render tier-2 district clusters[.index]   */
} zhlod_draw_kind;

typedef struct {
    float x, y, z;       /* actor center (|coord| <= 1e6)                    */
    float hx, hy, hz;    /* finite extents >= 0; 0 < box radius <= FLT_MAX,
                            <= FLT_MAX / 4 for zhlod_tree_build             */
    uint32_t triangles;  /* triangle count contributed when detailed         */
    uint32_t draw_calls; /* GPU draw calls when detailed (>= 1)              */
} zhlod_actor;

typedef struct {
    float min[3], max[3];/* exact merged AABB                                */
    float center[3];     /* bounding-sphere center (AABB midpoint)           */
    float radius;        /* bounding-sphere radius (half diagonal)           */
    int32_t cx, cy;      /* spatial cell coordinates at this tier            */
    uint8_t tier;        /* 1 = block proxy, 2 = district impostor           */
    uint32_t triangles;  /* merged triangle total, <= cfg.max_tris           */
    uint32_t draw_calls; /* merged draw-call total, <= cfg.max_draws         */
    uint32_t children;   /* merged actors (tier 1) / sub-clusters (tier 2)   */
} zhlod_cluster;

typedef struct {
    float tier1_cell;    /* block-proxy grid cell size, >= 1e-3              */
    float tier2_cell;    /* district grid cell size, >= tier1_cell           */
    float tier1_screen;  /* block-proxy screen-size cutoff, > 0              */
    float tier2_screen;  /* district-impostor screen-size cutoff, > 0        */
    float hysteresis;    /* relative switch margin, 0 <= m < 1               */
    uint32_t max_tris;   /* triangle budget per cluster, >= 1                */
    uint32_t max_draws;  /* draw-call budget per cluster, >= 1               */
    uint32_t max_children; /* child budget per cluster, >= 1                 */
} zhlod_config;

typedef struct {
    uint8_t kind;        /* zhlod_draw_kind                                  */
    uint32_t index;      /* actor index or cluster index                     */
} zhlod_draw;

typedef struct {
    uint32_t draw_entries;   /* entries written to the caller's draw list    */
    uint32_t actor_draws;    /* GPU calls emitted for detailed actors        */
    uint32_t proxy_draws;    /* tier-1 block proxies emitted                 */
    uint32_t impostor_draws; /* tier-2 district impostors emitted            */
    uint32_t total_draws;    /* GPU draw calls for this selection            */
    uint32_t source_draws;   /* GPU calls with every proxy disabled          */
    uint32_t covered_actors; /* actors represented (== actor_count)          */
    uint32_t reduction_num;  /* exact ratio source_draws / total_draws       */
    uint32_t reduction_den;
} zhlod_stats;

typedef struct {
    zhlod_config cfg;
    zhlod_actor actors[ZHLOD_MAX_ACTORS];
    uint32_t actor_count;
    zhlod_cluster clusters[ZHLOD_MAX_CLUSTERS]; /* tier 1 first, then tier 2*/
    uint32_t cluster_count;
    uint32_t tier1_count;
    uint32_t actor_cluster[ZHLOD_MAX_ACTORS];    /* tier-1 cluster per actor */
    uint32_t cluster_parent[ZHLOD_MAX_CLUSTERS]; /* tier-2 parent / NO_PARENT*/
    uint8_t proxy_active[ZHLOD_MAX_CLUSTERS];    /* selector hysteresis state*/
    uint32_t total_triangles;                    /* source totals from build */
    uint32_t total_draws;
    uint32_t built;
} zhlod_world;

/* Group actors into tier-1 block proxies and tier-2 district impostors.
 * Validates every input before touching *w; on failure *w is unchanged. */
int zhlod_build(zhlod_world *w, const zhlod_config *cfg,
                const zhlod_actor *actors, uint32_t count);

/* Select the active draw set for one finite camera.  Updates the per-cluster
 * hysteresis state in *w only on success; *out and *st are untouched on
 * failure.  Hysteresis persists across calls, preventing LOD popping. */
int zhlod_select(zhlod_world *w, const float cam[3], zhlod_draw *out,
                 uint32_t cap, zhlod_stats *st);

/* FNV-1a 64-bit over len bytes; hashing zero bytes returns h unchanged. */
uint64_t zhlod_fnv1a(uint64_t h, const void *data, size_t len);

/* Fold one selection (stats, then kind+index per draw, field-wise so no
 * struct padding is ever hashed) into the running digest. */
uint64_t zhlod_digest_draws(uint64_t h, const zhlod_stats *st,
                            const zhlod_draw *draws, uint32_t n);

/* Short static description of a zhlod return code. */
const char *zhlod_strerror(int code);

/*
 * World-scale HLOD (additive to the clustering API above), no heap.
 *
 * Tree:     leaf actors -> block proxy -> district proxy -> skyline impostor,
 *           nested on an octree-aligned 3D grid, selected by projected pixel
 *           size with an enter/exit hysteresis band per level.
 * Impostor: view direction -> three tiles of an N x N hemi-octahedral atlas.
 * Stream:   VRAM-budgeted load/evict planner with coarse-ancestor fallback.
 *
 * Return codes are the ZHLOD_* values above.  Unless stated otherwise,
 * caller outputs and state are untouched on failure.
 */

#define ZHLOD_TREE_MAX_ITEMS 4096u
#define ZHLOD_TREE_LEVELS    3u /* 0 block, 1 district, 2 skyline        */
#define ZHLOD_TREE_NODES_PER_ITEM 3u /* node capacity = items * this       */
#define ZHLOD_RESOURCES_PER_ITEM  4u /* stream capacity = items * this     */

typedef struct {
    float block_cell;          /* leaf block grid cell, >= 0.01           */
    uint32_t district_shift;   /* district cell = block_cell << shift, 1..8*/
    uint32_t skyline_shift;    /* skyline cell = district << shift, 1..8  */
    float enter_px[ZHLOD_TREE_LEVELS]; /* refine when px rises above      */
    float exit_px[ZHLOD_TREE_LEVELS];  /* collapse when px falls below;
                                          0 < exit_px <= enter_px          */
    uint32_t proxy_bytes[ZHLOD_TREE_LEVELS]; /* VRAM per proxy, >= 1      */
    uint32_t bytes_per_triangle; /* VRAM of detailed actors, >= 1         */
} zhlod_tree_config;

typedef struct {
    float center[3], radius;   /* sphere enclosing every member actor     */
    int32_t cell[3];           /* grid cell at this level                 */
    uint32_t first, count;     /* member actors: order[first, first+count)*/
    uint32_t child_first, child_count; /* child nodes, 0 for blocks       */
    uint32_t parent;           /* ZHLOD_NO_PARENT for skyline nodes       */
    uint32_t triangles, draw_calls; /* merged source totals               */
    uint32_t savings;          /* draw calls saved by drawing the proxy   */
    uint8_t level;
    uint8_t open;              /* hysteresis state: refined last frame    */
} zhlod_node;

typedef struct {
    zhlod_tree_config cfg;
    const zhlod_actor *items;  /* borrowed: must outlive the tree         */
    uint32_t *order;           /* actor indices grouped by node           */
    zhlod_node *nodes;         /* blocks, then districts, then skylines   */
    uint32_t item_count, node_count;
    uint32_t level_first[ZHLOD_TREE_LEVELS], level_count[ZHLOD_TREE_LEVELS];
    uint32_t total_draws;
    uint32_t built;
} zhlod_tree;

typedef struct {
    float eye[3];
    float focal_px; /* viewport_height / (2 * tan(fov_y / 2)), > 0         */
} zhlod_view;

/* order needs count entries and nodes count * ZHLOD_TREE_NODES_PER_ITEM; count must be
 * 1..ZHLOD_TREE_MAX_ITEMS.  Every input is validated before any write. */
int zhlod_tree_build(zhlod_tree *t, const zhlod_tree_config *cfg,
                     const zhlod_actor *items, uint32_t count,
                     uint32_t *order, zhlod_node *nodes, uint32_t node_cap);

/* Exact projected diameter in pixels of the node sphere, 2 r f / sqrt(d^2 -
 * r^2); FLT_MAX when the eye is inside the sphere, 0 for a non-finite eye.
 * Other arguments must be valid. */
float zhlod_node_px(const zhlod_node *n, const float eye[3], float focal_px);

/* Emit a draw set covering every actor exactly once.  ZHLOD_DRAW_ACTOR
 * indexes items; PROXY and IMPOSTOR (skyline) index t->nodes.  resident is
 * NULL (everything available) or a zhlod_stream state array: anything not
 * resident is replaced by its nearest resident ancestor.  ZHLOD_E_STATE if
 * even a skyline node cannot be drawn.  cap >= item_count always suffices. */
int zhlod_tree_select(zhlod_tree *t, const zhlod_view *view,
                      const uint8_t *resident, zhlod_draw *out, uint32_t cap,
                      zhlod_stats *st);

/* ---- hemi-octahedral impostor atlas (z is up) ------------------------- */

#define ZHLOD_IMPOSTOR_MIN_GRID 2u
#define ZHLOD_IMPOSTOR_MAX_GRID 64u

typedef struct {
    uint32_t idx[3];  /* tiles, row * grid + column                        */
    float weight[3];  /* non-negative barycentric weights summing to 1     */
} zhlod_impostor;

/* dir points from the object toward the camera and need not be unit length.
 * Directions below the horizon mirror above it. */
int zhlod_impostor_blend(uint32_t grid, const float dir[3],
                         zhlod_impostor *out);

/* Unit camera direction from which atlas tile `tile` must be baked. */
int zhlod_impostor_tile_dir(uint32_t grid, uint32_t tile, float dir[3]);

/* ---- VRAM-budgeted streaming ------------------------------------------ */

/* Resource ids: [0, node_count) are node proxies; node_count + b is the
 * detailed actor bundle of block node b. */
#define ZHLOD_RES_ABSENT   0u
#define ZHLOD_RES_LOADING  1u /* counts against the budget, not drawable   */
#define ZHLOD_RES_RESIDENT 2u

typedef struct {
    double score;   /* urgency (needed) or negated distance^2 (cached)     */
    uint32_t id;
    uint8_t rank;   /* 0 mandatory, 1 needed, 2 cached                     */
    uint8_t keep;
    uint8_t tier;   /* tie-break: skyline 3 .. block proxy 1, detail 0   */
} zhlod_stream_entry;

typedef struct {
    const zhlod_tree *tree;
    uint8_t *state, *pinned;       /* one byte per resource                */
    zhlod_stream_entry *queue;     /* priority-queue scratch               */
    uint32_t resources;
    uint64_t max_vram_bytes, used_bytes;
} zhlod_stream;

typedef struct {
    zhlod_view view;
    float velocity[3];   /* camera velocity, units per second              */
    float lookahead_s;   /* >= 0                                           */
    uint32_t max_loads;  /* new loads this plan may start                  */
} zhlod_stream_request;

typedef struct {
    uint32_t *loads;     /* most urgent first                              */
    uint32_t *evicts;    /* release these before starting any load         */
    uint32_t load_cap, evict_cap;
    uint32_t load_count, evict_count;
} zhlod_stream_plan_out;

uint64_t zhlod_stream_bytes(const zhlod_tree *t, uint32_t id);

/* state, pinned and queue hold cap >= node_count + level_count[0] entries.
 * Skyline proxies are marked resident (load them before the first frame);
 * ZHLOD_E_BUDGET if they alone exceed max_vram_bytes. */
int zhlod_stream_init(zhlod_stream *s, const zhlod_tree *t,
                      uint64_t max_vram_bytes, uint8_t *state, uint8_t *pinned,
                      zhlod_stream_entry *queue, uint32_t cap);

/* A pinned resource is never evicted while loading or resident. */
int zhlod_stream_pin(zhlod_stream *s, uint32_t id, int pinned);

/* Rank loads by projected size now and at eye + velocity * lookahead_s,
 * evict the farthest unneeded unpinned resources, and apply the result:
 * evicts become absent, loads become loading.  used_bytes never exceeds
 * max_vram_bytes.  ZHLOD_E_CAPACITY if an output array is too small. */
int zhlod_stream_plan(zhlod_stream *s, const zhlod_stream_request *rq,
                      zhlod_stream_plan_out *out);

/* A started load finished: loading -> resident. */
int zhlod_stream_complete(zhlod_stream *s, uint32_t id);

#endif
