/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZROOMVIEW_H
#define ZROOMVIEW_H

#include <zportal/zportal.h>
#include <zreflect/zreflect.h>
#include <zrender/zrender.h>
#include <zshadowvsm/zshadowvsm.h>

typedef struct {
    zprt_aabb bounds;
    uint32_t room;
} zrv_object;

typedef struct {
    zprt_vec3 quad[4]; /* convex, perimeter order */
    zref_plane plane; /* positive half faces the viewer and contains reflected geometry */
    uint32_t room;
    float roughness, planar_max_roughness; /* both in [0,1] */
} zrv_reflector;

typedef struct {
    const zprt_graph *graph; /* construct and update through zportal */
    const zrv_object *objects;
    const zrv_reflector *reflectors;
    uint32_t object_count, reflector_count;
} zrv_scene;

typedef struct {
    zrender_camera matrices; /* rigid world-to-eye view and perspective projection */
    zprt_vec3 eye;
    zprt_rect viewport; /* NDC */
    float near_margin; /* near-doorway tolerance, in world units */
} zrv_camera;

typedef enum {
    ZRV_REFLECTOR_HIDDEN = 0,
    ZRV_REFLECTOR_PLANAR,
    ZRV_FALLBACK_SSR,
    ZRV_FALLBACK_PROBE
} zrv_reflection_tier;

typedef struct {
    zrv_reflection_tier tier;
    uint32_t pass; /* index of the planar child, otherwise UINT32_MAX */
    zprt_rect aperture;
} zrv_reflection;

typedef struct {
    zprt_room_vis *rooms; /* graph->cell_count entries */
    bool *objects; /* object_count entries */
    zrv_reflection *reflectors; /* reflector_count entries for solve_view */
    zrv_camera camera;
    uint32_t depth;
    uint32_t source_reflector; /* UINT32_MAX for primary */
    bool flip_winding, portal_limit_hit;
} zrv_pass;

typedef struct {
    uint32_t *queue;
    uint32_t queue_capacity; /* at least 2 * graph->cell_count */
    uint32_t portal_depth; /* 1..ZPRT_MAX_DEPTH */
} zrv_workspace;

typedef struct {
    const zvsm_cascade *cascades; /* from zvsm_clipmap with the same side */
    uint32_t levels, side;
    bool *requests; /* level, local y, local x, with x varying fastest */
    size_t capacity; /* at least levels * side * side entries */
} zrv_shadow;

typedef struct {
    zrv_pass *passes; /* primary at 0, then planar children in breadth-first order */
    uint32_t pass_capacity, pass_count; /* capacity >= 1 */
    uint32_t reflection_budget, reflection_depth;
    bool allow_ssr;
    zrv_shadow *shadow; /* optional, requests union primary and reflected receivers */
} zrv_result;

/* Positive camera-space plane half is retained. Signed near distance in clip
 * space is z + w (negative on the rejected side). Projection may alias out. */
bool zrv_oblique_clip(const zref_matrix *projection, zref_plane camera_plane,
                      zref_matrix *out);

/* Input and writable buffers must be disjoint, including across passes.
 * Only successful calls produce usable results. The view-projection matrix
 * is derived from the supplied view and projection. */
bool zrv_solve_view(const zrv_scene *scene, const zrv_camera *camera,
                    const zrv_workspace *work, zrv_result *out);

typedef struct {
    uint32_t room_changes[2], object_changes[2]; /* A to B, then B to A */
    bool continuous;
} zrv_continuity;

/* Each pair supplies before/after cameras for the specified direction.
 * Both segments must cross within the open aperture. Tests primary
 * visibility; buffers need rooms and objects only. */
bool zrv_check_doorway_continuity(const zrv_scene *scene, uint32_t portal,
                                const zrv_camera samples[2][2], const zrv_workspace *work,
                                zrv_pass buffers[2], zrv_continuity *out);
#endif
