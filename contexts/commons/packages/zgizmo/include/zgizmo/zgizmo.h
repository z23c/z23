/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGIZMO_H
#define ZGIZMO_H

#include "zcontract/zcontract.h"
#include "zscene/zscene.h"
#include "zworldedit/zworldedit.h"

#define ZGIZMO_SCALE_EPS 1e-8
#define ZGIZMO_MAX_PRIMITIVES 9

typedef struct zcontract_vec3d zgizmo_vec3;

typedef struct {
    /* Row-major, column vectors, NDC depth [-1, 1], Y up. */
    double view_projection[16];
    zgizmo_vec3 eye;
    double vertical_fov; /* Radians, perspective camera, finite far plane. */
} zgizmo_camera;

typedef struct { double x, y; } zgizmo_cursor;
typedef struct { zgizmo_vec3 origin, direction; double length; } zgizmo_ray;

typedef enum { ZGIZMO_IDLE, ZGIZMO_HOVER, ZGIZMO_DRAGGING,
               ZGIZMO_COMMITTED, ZGIZMO_CANCELLED } zgizmo_phase;
typedef enum { ZGIZMO_TRANSLATE, ZGIZMO_ROTATE, ZGIZMO_SCALE } zgizmo_tool;
typedef enum { ZGIZMO_WORLD, ZGIZMO_LOCAL } zgizmo_space;
typedef enum { ZGIZMO_CENTROID, ZGIZMO_ACTIVE, ZGIZMO_CUSTOM } zgizmo_pivot_mode;
typedef enum {
    ZGIZMO_NONE, ZGIZMO_X, ZGIZMO_Y, ZGIZMO_Z,
    ZGIZMO_XY, ZGIZMO_XZ, ZGIZMO_YZ, ZGIZMO_TRACKBALL, ZGIZMO_UNIFORM
} zgizmo_handle;

typedef struct {
    zgizmo_tool tool;
    zgizmo_space space;
    zgizmo_pivot_mode pivot;
    zgizmo_vec3 custom_pivot;
    double snap_step; /* Zero disables snapping. Metres, radians or factor. */
    double visual_scale; /* Fraction of distance * tan(vertical_fov / 2). */
} zgizmo_settings;

typedef struct {
    zwe_handle entity;
    zscene_node_t node; /* Used when a scene is supplied to the picker. */
    zgizmo_vec3 min, max; /* Object-local bounding box. */
} zgizmo_target;

typedef enum {
    ZGIZMO_LINE, ZGIZMO_CONE, ZGIZMO_QUAD, ZGIZMO_RING, ZGIZMO_CUBE
} zgizmo_shape;

typedef struct {
    zgizmo_shape shape;
    zgizmo_handle handle;
    zgizmo_vec3 origin, end; /* Line endpoints or cone base and tip. */
    zgizmo_vec3 axis[3]; /* Orthonormal quad/cube frame or ring normal at [2]. */
    zgizmo_vec3 half; /* Quad or cube half extents along axis[]. */
    double radius; /* Ring radius or cone base radius. */
} zgizmo_primitive;

typedef struct {
    zwe_handle entity, pending, parent;
    zwe_transform before, start_world, preview, next_world, next_local;
} zgizmo_entry;

typedef struct {
    zwe_world *world;
    zgizmo_entry *entries;
    size_t capacity, count;
    zwe_handle active;
    zgizmo_phase phase;
    zgizmo_handle handle;
    zgizmo_settings settings;
    zgizmo_camera camera;
    zgizmo_vec3 pivot, axis[3], facing, uniform_axis, anchor, radial;
    double size, angle;
    uint64_t baseline;
} zgizmo;

/* Keep session and backing array disjoint from each other and world storage.
 * After init, treat their fields as read-only. Serialize access on one thread.
 * Use zwe handles for edits and optional scene handles for picking geometry. */
enum zcontract_err zgizmo_init(zgizmo *, zwe_world *, zgizmo_entry *, size_t);
enum zcontract_err zgizmo_ray_from_cursor(const zgizmo_camera *, zgizmo_cursor, zgizmo_ray *);

/* Single selection replaces the set. Toggle adds/removes a single entity.
 * ZWE_ROOT clears in replace mode and is a no-op in toggle mode. The most
 * recently added entity is active, falling back to the last remaining one. */
enum zcontract_err zgizmo_select(zgizmo *, zwe_handle, bool toggle);
enum zcontract_err zgizmo_click(zgizmo *, const zgizmo_camera *, zgizmo_cursor,
                                const zscene *, const zgizmo_target *, size_t, bool toggle);
/* Box select intersects the view frustum with each target. Add mode unions
 * the results. Update the optional scene's world transforms before picking. */
enum zcontract_err zgizmo_box(zgizmo *, const zgizmo_camera *, zgizmo_cursor, zgizmo_cursor,
                              const zscene *, const zgizmo_target *, size_t, bool add);
enum zcontract_err zgizmo_pivot(const zgizmo *, const zgizmo_settings *, zgizmo_vec3 *);

/* Primitive geometry and picking share the same layout. Use an array of
 * ZGIZMO_MAX_PRIMITIVES descriptors. Hover returns NONE when no handle is hit. */
enum zcontract_err zgizmo_draw(const zgizmo *, const zgizmo_settings *, const zgizmo_camera *,
                               zgizmo_primitive *, size_t *);
enum zcontract_err zgizmo_hover(zgizmo *, const zgizmo_settings *,
                                const zgizmo_camera *, zgizmo_cursor, zgizmo_handle *);

/* Begin performs its own hit test and freezes the frame, camera and settings.
 * A miss returns NOT_FOUND. Updates publish local TRS previews by index.
 * Failed updates preserve the last preview. Cancel discards it. Commit opens
 * one world edit transaction and returns its exact status. A changed world
 * invalidates the drag. A failed commit can be followed by cancel. */
enum zcontract_err zgizmo_begin(zgizmo *, const zgizmo_settings *,
                                const zgizmo_camera *, zgizmo_cursor);
enum zcontract_err zgizmo_update(zgizmo *, zgizmo_cursor);
enum zcontract_err zgizmo_preview(const zgizmo *, size_t, zwe_handle *, zwe_transform *);
zwe_status zgizmo_commit(zgizmo *);
enum zcontract_err zgizmo_cancel(zgizmo *);

#endif
