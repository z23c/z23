/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZROADMESH_H
#define ZROADMESH_H

#include "zcity/zcity.h"
#include "znavmesh/znavmesh.h"
#include "zspline3d/zspline3d.h"
#include "zterrain/zterrain.h"
#include "ztraffic/ztraffic.h"

#define ZRM_NONE UINT32_MAX

typedef enum { ZRM_GRADE, ZRM_BRIDGE, ZRM_TUNNEL } zrm_structure;
typedef enum {
    ZRM_ASPHALT, ZRM_LANE_MARKING, ZRM_CURB, ZRM_SIDEWALK,
    ZRM_BRIDGE_DECK, ZRM_CROSSWALK, ZRM_EMBANKMENT, ZRM_TUNNEL_LINER
} zrm_surface_kind;

typedef struct {
    zs_curve centerline;
    /* Lane count is total. For two-way edges, forward_lanes occupy positive t. */
    struct zcity_road_edge edge;
    uint32_t forward_lanes;
    double lane_width, shoulder_width, curb_width, curb_height, sidewalk_width;
    /* Roll in radians, interpolated by the smoothstep of arc length. */
    double roll_start, roll_end;
    double station_step, clearance, terrain_follow, skirt_width, tunnel_height;
} zrm_segment_desc;

typedef struct { uint32_t segment; bool at_end; } zrm_arm;
typedef struct {
    zs_vec center;
    uint32_t node;
    zrm_arm arms[4];
    size_t arm_count;
    /* Curves have tangent handles this fraction of the corner chord (0..1/3].
     * Crosswalks occupy this many metres on each sidewalk-equipped approach. */
    double fillet, crosswalk_width;
} zrm_intersection_desc;

typedef struct { zs_vec position, normal; double u, v; } zrm_vertex;
typedef struct {
    uint32_t index[3], lane_id;
    zrm_surface_kind kind;
    zrm_structure structure;
} zrm_triangle;

typedef struct { zs_vec position; double distance; } zrm_waypoint;
typedef struct {
    uint32_t from, to, segment, inbound_lane, outbound_lane;
    size_t first, count;
    double length, speed_m_s;
} zrm_lane;

typedef struct {
    uint32_t segment;
    double s0, s1;
    zrm_structure structure;
    zs_vec deck, foundation; /* Pier endpoints for bridge spans. */
} zrm_span;

typedef struct {
    uint32_t segment;
    double station, width, height; /* Clear opening dimensions at the station. */
    zs_vec center; /* Opening centroid, halfway vertically from curb level to roof. */
    zs_vec outward, lateral;
} zrm_portal;

/* Bounds tree nodes hold a triangle range or two child indices. */
typedef struct {
    double min_x, min_z, max_x, max_z;
    size_t first, count, left, right;
} zrm_bounds;

typedef struct { size_t first_lane; bool start_used, end_used; double start_crossing, end_crossing; } zrm_segment_work;

/* All buffers are disjoint and caller-owned. Only counted entries are valid.
 * Bounds need up to twice as many slots as station spans plus junctions.
 * The arc scratch is reused for each segment. Work needs one slot per segment. */
typedef struct {
    zrm_vertex *vertices;
    size_t vertex_cap, vertex_count;
    zrm_triangle *triangles;
    size_t triangle_cap, triangle_count;
    zrm_bounds *bounds;
    size_t bounds_cap, bounds_count;
    zrm_lane *lanes;
    size_t lane_cap, lane_count;
    zrm_waypoint *waypoints;
    size_t waypoint_cap, waypoint_count;
    znvm_polygon *nav; /* X,Z triangles to partition into navigation tiles. */
    size_t nav_cap, nav_count;
    zrm_span *spans;
    size_t span_cap, span_count;
    zrm_portal *portals;
    size_t portal_cap, portal_count;
    zs_node *arc;
    size_t arc_cap;
    zrm_segment_work *work;
    size_t work_cap;
} zrm_output;

typedef struct {
    double height;
    zs_vec normal;
    zrm_surface_kind kind;
    zrm_structure structure;
    uint32_t lane_id;
} zrm_surface;

/* Coordinates are metres, Y up. Mouths must point toward the shared center
 * from outside the junction. Their road decks must be level at center.y.
 * On failure every output count is zero. Terrain may be null. */
bool zrm_generate_road(const zrm_segment_desc *segments, size_t segment_count,
                       const zrm_intersection_desc *junctions, size_t junction_count,
                       const ztr_grid *terrain, zrm_output *out);

/* Sample the highest drivable/walkable triangle at X,Z. Returns false at a
 * miss and leaves surface untouched. The normal is the triangle normal.
 * Shared junction pavement reports ZRM_NONE for lane_id. */
bool zrm_sample_surface(const zrm_output *out, double x, double z, zrm_surface *surface);

/* Map geometric lane limits to the traffic model's desired free-flow speed. */
bool zrm_traffic_params(const zrm_lane *lane, struct ztrf_idm_params *params);

#endif
