/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZNAV_H
#define ZNAV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum znav_status {
    ZNAV_OK = 0,
    ZNAV_UNREACHABLE = 1,
    ZNAV_INVALID = 2,
    ZNAV_NO_SPACE = 3
};

struct znav_vec2 {
    double x;
    double y;
};

/* Row-major cells. A zero weight is blocked; every other weight must be
 * finite and at least 1. A NULL weights pointer means uniform unit cost. */
struct znav_grid {
    uint32_t width;
    uint32_t height;
    const double *weights;
    size_t weight_count;
};

/* Per-node A* storage and a caller-owned binary min-heap. Initialize only
 * the pointers and capacities; searches overwrite the remaining fields. */
struct znav_node {
    double g;
    double h;
    double f;
    uint32_t parent;
    uint32_t parent_portal;
    uint32_t heap_index;
    uint8_t state;
};

struct znav_workspace {
    struct znav_node *nodes;
    size_t node_count;
    uint32_t *open;
    size_t open_capacity;
    size_t open_size;
};

/* Indices reference mesh.indices[first_vertex..first_vertex+vertex_count).
 * Polygons are convex. Zero polygon weight blocks the polygon. */
struct znav_polygon {
    uint32_t first_vertex;
    uint32_t vertex_count;
    double weight;
};

/* vertex_a is the left endpoint and vertex_b the right endpoint when
 * crossing from polygon_a to polygon_b. Crossing in reverse swaps them. */
struct znav_portal {
    uint32_t polygon_a;
    uint32_t polygon_b;
    uint32_t vertex_a;
    uint32_t vertex_b;
};

struct znav_mesh {
    const struct znav_vec2 *vertices;
    size_t vertex_count;
    const uint32_t *indices;
    size_t index_count;
    const struct znav_polygon *polygons;
    size_t polygon_count;
    const struct znav_portal *portals;
    size_t portal_count;
};

struct znav_mesh_path {
    uint32_t *polygons;
    size_t polygon_capacity;
    size_t polygon_count;
    uint32_t *portals;
    size_t portal_capacity;
    size_t portal_count;
};

/* Octile grid A*. Cell indices are y*width+x. Diagonal motion never cuts
 * a blocked corner. Heap ties compare f, then h, then cell index. */
enum znav_status znav_find_path_grid(const struct znav_grid *grid,
                                     uint32_t start, uint32_t goal,
                                     bool diagonal,
                                     struct znav_workspace *work,
                                     uint32_t *path, size_t path_capacity,
                                     size_t *path_count);

/* Euclidean-heuristic A* over polygon centroids. The returned portal list
 * joins consecutive polygons and is suitable for znav_smooth_path. */
enum znav_status znav_find_path_mesh(const struct znav_mesh *mesh,
                                     uint32_t start_polygon,
                                     uint32_t goal_polygon,
                                     const struct znav_vec2 *goal,
                                     struct znav_workspace *work,
                                     struct znav_mesh_path *path);

/* Cell-center visibility, including blocked endpoints and corner checks. */
bool znav_grid_line_of_sight(const struct znav_grid *grid,
                             uint32_t from, uint32_t to);

/* Greedy farthest-visible smoothing of a grid cell path. */
enum znav_status znav_smooth_grid_path(const struct znav_grid *grid,
                                       const uint32_t *path,
                                       size_t path_count,
                                       uint32_t *output,
                                       size_t output_capacity,
                                       size_t *output_count);

/* Funnel string-pulling through an oriented portal corridor. Output starts
 * with start and ends with goal. polygon_count is portal_count+1. */
enum znav_status znav_smooth_path(const struct znav_mesh *mesh,
                                  const struct znav_vec2 *start,
                                  const struct znav_vec2 *goal,
                                  const uint32_t *polygons,
                                  size_t polygon_count,
                                  const uint32_t *portal_ids,
                                  size_t portal_count,
                                  struct znav_vec2 *output,
                                  size_t output_capacity,
                                  size_t *output_count);

struct znav_agent {
    struct znav_vec2 position;
    struct znav_vec2 velocity;
    struct znav_vec2 preferred_velocity;
    double radius;
    double max_speed;
};

struct znav_obstacle {
    struct znav_vec2 center;
    double radius;
};

struct znav_crowd_config {
    double dt;
    double max_accel;
    double neighbor_distance;
    double time_horizon;
    double separation;
};

/* Simultaneous velocity-obstacle sampling and reciprocal separation. next
 * is caller-owned scratch with agent_count elements and must not alias
 * agents. A successful call commits next to agents only after projection
 * leaves every agent clear of other agents and of obstacles. When no
 * collision-free position exists, the call returns false and leaves agents
 * unchanged. */
bool znav_crowd_step(struct znav_agent *agents, size_t agent_count,
                     const struct znav_obstacle *obstacles,
                     size_t obstacle_count,
                     const struct znav_crowd_config *config,
                     struct znav_agent *next);

/* ---- Navigation mesh: area costs, live obstacles, off-mesh links ----
 *
 * An overlay on a caller-owned struct znav_mesh. x and y span the ground
 * plane and z is height. The base mesh portal convention applies: vertex_a
 * is on the left of an agent crossing from polygon_a to polygon_b. */

#define ZNAV_NAVMESH_MAX_POLYGONS 1024u
#define ZNAV_NAVMESH_MAX_VERTICES 6u
#define ZNAV_NO_POLYGON UINT32_MAX
/* A corridor step with this bit set indexes links[], otherwise portals[]. */
#define ZNAV_STEP_LINK UINT32_C(0x80000000)

enum znav_area {
    ZNAV_AREA_ROAD = 0,
    ZNAV_AREA_GRASS = 1,
    ZNAV_AREA_WATER = 2,
    ZNAV_AREA_DOOR = 3,
    ZNAV_AREA_COUNT = 4
};

struct znav_vec3 {
    double x;
    double y;
    double z;
};

/* A jump, ladder or lift. from lies in from_polygon and to in to_polygon.
 * cost is at least the straight-line distance between the two points. */
struct znav_offmesh_link {
    uint32_t from_polygon;
    uint32_t to_polygon;
    struct znav_vec3 from;
    struct znav_vec3 to;
    double cost;
    bool bidirectional;
};

struct znav_navmesh {
    const struct znav_mesh *mesh;
    const double *heights;   /* per mesh vertex; NULL means flat at 0 */
    const uint8_t *areas;    /* per polygon enum znav_area; NULL means road */
    uint16_t *blockers;      /* per polygon obstacle count; NULL: immutable */
    double area_cost[ZNAV_AREA_COUNT]; /* each finite and at least 1 */
    const struct znav_offmesh_link *links;
    size_t link_count;
    /* Filled by znav_navmesh_build. adjacency_start holds
     * polygon_count + 1 entries; adjacency holds at most
     * 2 * (portal_count + link_count) entries. */
    uint32_t *adjacency_start;
    size_t adjacency_start_capacity;
    uint32_t *adjacency;
    size_t adjacency_capacity;
    /* Set by znav_navmesh_build: true only after it succeeds. Queries
     * reject an unbuilt mesh. */
    bool built;
};

struct znav_corridor {
    uint32_t *polygons;
    uint32_t *steps;    /* steps[i] leads polygons[i] to polygons[i + 1] */
    size_t capacity;    /* elements available in each array */
    size_t count;       /* polygons in the corridor */
};

/* Validates geometry, areas, costs, portal orientation and links, then
 * builds the adjacency table. Rebuild after changing anything but blockers.
 * A failed call leaves nav unbuilt. */
enum znav_status znav_navmesh_build(struct znav_navmesh *nav);

/* Polygon containing point in the ground plane; the one nearest in height
 * when floors overlap. Blocked polygons are still located. */
uint32_t znav_mesh_locate(const struct znav_navmesh *nav,
                          const struct znav_vec3 *point);

/* Adds or removes one obstacle on a polygon. False when blockers is NULL,
 * the polygon is out of range or the count would under- or overflow. */
bool znav_mesh_block(struct znav_navmesh *nav, uint32_t polygon, bool blocked);

/* Applies znav_mesh_block to every polygon that a disc overlaps and returns
 * how many changed. Undo with the same disc and blocked == false. */
size_t znav_mesh_mark_obstacle(struct znav_navmesh *nav,
                               const struct znav_vec2 *center, double radius,
                               bool blocked);

/* Weighted A* from the polygon under start to the polygon under goal. The
 * workspace needs one node and one heap entry per polygon. Every failure,
 * including ZNAV_NO_SPACE, leaves corridor->count at 0; a capacity of
 * polygon_count always suffices. */
enum znav_status znav_mesh_find_corridor(const struct znav_navmesh *nav,
                                         const struct znav_vec3 *start,
                                         const struct znav_vec3 *goal,
                                         struct znav_workspace *work,
                                         struct znav_corridor *corridor);

/* Taut polyline through a corridor, including both ends of every off-mesh
 * link used. ZNAV_UNREACHABLE when a corridor polygon is now blocked,
 * ZNAV_INVALID when corridor->count is 0 or exceeds its capacity. On
 * ZNAV_NO_SPACE, output_count is the required capacity. */
enum znav_status znav_funnel_pull(const struct znav_navmesh *nav,
                                  const struct znav_vec3 *start,
                                  const struct znav_vec3 *goal,
                                  const struct znav_corridor *corridor,
                                  struct znav_vec3 *output,
                                  size_t output_capacity,
                                  size_t *output_count);

/* ---- Reciprocal half-plane crowd avoidance ---- */

#define ZNAV_CROWD_MAX_AGENTS 128u

/* Same ownership, commit and failure contract as znav_crowd_step, for at
 * most ZNAV_CROWD_MAX_AGENTS agents. Each agent solves for the velocity
 * near its preferred velocity, inside one half-plane per nearby agent and
 * obstacle. A constrained or jammed agent aims to one side of its preferred
 * velocity to break ties. config->separation is not used. */
bool znav_crowd_step_orca(struct znav_agent *agents, size_t agent_count,
                          const struct znav_obstacle *obstacles,
                          size_t obstacle_count,
                          const struct znav_crowd_config *config,
                          struct znav_agent *next);

#ifdef __cplusplus
}
#endif

#endif /* ZNAV_H */
