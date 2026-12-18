// SPDX-License-Identifier: Apache-2.0
#ifndef ZNAVMESH_H
#define ZNAVMESH_H
#include <stddef.h>
#include <stdint.h>

enum {
  ZNVM_GRID = 8,
  ZNVM_SIDE = 16,
  ZNVM_POLYS = 8,
  ZNVM_VERTS = 8,
  ZNVM_TILES = ZNVM_GRID * ZNVM_GRID,
  ZNVM_NODES = ZNVM_TILES * ZNVM_POLYS,
  ZNVM_MAX_AGENTS = 512
};
typedef enum {
  ZNVM_OK,
  ZNVM_ERR_INVALID,
  ZNVM_ERR_OCCUPIED,
  ZNVM_ERR_NO_PATH,
  ZNVM_ERR_INFEASIBLE
} znvm_status;
typedef struct {
  double x, y;
} znvm_vec;
typedef struct {
  size_t count;
  znvm_vec v[ZNVM_VERTS];
} znvm_polygon;
typedef struct {
  int tx, ty;
  size_t count;
  znvm_polygon poly[ZNVM_POLYS];
} znvm_tile;
// Zero-initialize. Treat contents as private after initialization.
typedef struct {
  znvm_tile tiles[ZNVM_TILES];
  uint8_t links[ZNVM_NODES][5];
  znvm_vec centers[ZNVM_NODES];
} znvm_mesh;
typedef struct {
  size_t count;
  znvm_vec points[ZNVM_NODES + 2];
  double length;
} znvm_route;
typedef struct {
  double cost[ZNVM_NODES];
  int parent[ZNVM_NODES], corridor[ZNVM_NODES];
  bool closed[ZNVM_NODES];
} znvm_search;
typedef struct {
  znvm_vec position, velocity, preferred;
  double radius, max_speed;
} znvm_agent;
typedef struct {
  znvm_vec normal;
  double offset;
} znvm_plane;
typedef struct {
  znvm_plane planes[ZNVM_MAX_AGENTS];
  znvm_vec next[ZNVM_MAX_AGENTS];
} znvm_workspace;

// World coordinates, strictly convex counterclockwise polygons.
znvm_status znvm_attach(znvm_mesh *mesh, const znvm_tile *tile);
znvm_status znvm_detach(znvm_mesh *mesh, int tx, int ty);
znvm_status znvm_path(const znvm_mesh *mesh, znvm_vec start, znvm_vec goal,
                      znvm_search *scratch, znvm_route *route);
// Solve one snapshot. All buffers must be disjoint. Apply results
// simultaneously.
znvm_status znvm_solve(const znvm_agent *agents, size_t count, double tau,
                       double dt, znvm_workspace *scratch,
                       znvm_vec *velocities);
// Set goal-directed preference with a passing bias when progress stalls.
znvm_status znvm_seek(znvm_agent *agent, znvm_vec goal, double dt);
uint64_t znvm_digest(const znvm_agent *agents, size_t count);
#endif
