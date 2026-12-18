# znav

Deterministic two-dimensional navigation in pure ISO C23. The package has no
dependencies beyond the C standard library and libm, performs no heap
allocation, and keeps every search and crowd buffer under caller ownership.

## Grids

`znav_grid` stores row-major cell weights. Zero is blocked, one is ordinary
floor, and larger values make a cell more expensive to enter. Searches use
four-way Manhattan or eight-way octile A*. Diagonal steps cannot cut blocked
corners. Open-set ties compare `f`, `h`, then the cell index, so identical
inputs produce identical paths. `ZNAV_UNREACHABLE` is distinct from invalid
arguments and insufficient output storage.

`znav_smooth_grid_path` greedily keeps the farthest visible cell.
`znav_grid_line_of_sight` uses a supercover walk and rejects corner cutting.

## Polygon meshes

A mesh contains convex polygons, a shared vertex-index array, and portals.
Each portal names its two polygons and the left/right endpoints when crossed
from `polygon_a` to `polygon_b`. `znav_find_path_mesh` runs deterministic A*
over polygon centroids with a Euclidean heuristic and returns the polygon and
portal corridor. `znav_smooth_path` applies funnel string-pulling to that
corridor and emits world-space waypoints.

Both searches require one `znav_node` and one heap entry per cell or polygon.
The caller initializes workspace pointers and capacities; the search manages
open, closed, parent, and portal-parent state in place.

## Crowds

`znav_crowd_step` evaluates a fixed deterministic set of candidate velocities
against velocity obstacles, adds reciprocal separation, limits acceleration,
and integrates all agents from the same snapshot. Circular obstacles and
agent-agent overlap projection provide a local safety pass. A step succeeds
only when that pass leaves every agent clear of other agents and obstacles.
An impossible pinch, with no collision-free position, returns false and
leaves the agents unchanged. Stable candidate ordering selects a common
passing side in head-on encounters. This is local steering, not a global
guarantee against congestion in an impossible space.

`next` must have `agent_count` elements and must not alias `agents`. A false
return leaves the agent array unchanged. All positions, velocities, radii,
and configuration values must be finite; distances, speeds, radii, and the
time step must be positive where applicable.

## Navigation mesh

`struct znav_navmesh` overlays a `znav_mesh` with per-vertex heights, per
polygon area types (road, grass, water, door), obstacle counts and off-mesh
links, for at most 1024 polygons of 3 to 6 vertices. x and y are the ground
plane and z is height. Call `znav_navmesh_build` once: it validates the
geometry and portal orientation and fills the caller's adjacency table.

`znav_mesh_locate` scans the polygons. `znav_mesh_find_corridor` runs A* with
cost equal to distance times polygon weight times area cost, travelling
between portal midpoints. The corridor is therefore near-shortest; it is not
proven optimal. `znav_funnel_pull` returns the taut path inside that corridor,
touching corners exactly, with no clearance for agent radius.

`znav_mesh_block` and `znav_mesh_mark_obstacle` count obstacles per polygon.
They block whole polygons; they do not cut geometry. A corridor that crosses
a newly blocked polygon is rejected as unreachable, so search again.

## Half-plane crowd avoidance

`znav_crowd_step_orca` handles up to 128 agents. Each agent keeps the velocity
nearest its preferred one within a reciprocal collision-cone half-plane per
nearby agent (16 nearest) and circular obstacle (16 nearest). Constrained
agents turn to the same side to break symmetry. The same overlap projection
and all-or-nothing commit as `znav_crowd_step` follow. It is local steering:
it has no global plan and cannot promise that every crowd or doorway clears.
The tests cover a 64-agent head-on crossing and six agents using one doorway.

## Status and errors

`ZNAV_OK` reports success, `ZNAV_UNREACHABLE` a valid query with no route,
`ZNAV_INVALID` malformed arguments, geometry, or an overflowing path cost,
and `ZNAV_NO_SPACE` a short path output buffer. Search scratch must cover the
complete grid or mesh.
On `ZNAV_NO_SPACE`, path counts report the required storage when known.
The exception is `znav_mesh_find_corridor`, which leaves `corridor->count` at
0 on every failure.

## Build and test

```sh
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -I include src/*.c tests/test_znav.c -lm
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -I include src/*.c app/main.c -lm
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -I include src/*.c tests/test_znav.c -lm
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -I include src/*.c app/main.c -lm -o znav
./znav selftest
```

## License

Apache-2.0. See `LICENSE`.
