# znavmesh

Compile `src/znavmesh.c` with C23, binary64 doubles and `-Iinclude`.
It includes the three internal implementations. Storage, scratch and output
buffers belong to the caller. Keep them disjoint. Tests link with `-lm`.

## Streaming and routing

Zero-initialize a mesh. Each 16 m square tile starts at (16 tx, 16 ty)
with tile coordinates in [-1000000, 1000000]. Supply one to eight strictly
convex CCW polygons of three to eight world-space vertices. Do not repeat
the first vertex. Interiors must be disjoint. Use matching coordinates
on seams. Exact collinear edge overlaps of positive length become portals.
For a finite-radius traveler, supply geometry inset for the required clearance.

The direct-mapped 8 by 8 window indexes each coordinate modulo eight.
Detach the previous occupant before reusing a slot. Attach validates first
and stitches only the tile and its four neighbors. Eviction removes reciprocal
links. Both operations take constant work in the size of the streamed world.
Serialize mutations against queries. Use independent scratch per query.

Pass start and goal by value to `znvm_path`. A* scores Euclidean distances
via vertex-average cell centers and uses straight-line distance to the goal
as its lower bound. Ties use stable slot order. The funnel minimizes length
inside that corridor, including its boundary. Other corridors can have
different geometric lengths. A missing route clears the waypoint count.

## Crowd integration

Fill up to 512 agents from one snapshot. Set preferred velocities directly
or use `znvm_seek` for goal seeking with a shared passing side when slowed.
Call `znvm_solve` once, then apply all velocities simultaneously for dt seconds.
Use 0 < dt <= tau. Supported time, radius and speed limits are [1e-6, 1e6].
Vector components must be finite with magnitude at most 1e8.

Each agent minimizes squared deviation from its preference inside the speed
disk and reciprocal half-planes. Infeasibility leaves output untouched.
Replan on failure. Separation assumes initially disjoint discs, reciprocal
participation and constant velocity during each step. Static boundaries
and nonparticipating obstacles need separate constraints. Local avoidance
alone cannot guarantee progress in every layout.

`znvm_digest` is a noncryptographic replay checksum of ordered agent field
bits, including signed zero and excluding padding. Invalid input returns zero.
