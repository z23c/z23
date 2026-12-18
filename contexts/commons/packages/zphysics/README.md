# zphysics

A standalone ISO C23 library with a fixed-orientation API and a separate
rigid-body solver. Both use caller storage and bounded automatic scratch.
Link with `-lm`. No step allocates heap memory.

## Using the solver

Include `zphysics/zphysics.h`. Zero-initialize bodies, then set positions and
shape dimensions. Spheres use radius, boxes use half-extents, and capsules
use radius plus half the length of their vertical center segment. Set motion
to `ZPHYSICS_DYNAMIC` and supply positive inverse mass for moving bodies.
Static bodies and bodies of zero inverse mass stay fixed. Set sleeping to
suspend integration. An impulse or penetration correction wakes a dynamic
body. The caller decides when to put it back to sleep.

Supply finite values at ordinary simulation scales, positive radii and box
extents, nonnegative half-heights, friction and damping, and restitution and
Baumgarte factors in [0,1]. Pass valid arrays and output pointers. Arrays
with zero count may be null. Use a constant positive dt and iteration count.

Each step adds gravity, divides velocity by (1 + damping × dt), and advances
position. Each iteration visits pairs in deterministic order, applies
normal impulses with the smaller restitution and Coulomb friction with the
geometric mean coefficient, and removes the Baumgarte fraction of overlap
in proportion to inverse mass. Distance constraints follow in supplied order.
They cancel relative radial speed and correct the same fraction of length
error. Invalid indices, self-links and negative lengths are skipped.
Nonpositive dt or zero iterations leaves the scene unchanged.

## Contacts and rays

Sphere pairs, box pairs, sphere–box and capsule–sphere work in either order.
Other pairs return false. Touching counts as contact. The unit normal points
in the separation direction for the second body. Tied axes prefer X, Y, Z.
The representative point is the overlap center for boxes, the closest box
face point for sphere–box, or midway between opposing round surfaces.

Raycasts cover all three shapes, including sleeping and static bodies.
Distances are measured in world units. Zero direction misses. Starting in
or on a body returns distance zero with normal opposite the ray. Equal
distances select the lowest index. Query misses leave output untouched.

For up to 32 bodies the legacy step visits every pair. Above 32 it indexes
centers in a hashed grid with about 49 KiB of stack scratch. Oversized
objects have a separate bucket. Each row rechecks nearby cells after
corrections and finishes by direct scanning in crowded cells. Pairs follow
index order within each 8,192-body tile of second indices. Larger arrays
can have a different contact order from the original solver. The legacy
body layout and standalone build of `src/zphysics.c` still work.

## Sweep and prune

The same header declares the broad phase. Supply `capacity` bounds and order
entries plus `pair_capacity` pairs. Fill each world-space min and max triplet
and call `zphys_sweep(&bp, count)`. On success the first `bp.count` entries
are exactly the inclusive three-axis overlaps, each once with a < b.
Failure clears the count. Grow storage and retry on overflow.

The sweep chooses the axis with the largest span relative to total interval
width, heap-sorts indices with index tie breaks and rejects disjoint intervals
on the other axes. Time is O(n log n + k) for k projected comparisons,
including early exits recorded in `checks`. Dense projections can still be
quadratic. The legacy grid can also degrade to quadratic work.

## Rigid bodies

The same header declares the rigid solver. Zero-initialize a `struct zphys_world`
and its bodies. Assign the following arrays before the first step.

* Set `bodies`, `count` and one `nodes` entry per body.
* Supply the sweep storage above. The step fills the bounds.
* Set `cache.current` and `cache.scratch` to separate manifold arrays of
  `cache.capacity` entries each. Allow one per broad-phase pair, including
  static pairs. The pointers exchange roles on success. Keep indices,
  shapes and cache together across steps. Clear `cache.count` before changing
  indices, count or shapes or teleporting bodies.

Set `quat[0] = 1` for identity, or supply a unit (w,x,y,z) rotation. Choose
positive `inv_mass` for moving bodies, then call the matching
`zphys_body6_set_box_inertia`, `zphys_body6_set_sphere_inertia` or
`zphys_body6_set_capsule_inertia` helper. These also set shape and dimensions.
Use box half-extents, sphere radius or capsule radius and local Y segment
half-length. The formulas assume uniform solid density. Set `is_static` or
zero inverse mass for fixed bodies.

Call `zphys_step6(&world, settings)` at fixed dt. False indicates invalid
step duration, iteration count, bounds or storage. Derived bounds and scratch
may change on failure, but no integration or impulse is applied. Contacts are
sampled before motion. Gravity and damping update velocities before cached
impulses and solver iterations. The solver uses up to four face corners,
normal bias above `world.slop`, two tangents projected onto the friction
disk, and both bodies' rotated inverse inertia. The cache matches by index
pair, face and corner, discarding incompatible normals. World angular
velocity drives a normalized exponential rotation. The integrator preserves
world angular momentum across that rotation up to rounding. It approximates
free precession over each finite step.

Sphere pairs and spheres against axis-aligned boxes use round contacts.
Rotated boxes and capsules use enclosing world-axis boxes for contacts,
so they can collide early and produce approximate torques. These proxies
do not affect the inertia tensors. Both solvers use discrete collision
detection. Fast motion can tunnel. Replay requires the same body order,
build settings and floating-point behavior.

Dynamic contacts connect islands. Fixed supports never join two islands.
Set `linear_energy` and `angular_energy` to per-body kinetic energy limits
and `sleep_delay` to seconds above zero to enable sleep. A whole island
must stay quiet for that interval. Sleeping contacts skip solver iterations.
Call `zphys_body6_wake(&world,index)` to wake the last computed island
immediately, including when removing a support. An impulse at a world point
wakes its target and propagates on the next contact build.

## Run locally

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zphysics.c -lm -o test_zphysics
./test_zphysics
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
./demo
```

The demo retains the 1,200-step legacy scene and its reference digest
`50e25e071ff2b48e`. It then reports mean process CPU time across 500 sweeps
of 1,000 unit boxes in a seeded 50-unit cube, moving one box each sweep.
Timing covers sorting and pair generation only. The tests compare randomized
overlaps with exhaustive enumeration and check a 1.5 ms mean sweep budget.
