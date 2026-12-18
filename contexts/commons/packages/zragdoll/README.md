# zragdoll

An Apache-2.0 ISO C23 library for humanoid ragdolls and inverse kinematics,
with particle chains and breakable fragment graphs. It needs only the C math
library. The caller owns all storage and no function allocates.

## Build and run

From the package directory run

```sh
cc -std=c23 -O2 -Iinclude src/*.c app/main.c -lm -o demo
./demo
cc -std=c23 -O2 -Iinclude src/*.c tests/test_zragdoll.c -lm -o test_zragdoll
./test_zragdoll
cc -std=c23 -O2 -Iinclude src/*.c tests/test_zrag_graph.c -lm -o test_graph
./test_graph
```

## Ragdoll

Include `<zragdoll/zragdoll.h>`. `zrg_init` stands a figure about 1.7 m tall
on a floor: 16 named joint points connected by 15 bones, with six hidden
braces for the shoulders and hips. Units are metres and seconds, +Y is up,
and the figure faces +Z with its left side toward +X.

`zrg_step` runs eight XPBD substeps. It holds bone lengths, limits swing of
the spine, neck, shoulders and hips, limits shoulder-to-hip twist, and keeps
elbows and knees as one-way hinges. Point joints carry no roll of their own,
so each hinge axis is state: it follows its upper limb and drifts toward the
body's left direction. The floor and the borrowed boxes are collision solids
for joint spheres, with friction and restitution. Fast joints can pass
through thin boxes. Bones themselves do not collide.

`active_strength` drives bones toward the rest directions, facing the way the
hips face, and damps their relative motion. The correction is a pair of equal
and opposite moves in world axes. It is a posture assist, not a balance
controller that plans foot placement or respects motor torque limits.

The tests apply blast impulses and require bone error below 2 mm and hinge
angles within 0.03 rad of their range. Those are measured bounds for those
scenes, not guarantees for every input. `zrg_digest` is bit-exact for the
same binary and inputs; other compilers or targets may differ.

## Inverse kinematics

`zrg_ik_two_bone` is the closed-form limb solve with a pole point.
Unreachable targets are clamped. `zrg_ik_fabrik` solves up to 16 bones with a
limit on the bend between neighbours. It reports the remaining tip error.
A tight bend limit can leave a reachable target unmet.

## Particle chains

`<zragdoll/zragdoll.h>` also declares the `zrag_`
API. Supply 1 to 32 nodes and a joint array.
Initialize all fields. Set previous positions equal to current positions for
a stationary start, or subtract the desired velocity times the fixed step
in seconds. Zero inverse mass pins a node. Gravity is a three-component
acceleration in world coordinates. Positive Y points up.

Each Verlet step projects joint lengths and world-space swing cones using
inverse mass weights in double precision. Reference axes must have length
within 1e-6 of one. Use a cosine of -1 for unrestricted swing. Each pass
also places dynamic spheres above the floor. Contact removes vertical motion
and retains 75% of horizontal motion for the next step. Velocity reports
the resulting motion per second. Increase the pass count for longer chains.
Finite passes give approximate constraints and incompatible pins or floor
limits can leave residual error.

Blend before stepping to steer the pose. A physics weight of zero copies
the animated pose into both positions and stops motion. One preserves the
entire physical state. Intermediate weights interpolate both positions and
scale velocity, including for pinned nodes.

## Fracture

Provide 1 to 1024 fragments. Each undirected bond has distinct endpoints
and finite nonnegative strength. Stress equals impulse magnitude times
`max(0, 1 - distance / radius)` using distance to the bond midpoint. Only
strictly greater stress breaks a bond. The count covers newly broken bonds.

Recompute islands after changes. Breadth-first traversal assigns consecutive
IDs starting at zero in order of smallest fragment index. Every fragment in
an island without an anchor counts as detached. The traversal scans the bond
list per fragment and uses one bounded queue.

Use separate arrays of the declared counts and distinct output counters.
Bond and joint pointers may be null when their counts are zero. Centers,
anchors and island IDs each have one entry per fragment. On failure the call
returns false, clears supplied count outputs and preserves caller state.
