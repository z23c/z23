# zphysicslod

A caller-owned rigid-body LOD manager for open worlds. A world supports
2,048 bodies and 4,096 distance constraints. It works with spheres,
axis-aligned boxes, and vertical capsules.

## Driving a world

1. Allocate a `zpl_world`, a `zpl_scratch`, and a disjoint body array. Fill the
   array and pass all three to `zpl_init` with a configuration from
   `zpl_defaults`. Use stable array indices as handles. Static bodies provide
   contacts and anchors and are excluded from tier counts.
2. Update the simulation governor and call `zpl_step` once per fixed tick with
   the observer position, governor, and configured time step. Use `zpl_focus`
   to classify at a new observer position without advancing the simulation.
3. Apply an impact with `zpl_impulse` or notify the manager of an external
   disturbance with `zpl_wake`. Use `zpl_set_body` for body updates and
   `zpl_set_constraints` to replace the ordered constraint list. Pass a
   non-null array and a zero count to remove all constraints.
4. Read tier counts and `solver_work_units` from `world.telemetry`. A work
   unit represents one solver body integration, one body or constraint
   processed per solver iteration and substep, or one capsule fallback pair
   check. The metric excludes broadphase, proxy integration, classification,
   and sleeping bodies.

`FULL` advances every base tick, 60 Hz by default. `REDUCED` batches two to
four ticks per solve with a lower iteration count. A component catches up any
pending reduced steps when its cadence changes. Distance bands retain the
previous tier between entry and exit radii. The governor narrows the full-tick
band toward the hero radius and reduces the mid-range iteration budget as
frame pressure rises. Swept bounds connect interacting bodies so they solve
together at the faster tier.

`PROXY` advances ballistically and rests at the configured support height.
The default support is the world floor plus the shape's vertical extent.
Provide a per-body centre height for raised proxy surfaces. Distant proxies
advance independently until their swept bounds reach a solver body, static
obstacle, or sleeping island. A distance constraint promotes a proxy to at
least `REDUCED`, including when its other endpoint is static. Classification
preserves the original body exactly. The solver subdivides high-travel steps
near obstacles. If a solve requires more than
128 substeps, the tick fails with the previous world state intact.

Touching dynamics and distance constraints form deterministic sleeping
components. An island with support, or in zero gravity, sleeps after all its
bodies stay below the kinetic energy threshold for the configured number of
ticks. Sleeping nodes do no integration, solver, or internal contact work. A
fully sleeping world takes a constant-time tick. Mixed worlds still stage and
query body bounds for incoming impacts. A wake traverses the sleeping
component immediately and preserves each member's physical state. An impulse
changes only the struck member's velocity. A moving shape can also wake an
island during the swept overlap pass.

The API returns false for invalid inputs, out-of-range values, or exhausted
capacity without changing the world or its body array. Scratch storage is
temporary. Position, velocity, and observer components are bounded at
`1e12` in world units.

## Reproduce

```sh
./build/bin/z23-capsule check zphysicslod --root=.
./build/bin/z23-lint check-zcode-package-registry
```

The capsule tests and demo run the same 256-body scene. They check the settled
stack, impulse propagation, proxy promotion, distance hysteresis, and pressure
shedding. The tests also cover failure atomicity, static anchors, static wall
impacts, and proxy projectiles waking sleeping islands. The test pins a 64-bit
digest of quantized poses, velocities, tiers, and solver work.
