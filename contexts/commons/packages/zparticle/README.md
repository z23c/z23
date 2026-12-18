# zparticle

A structure-of-arrays particle simulation in ISO C23 for visual effects:
sparks, explosions, exhaust plumes, smoke, rain, snow and fireworks. The
caller owns every buffer; the library allocates nothing.

Version 0.2 replaces the 0.1 `zparticle_*` preset emitter API with the
`zptc_*` API.

## Build and run

From the package directory:

```sh
cc -std=c23 -O2 -Iinclude -Isrc src/*.c tests/test_zparticle.c -lm -o test_zparticle
./test_zparticle
cc -std=c23 -O2 -Iinclude -Isrc src/*.c app/main.c -lm -o demo
./demo
```

## Use

```c
#include "zparticle/zparticle.h"

enum { n = 1024 };
static float f[9][n];
static uint8_t rgba[n][4];
static uint32_t seed[n], flags[n];
zptc_pool pool = {f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8],
                  rgba, seed, flags, 0, n};
zptc_emitter_desc jet = {.shape = ZPTC_SHAPE_CONE_JET, .direction = {0, 1, 0},
    .half_angle = 0.3f, .speed_min = 2, .speed_max = 4,
    .lifetime_min = 0.5f, .lifetime_max = 1, .size = 0.1f, .rate = 500};
zptc_emitter_state state;
zptc_emitter_seed(&state, 147);
zptc_world world = {.forces = {.gravity = {0, -9.81f, 0}}};
zptc_emit(&pool, &jet, &state, 1.0f / 60, NULL);
zptc_step(&pool, &world, 1.0f / 60, NULL);
```

## Behavior

- A death moves the last live particle into the vacated slot, so indices are
  transient. Render indices below `alive`, or in `zptc_depth_sort` order.
- A step moves, collides and ages particles, compacts the pool, then runs
  queued sub-emitter bursts. New sparks first move on the following step.
- The hit flag fires once per particle. A death burst whose children carry
  the death flag chains; the pool capacity bounds it.
- Events beyond `event_capacity` and particles beyond `capacity` are dropped.
- Collision tests the end of each step, resolves the earliest contact at its
  time of impact, then projects out any remaining overlap. A particle that
  passes completely through a thin solid within one step is not detected.
- Curl noise is a velocity field added to motion. It is the central
  difference curl of a smooth seeded potential.
- A particle whose state leaves the finite float range is retired.

## Determinism

The same binary given the same inputs produces the same `zptc_digest`. Math
library rounding and floating-point contraction can differ between builds.

Licensed under Apache-2.0.
