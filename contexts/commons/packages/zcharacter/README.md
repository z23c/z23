# zcharacter

A zero-dependency ISO C23 kinematic capsule controller and avatar appearance
rig. All objects and obstacle arrays belong to the caller; the package performs
no dynamic storage management.

## Controller

`struct zchar_controller` stores configuration and simulation state together.
`zchar_controller_init` installs a standing capsule with walking, running,
jumping, gravity, slope, step, coyote-time and jump-buffer defaults. The
position is the bottom center of a vertical capsule in a Y-up world, and height
includes both hemispherical caps. A valid height is at least twice the radius.

```c
struct zchar_controller controller;
struct zchar_input input = {0};
struct zchar_world world = {boxes, box_count, planes, plane_count};
zchar_controller_init(&controller, 0.35, 1.8);
input.move[0] = 1.0;
input.run = true;
bool advanced = zchar_step(&controller, &input, &world, 1.0 / 60.0);
```

The world contains caller-owned AABBs and planes. For a plane,
`dot(normal, point) = offset`, its normal points into free space, and its solid
half-space lies behind the normal. Plane normals need not be normalized. AABBs
use inclusive minimum and maximum bounds. At most 1024 obstacles of each kind
are accepted.

`zchar_step` uses deterministic substeps and deepest-contact collide-and-slide
resolution. It supports flat ground, walkable slopes, steep-slope sliding,
ground snapping, low step climbing with capsule clearance checks, walls and
ceiling bonks. Walkable ground has an upward normal no farther than
`max_slope_deg` from vertical. Coyote time permits a jump just after leaving a
ledge; jump buffering permits a press just before landing. The state enum is
`ZCHAR_IDLE`, `ZCHAR_WALK`, `ZCHAR_RUN`, `ZCHAR_JUMP`, `ZCHAR_FALL`,
`ZCHAR_SLIDE` or `ZCHAR_CROUCH`.

Use a fixed timestep and a stable obstacle order for replay. A tick may use at
most 64 substeps, each traveling no more than half a radius, and at most eight
contact resolutions per substep. Excessive motion, unresolved penetration,
non-finite values and invalid arguments return false without changing the
controller. `dt` is a normal positive value in `[DBL_MIN, 0.25]`; subnormal
values are rejected. The implementation uses double-precision
floating point; bit-for-bit replay across different floating-point environments
requires matching arithmetic and math-library behavior.

## Avatar rig

An avatar has global scale/color traits and up to eight unique named equipment
or cosmetic slots. Slot and item names contain 1..23 ASCII letters, digits,
underscores or hyphens. Slots are kept in bytewise name order, independently of
insertion order. Each slot has its own scale and RGBA color. Scales are finite,
positive and at most 1000.

`zchar_avatar_digest` computes FNV-1a/64 over a canonical field encoding. It
includes names, slot kinds, colors and scales quantized to millionths; it never
hashes pointers, native floating-point representations or struct padding. Zero
is the invalid-avatar result. A computed zero digest is mapped to one.

## Demo and verification

From this directory:

```sh
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zcharacter.c \
  tests/test_zcharacter.c -lm -o /tmp/test_zcharacter_clang
/tmp/test_zcharacter_clang
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zcharacter.c \
  app/main.c -lm -o /tmp/zcharacter_clang
/tmp/zcharacter_clang

gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/zcharacter.c tests/test_zcharacter.c -lm \
  -o /tmp/test_zcharacter_gcc
/tmp/test_zcharacter_gcc
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/zcharacter.c app/main.c -lm -o /tmp/zcharacter_gcc
/tmp/zcharacter_gcc
```

The demo walks, runs, climbs a low step, jumps beneath a ceiling and customizes
an avatar, printing the final simulation state and appearance digest.

Apache-2.0. See [LICENSE](LICENSE).
