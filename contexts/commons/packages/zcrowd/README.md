# zcrowd

C23 steering for small, ordered crowds. The caller supplies all storage.
The library uses the standard math library and has no external dependencies.

```sh
cc -std=c23 -O2 -Iinclude src/zcrowd.c app/main.c -lm -o demo
cc -std=c23 -O2 -Iinclude src/zcrowd.c tests/test_zcrowd.c -lm -o test_zcrowd
./demo
./test_zcrowd
```

## Coordinates and input

- Formation slots use consecutive XY pairs. Heading zero faces +X. A line runs
  across the heading, a wedge starts at its tip, a grid fills front to back,
  and a ring starts on the heading and proceeds counterclockwise. Spacing is
  positive. The ring uses chord spacing. Excessive float rounding rejects a layout.
- Flow samples are row-major XY pairs with the first sample at the origin.
  Grid size and cell size are positive. Coordinates clamp to the edges before
  interpolation. A zero vector has no direction and is rejected.
- Provide finite values, positive radii, sensing distance, horizon and step
  duration, and nonnegative weights and speed limits. Set preferred velocities
  before each step. For goal seeking, use the displacement to the target
  divided by the desired arrival time. The library caps the speed.

## Stepping

Each agent predicts collisions using speed-limited preferred velocities.
Isolated pairs split a tangent correction. Multiple conflicts bias travel to
the right to circulate around congestion. Separation acts across groups.
Alignment uses mean relative velocity and cohesion uses mean displacement
within the same group. Steering calculations use double precision.

Pair constraints limit closing speed, then a bounded symmetric projection
repairs residual or initial penetration. Position repair is independent of the
speed cap. This local heuristic does not plan paths around obstacles or promise
arrival in arbitrary congestion. Use short time steps. Work is quadratic in
agent count per solver pass.

Use distinct, nonoverlapping agent and scratch arrays of equal length.
On success both contain the next state. On rejection agents stay unchanged,
and separate scratch or other writable output is cleared. Null outputs,
overlapping agent buffers and unrepresentable buffer lengths are left alone.
Counts are positive. Numeric overflow or unresolved penetration rejects a step.

The digest hashes each agent in array order using FNV-1a-64 over its eight
binary32 fields and group ID in declaration order, least significant byte
first, without padding. It gives zero for null, empty or malformed input.

Apache-2.0. See LICENSE.
