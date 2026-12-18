# zdebris

Deterministic rubble, debris and vegetation placement in ISO C23.
Caller-owned tables only. The same seed reproduces the same points.
Link the sources below; there is no separate build script.

```sh
cc -std=c23 -Iinclude \
  src/zdebris.c src/zdebris_rng.c src/zdebris_grid.c \
  src/zdebris_poisson.c src/zdebris_poisson3.c \
  src/zdebris_rubble.c src/zdebris_foliage.c \
  app/main.c -o zdebris
```

SplitMix64 expands a seed into PCG32 (XSH-RR). Placement draws from that
stream. `zdb_pcg32_seed` follows the usual stream-id initialization.

Poisson-disk sampling draws candidates in the annulus from one radius to
two radii around an active point and keeps a point only when every stored
pair is at least `radius` apart. The spatial hash is a power-of-two bucket
table supplied by the caller. Cell size is the radius, so a 3×3 or 3×3×3
neighborhood is enough. `active` needs one slot per output point.

Fracture rubble sits on the plane of the supplied normal. Piece radii follow
`size_min + (size_max - size_min) * u^exponent` with `u` in [0, 1). A larger
exponent favors smaller pieces. Two pieces are kept only when their centers
are at least the sum of their radii apart. Placement stops after `tries`
consecutive rejections. Each piece stores the unit normal and a yaw in
[0, 1).

Foliage walks caller sites in order. A site is kept when the normalized
normal has `y >= min_up`, elevation is inside `[elev_min, elev_max]`, and
moisture is inside `[moisture_min, moisture_max]`. Survivors also honor
horizontal separation on X and Z. Scale is uniform between the scale bounds.
`wind_phase` is in [0, 1) and `variant` is in 0..3.

Coordinates must stay within about `8000 * radius` of the origin so binary32
can still tell a near miss from a real collision. Capacities are 1..1024.
Bucket counts are powers of two up to 65536. `slot_cap` is at least the
output capacity. A null count pointer or overlapping buffers returns false
and writes nothing. Other rejected inputs zero the count.

Up is +Y. Use ordinary IEEE arithmetic. The demo prints three counts.

Licensed under Apache-2.0.
