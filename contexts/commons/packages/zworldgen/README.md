# zworldgen — terrain, procgen, sectors, particles

Isolated C23 commons package for seeded heightmaps, room and road
layouts, large-world sector coordinates, and a caller-owned particle
pool. No heap allocation. No function-like macros. No libm trigonometry,
so height samples match across x86_64, arm64, Windows, Linux, and macOS.

## Terrain

`zterrain_generate_chunk` writes a `size` by `size` grid of `int16_t`
heights. World vertices are `chunk * (size - 1) + local`, so the right
edge of chunk `(x, y)` is the left edge of `(x + 1, y)` bit for bit.
Each octave is integer gradient noise with fixed-point smoothstep and
bilinear interpolation. `zterrain_biome_at` maps a height to `WATER`,
`BEACH`, `GRASS`, `FOREST`, `ROCK`, or `SNOW`. `zterrain_chunk_summary`
emits one JSON object for an agent.

## World coordinates

`struct zworld_pos` stores an `int32` sector and a float local offset.
One sector is 1024 units. `zworld_pos_normalize` folds locals into that
range and refuses non-finite values and `int32` overflow.
`zworld_pos_delta` subtracts sectors in integer arithmetic, so a local
offset at `sector_x = 1000000` stays exact.

## Procgen

`zprocgen_layout_generate` fills caller-owned room and road arrays.
Rooms sit in a seeded grid and do not overlap. Each grid neighbor is
joined by an axis-aligned corridor through both room centers. Invalid
bounds and short caps fail closed.

## Particles

`struct zparticle_soa` is a fixed-capacity structure of arrays:
position, velocity, life, kind, and rgba. `zparticle_spawn` is O(1).
`zparticle_step` applies gravity and drag and swap-pops expired or
non-finite particles. A non-finite timestep fails closed and leaves
the pool unchanged.

## Tests

`tests/test_zworldgen.c` checks chunk borders, seed stability, sector
precision at 1,000,000, procgen overlap and connectivity, and a
100,000-particle step with an exact expiry count.

`zworldgen selftest` runs a small in-process proof and prints
`zworldgen selftest ok`.

## License

Apache-2.0. See `LICENSE`.
