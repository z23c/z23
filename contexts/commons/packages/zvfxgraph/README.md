# zvfxgraph

A pure ISO C23 programmable visual-effects graph with caller-owned storage.
It provides deterministic burst and rate emitters, gravity, linear/quadratic
drag, vortices, analytic trigonometric curl turbulence, plane bounce,
color-over-life, ribbon trails, camera-depth extraction and a reproducibility
digest. The only package dependency is `zcontract/zcontract` 1.1.0.

## Storage and graph construction

Initialize `struct zvfx_graph` with disjoint arrays for nodes, particles and
ribbon points. Zero-capacity arrays may be null. Add operators with
`zvfx_graph_add_node`; their index is the prior `node_count`. The runtime fields
in `struct zvfx_node` are private after addition. Nodes are never removed, so
ribbon `node_index` values remain stable. Serialize access to a graph.

Active particles occupy the prefix of the particle array in increasing ID
order. Emission IDs are monotonic 64-bit values. Expiration uses stable
compaction and clears the unused tail. Every rejected operation preserves the
graph and output objects byte-for-byte.

## Simulation order

`zvfx_graph_step` accepts finite `0 < dt <= 1` seconds. A burst emits once on
the first step that reaches it. A rate emitter carries the exact binary64
fraction of a particle between steps. Both sample SplitMix64 only from their
node state. Sphere emission fills a volume uniformly; cone emission samples a
uniform solid angle around its direction.

Force nodes act in node order. Gravity, vortex and curl update velocity before
one semi-implicit Euler position update. Drag multiplies velocity by
`exp(-(linear + quadratic * speed) * dt)`. Curl is the analytic curl of a seeded
three-component trigonometric potential, so its divergence is zero in exact
arithmetic. Vortex swirl rotates around the normalized axis and positive radial
pull attracts toward it.

A plane is `dot(normalize(normal), position) = distance`. Penetrating particles
are projected to the surface. Incoming normal velocity rebounds with
restitution and tangential velocity is scaled by `1 - friction`. Both coefficients
must be in `[0, 1]`.

After collisions, particles whose new age reaches their lifetime expire.
Color nodes then interpolate `color0` to `color1` at `age / lifetime`. Each
ribbon node appends live particles in emission order. Points carry particle ID,
trail node index and step sequence. Trail history remains after a particle
expires. Ribbon storage is append-only; a full trail or particle array rejects
the whole step rather than dropping data.

The implementation rehearses every update in local particle storage before
committing it. Invalid numbers, arithmetic overflow and insufficient capacity
therefore cannot leave a partially advanced graph.

## Extraction and digest

`zvfx_extract_sorted` normalizes a nonzero camera forward vector and selects
particles with positive signed depth. It writes farthest-first GPU instances,
with ascending particle ID as the equal-depth tie breaker. Output conversion to
binary32 is range checked before the first write. Sorting is an in-place
heapsort and uses no auxiliary buffer.

`zvfx_state_digest` uses the `zcontract` FNV-1a-64 implementation. It hashes
counts, IDs and particle position, velocity, color, age, lifetime and size,
followed by ribbon points in insertion order. Floating values round to signed
64-bit units of 1/4096, halfway away from zero. Both signed zeros encode as
zero, and every integer is little endian. The digest is a reproducibility
checksum, not an authenticator.

## Local test

From this directory, with the sibling dependency checkout present:

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude -I../zcontract/include src/*.c ../zcontract/src/*.c \
  tests/test_zvfxgraph.c -lm -o test_zvfxgraph
./test_zvfxgraph
```

The example in `app/main.c` runs all operator kinds and prints the visible
instance count and golden digest.
