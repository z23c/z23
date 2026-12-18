# zraytrace

A C23 CPU reference ray tracer for right-handed scenes in metres, with +Y up
and linear RGB. The only backend is `ZRT_BACKEND_CPU_REF`. It uses no GPU,
hardware ray tracing, recursion or heap allocation.

## Build and run

From the package directory run

```sh
cc -std=c23 -O2 -Iinclude src/*.c app/main.c -lm -o demo
./demo
cc -std=c23 -O2 -Iinclude src/*.c tests/test_zraytrace.c -lm -o check
./check
```

## Storage and limits

Keep the caller's BVH and its borrowed array of 1–4096 triangles unchanged
while querying. Static storage is convenient for the large BVH. Use distinct
input and output storage and accurate capacities in floats. False means a
miss or invalid input. Output objects are cleared on failure. For a rejected
tile the writable range is limited to the smaller of the supplied capacity
and three times ZRT_MAX_PIXELS. Supply only the tile's capacity.

Use finite component magnitudes through 1e12, nonnegative material RGB and
F0 in [0,1]. The reference scale uses a 1e-6 m secondary offset, a 1e-15
minimum vector length and triangle double area, and a 1e-15 absolute
determinant cutoff for parallel rays. Ray intervals are closed, with
0 <= t_min < t_max <= 1e12. Use unit directions for distances in metres.
Hits carry the original triangle index, barycentric weights for B and C,
and a unit normal facing the incoming ray. Equal distances favor the lowest
index. The builder minimizes area-weighted primitive counts across eight bins per axis, with
at most four triangles per leaf.

AO returns the visible fraction of 1–256 cosine-weighted SplitMix64 samples
within a positive radius up to 1e12 m. Single-bounce reflection
uses the secondary surface's RGB as outgoing radiance or a sky gradient.
The pinhole camera takes a vertical field of view in degrees between 0 and
179, a forward vector, a nonparallel up vector and a direction toward the
light. Pixels are sampled at their centers in top-down row order, up to
1,048,576 pixels. The diffuse term combines 20% ambient visibility with
80% shadow-tested diffuse lighting.

The 138-triangle test room exercises 256 linear versus BVH queries and a
32×32 render. Its FNV-1a-64 digest over little-endian binary32 channel bytes
is `7e95e603e285add6` on the reference builds. Use ordinary
floating-point semantics. Fast math and different math libraries may change
the digest.

## Multi-bounce reference

`zraytrace/zraytrace.h` also declares the extended interface. The original
build function partitions indices in place. After 32 splits or for coincident
centroids it halves ranges, bounding traversal at 43 stack slots. Pass a
counter to `zrt_bvh_intersect` to measure primitive work.

Initialize a caller-owned path scene once per material or mesh change.
Keep its BVH, triangles and material array alive and immutable. Reflectances
and tints are in [0,1], GGX roughness in [0.02,1], and glass index in [1,4].
Glass assumes closed, outward-wound boundaries against air. GGX dielectric
models reflection alone. Each of up to eight bounces combines a uniform
emitter sample and a BSDF sample using their solid-angle densities, except
at delta glass boundaries. Roulette starts after four scatters. Use a
different seed per pixel and 1–256 samples per ray. The box test measures
root mean squared error against independent 4096-sample estimates.

Initialize the cache with a probe array, positive grid spacing and an update
weight in (0,1]. Insert linear bounce RGB at the nearest lattice point.
A full grid rejects new keys but accepts updates. Queries interpolate eight
corners, treating missing values as black, and return false without support.
Keep grid coordinates within ±2147483645. Synchronize writes externally.

Apache-2.0. See LICENSE.
