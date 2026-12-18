# zdecal

A C23 mesh decal projector and fixed-capacity instance pool. The caller supplies
distinct, correctly sized input and output storage. Link with the C math library.

## Projection

Give the projector three orthonormal axes and positive half-extents in right,
up, forward order. Squared axis lengths and pairwise dot products have a
tolerance of 1e-5. Triangle winding determines the world normal. Degenerate
faces and faces whose normal dotted with negative forward is below the cutoff
are skipped. The cutoff ranges from zero to one, inclusive.

Six Sutherland–Hodgman passes in double precision clip each triangle in local
space. The resulting polygon has at most nine vertices, or 21 output vertices
as a triangle fan. Local right and up map from negative to positive extent
onto [0, 1]. The signed normal bias moves the surface after UV calculation,
so biased positions can lie outside the box.

Supply a nonempty vertex buffer. An empty intersection succeeds with count
zero. Bad inputs, nonfinite data, unrepresentable positions or insufficient
capacity yield false and zero the supplied count and vertex buffer.

## Pool

Initialize with a nonempty instance array. Spawns cycle through slots in
insertion order, even when a later slot has expired. IDs start at one and
skip zero on wrap. Lifetime is positive and fade duration lies between zero
and lifetime. Opacity falls linearly during the final fade interval. A zero
fade keeps full opacity until expiry. Step by a finite nonnegative number of
seconds to retire expired instances and count survivors.

A rejected initialization clears the pool descriptor. Rejected spawns and
steps clear their scalar output and leave pool state unchanged.

## Example and tests

From this package directory:

```sh
cc -std=c23 -Iinclude src/zdecal.c app/main.c -lm -o demo
./demo
cc -std=c23 -Iinclude src/zdecal.c tests/test_zdecal.c -lm -o test_zdecal
./test_zdecal
```

The test hashes individual binary32 fields and unsigned words in low-byte
first order, excluding structure padding. Expected FNV-1a-64 digest on the
tested Clang and GCC builds is `c8f88e4674364573`.

Licensed under Apache-2.0.
