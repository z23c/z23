# zmultigrid

A caller-owned C23 pressure solver and two-dimensional particle demo.
Compile from this directory with the system math library.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zmultigrid.c -lm -o test
./test
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o splash
./splash
```

The second-order negative Laplacian uses cell centers on a unit square
(8 through 128 per axis) or cube (8 or 16). Use power-of-two side lengths.
ZMG_FIXED sets zero boundary values. ZMG_FLUX sets zero normal derivatives,
requires a mean-free load and removes the constant pressure mode.
Four red-black relaxation sweeps flank each coarse correction. Restriction
is volume-scaled transpose interpolation. Each V-cycle does linear work
over a geometric series of cell counts. W-cycles revisit each child twice.

Supply distinct arrays and size scratch with the matching query in doubles.
A zero size indicates invalid geometry. Check boolean results before using
outputs. A numerical failure may leave partial results.

Particle positions span the unit square. Mass must be positive. The two
rows of c store velocity gradients. Quadratic weights transfer each velocity
component on its own face lattice. A flip fraction of zero gathers the
updated velocity directly. One adds the gathered change to particle velocity.
Disable affine transfer on both passes for plain PIC.

The stepper reserves a one-cell particle margin and clamps midpoint and final
positions there. Gravity acts on supported vertical faces. Pressure impulse
projects the entire closed box including empty cells, with impermeable walls.
This simplified splash has no explicit air interface or surface tension.
The reported divergence is the largest absolute cell divergence after projection.
The replay checksum covers native floating-point bytes on the same build.
It has no cryptographic role.

Licensed under Apache-2.0.
