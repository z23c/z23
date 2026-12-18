# zshallow

A first-order finite-volume solver for depth-averaged free-surface flow on a
square grid with fixed terrain and reflecting walls. All storage belongs to
the caller. The package uses SI units, binary64 arithmetic and the
HASH_PQ_ONLY policy. The replay checksum has no cryptographic role.

## Grid and update

Supply separate arrays for bed elevation, cells and scratch, each of length
nx times nz. Index (i,j) is j*nx+i. The center is ((i+0.5)dx,(j+0.5)dx).
Depth h is nonnegative. hu and hv are depth times velocity along x and z.
Dry cells have zero momentum. Use zshw_limit before each zshw_step. The
limit is 0.45 dx divided by the maximum of max(|u|,|v|)+sqrt(g h).
An entirely dry domain admits any finite positive time step. Invalid input
or arithmetic failure leaves the grid unchanged. Scratch may be overwritten.

At a face, truncate each water column at the higher bed and retain its
velocity. Use symmetric wave bounds ±a with a the largest reconstructed
normal speed plus celerity on either side. The outward mass flux is
((a+uL)hL - (a-uR)hR)/2 in face coordinates. Reversing the face reverses
this flux. For each opposite pair the outgoing coefficients are nonnegative
and sum to at most the global speed bound. Each reconstructed depth is at
most the original depth, so four faces remove at most 0.9 h per step.
After the update, a cell no deeper than 1e-12 m is set exactly dry, with
zero depth and momentum. This changes depth by at most 1e-12 m per cell per step.

The normal pressure term after bed correction is g(hR²-hL²)/4 relative
to the cell's own hydrostatic pressure. That reference pressure cancels
between opposite faces. Equal reconstructed surfaces at rest give zero
flux even at an exposed shore. Use smaller cells to reduce numerical
diffusion. The model excludes breaking waves and vertical fluid motion.

## Interaction

zshw_wake adds a linearly tapered velocity impulse inside a disk without
changing depth. zshw_sample bilinearly interpolates elevation and velocities
(dry velocity zero), using constant extension from edge centers to walls.
The upward normal comes from the same patch's elevation derivatives.

zshw_buoyancy clips each upright world-space voxel to the local water
column and applies upward displaced weight at the submerged centroid.
Drag uses relative point velocity, including rotation, with effective area
equal to immersed volume divided by voxel height. Spin resistance scales
with displaced mass times footprint area and squared angular speed.
Supply transformed voxel centers each frame. The caller integrates body
weight and motion and can inject the resulting wake separately.

## Qualification

From this directory run

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zshallow.c -lm -o test_zshallow
./test_zshallow
```

Use app/main.c as the entry point for a wake demonstration. The tests
measure a still lake, a split pulse, closed volume, shoreline advance,
damped draft and repeatable state digests. For matching replay use the
same floating-point environment and math library.
