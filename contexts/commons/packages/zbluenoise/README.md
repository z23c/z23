# zbluenoise

Compile src/*.c with the include directory and link the math library.
The demo in app/main.c combines a sample pair, a frame shift and a dither threshold.
All storage belongs to the caller. Array capacities count elements. Pass disjoint
arrays and scalar outputs. Functions returning bool report invalid arguments
with false. Coordinates and shifts lie in [0,1).

- zbn_sobol returns the 32-bit Gray-order Sobol word for dimensions 0 through 7,
  using the Joe–Kuo direction parameters. zbn_sample mixes a seed per dimension
  and applies the Burley nested permutation. Keep the seed fixed across indices.
  Reversing bits makes each high-bit prefix transform bijectively, preserving
  elementary interval counts for every dyadic depth through 32. Dimensions 0
  and 1 give a (0,m,2) net. Higher projections retain their own t values.
- zbn_r2 starts at (0.5,0.5) and advances by the reciprocals of the plastic
  constant and its square in 64-bit modular arithmetic. zbn_shift applies
  a Cranley–Patterson rotation. Its arguments are copied before output.
- zbn_mask uses one zbn_cell and one rank per pixel in row-major order.
  It relaxes a seeded pattern with a wrapped Gaussian of width 0.8 pixels,
  removes clusters, fills voids and removes complementary clusters. For N
  pixels, select ranks below k for exactly k sites, or compare intensity
  with (rank + 0.5)/N. Generate once and reuse. Work scales as O(N²).
  Low-frequency attenuation varies with coverage, shape and seed.
- zbn_star computes exact anchored star discrepancy with n size_t entries
  of scratch. zbn_distance measures the closest wrapped pair. Both take
  quadratic time. zbn_power averages squared Fourier magnitudes divided by
  point count over integer modes rounding to a radius from 1 to 32767.
  Use pixel coordinates divided by the grid dimensions for mask subsets.
