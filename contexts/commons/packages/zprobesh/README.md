# zprobesh

Diffuse lighting from a regular 3D grid of order-two real spherical harmonics.
All storage belongs to the caller. Functions return false on invalid inputs
or nonfinite results and leave the output unchanged. Rotation and convolution
support in-place updates. Keep other output buffers separate from inputs.

## From radiance to irradiance

Directions are normalized internally. The orthonormal basis follows increasing
degree and order, with positive Cartesian terms in this sequence.

    1, y, z, x, xy, yz, 3zz-1, xz, xx-yy

Pass one direction, linear RGB radiance and positive integration weight per
sample to `zp_project`. For uniform random directions use 4π/count. For
importance sampling use 1/(count × density). For a cube map use the direction
through each texel center and its solid angle in steradians. The sum is
compensated per channel and coefficient. No implicit rescaling is applied.

`zp_convolve` scales the three degrees by π, 2π/3 and π/4. Optional Hann
weights of 1, 1/2 and 0 give a nonnegative kernel (1 + cos θ)/4 for
nonnegative radiance. Both modes preserve constant illumination.
`zp_eval` evaluates either field without clamping.

`zp_rotate` applies a row-major orthogonal matrix to column directions.
It rotates the linear vector and conjugates the symmetric traceless
quadratic tensor. This preserves each degree's energy up to roundoff
and supports reflections as well as proper rotations.

## Grid sampling

Store convolved fields with x varying fastest, then y and z. Capacity counts
probes. Points lie in the closed grid bounds from zero to size minus one.
Use grid spacing as the distance unit. Each probe stores radial depth mean
and variance on six faces. The dominant axis from probe to receiver selects
the face, with ties resolved in x, y, z order.

With visibility enabled, trilinear weights include the squared half-shifted
normal dot product toward the probe and the one-sided Chebyshev bound
variance/(variance + gap²) beyond the mean depth. A coincident probe has
unit weight. If all visible probes face away, normalize using depth alone.
A fully occluded cell returns black. Six face averages approximate geometry
and can miss small occluders.

`zp_digest` hashes the three dimensions followed by each probe's RGB
coefficients and face moment pairs in storage order using 64-bit FNV-1a.
Each value contributes eight low-byte-first bytes. Floating values use
binary64 with signed zeros unified.
