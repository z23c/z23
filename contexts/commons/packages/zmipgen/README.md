# zmipgen

Linear-space mip generation for caller-owned RGBA8 and RGBA32F images.

`zmip_downsample` reduces an image with a separable box filter, a Lanczos-2
kernel, or a radius-2 sinc under a Kaiser window. Edges stay inside the
source and weights are normalized, so a constant field is unchanged.

sRGB images use the piecewise transfer on RGB and leave alpha linear. The
8-bit path has a 256-entry lookup table and a nearest-table encode. Averages
run in linear light, so a black/white pair does not become the byte midpoint.

Tangent-space normals are decoded to vectors, filtered, and restored to unit
length. Alpha is roughness. The length of the averaged vector feeds the
Toksvig estimate `(1 - length) / length`, added under the square of roughness.

When `alpha_cutoff` is positive and the image is not a normal map, a binary
search picks one scale for the mip alpha. Coverage at that cutoff stays as
close as a uniform scale allows to the source coverage.

`zmip_scratch_bytes` sizes the working buffer. The caller owns it. Each edge
is at most 65535. `kaiser_beta` <= 0 selects 6.
