# zmips

Caller-owned mipmap chain for RGBA8 and RGBA32F images.

Color is reduced in linear light. The IEC 61966-2-1 transfer decodes sRGB
before the filter and encodes afterward, so a black and white pair meets
code 188 rather than the byte midpoint.

The next level is floor(width / 2) by floor(height / 2), and at least 1.
A box kernel uses exact source coverage. Kaiser and Lanczos-3 are separable
radius-3 kernels. Clamp holds the edge sample. Repeat wraps the axis.

Normal maps unpack bytes to vectors, average those vectors, and restore unit
length. Roughness in alpha grows by the Toksvig variance (1 - length) / length.

Cutout images binary-search one alpha scale per level so the fraction of
texels at or above the cutoff stays near the base image.

`zmips_layout` records each level offset and size. `zmips_digest` is FNV-1a 64.
The caller owns every buffer. Edges above 65535 are refused.
