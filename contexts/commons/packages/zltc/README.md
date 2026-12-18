# zltc

Evaluate a uniform polygon or elliptical disk at the origin. Use a local
orthonormal frame with the receiver normal along +Z and the view in the XZ
plane toward +X. Results are normalized responses to unit radiance. Multiply
by emitted radiance and, for diffuse shading, by surface reflectance.

Start with `zltc_diffuse()` or prepare a caller-owned lobe with
`zltc_ggx(&lobe, alpha, theta, f0, f90)`. Reuse the lobe across lights.
Alpha is the GGX slope roughness in [1e-6, 1]. Theta is the angle from +Z
in radians in [0, pi/2]. Both Fresnel endpoints are in [0, 1]. Invalid
parameters leave the destination unchanged. Use one evaluation per channel
for colored endpoints.

The GGX approximation fits a translated, anisotropically scaled cosine
slope distribution to reflected visible normals. A fixed 16 by 32 quadrature
estimates separable masking and Schlick Fresnel weights. Sixteen weighted
likelihood updates determine the row-major inverse matrix. Its last row
preserves the horizon. Fresnel affects amplitude only. The fit and amplitude
are approximate, particularly near grazing incidence. The subsequent boundary
integrals are analytical for that lobe. Preparation uses about 12 KiB of
temporary sample storage.

- `zltc_polygon` takes 3 to 16 ordered convex coplanar vertices relative
  to the receiver. The array must hold the stated count and be separate
  from the lobe. Edges are clipped against Z = 0 before spherical integration.
  A horizon loop enclosing the origin represents the full hemisphere.
- `zltc_disk` takes a center and two radius vectors. Its rim is
  center + u cos(t) + v sin(t). Equal perpendicular radii give a circle.
  Diagonalizing the projected cone yields an ellipse whose visible arc and
  horizon chord are integrated directly.
- `ZLTC_FRONT` requires the polygon winding normal or u cross v to
  point toward the receiver. For a horizon loop use clockwise order as
  seen from +Z. `ZLTC_BOTH` accepts either orientation.

Use finite coordinates of magnitude at most 1e100 and keep the receiver
off the emitter plane except for the enclosing horizon convention.
Scale geometry to ordinary magnitudes for best precision. Nearly singular
cones and extremely thin polygons can lose precision. Invalid arguments,
degenerate lights and rejected faces give zero.

Build the example from the package directory with
`cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm`.
Use `tests/test_zltc.c` in place of the example to run the numerical checks.
