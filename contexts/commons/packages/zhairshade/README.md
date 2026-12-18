# Directional hair scattering

`zhairshade` evaluates the first three scattering paths of a circular dielectric
fiber in linear RGB. Start with `zhs_material_preset`, or author a `zhs_material`
with independent roughness, cuticle tilt, index of refraction, pigment and dye
controls. Pass an outward light direction, an outward view direction and a
root-to-tip tangent to `zhs_eval`. Its R, TT and TRT results sum to `total`.
Multiply by incident radiance and integrate directly over solid angle. The
profile includes the conversion from elevation density to solid angle.

## Model

- R is achromatic dielectric Fresnel reflection. TT traverses the fiber once
  and clusters around the opposite azimuth. TRT traverses the fiber twice and
  spreads around the front azimuth with paired cylindrical glints. The cuticle
  centers the longitudinal profiles at a sum of light and view elevations of
  −2α for R, +α for TT, and +4α for TRT.
- Fresnel and Beer–Lambert attenuation use a representative central chord.
  Eumelanin and pheomelanin concentrations mix in absorption space.
  Dye tint is linear RGB transmittance across one diameter. Zero tint is
  approximated by a transmittance of 10⁻¹², and absorption is per fiber radius.
  The neutral silver-gray preset models a lightly absorbing unpigmented fiber.
- The longitudinal proposal is a logistic density normalized over the physical
  elevation interval. The azimuthal profiles are periodic truncated logistics
  with unit integral, blended with a uniform circle at the poles. For each
  direction pair, the evaluator takes the smaller of the two directional
  longitudinal densities after converting to solid angle. It also takes the
  smaller of the two directional path weights. These bounds make each lobe
  reciprocal and keep its integral within the incident direction's path budget.
  With Fresnel reflectance F and single-traversal transmittance T, the sum of
  those budgets is F + (1−F)²T + (1−F)²FT² ≤ 1 per channel. Higher-order paths
  are omitted.

The circular geometry and cuticle shifts follow the
[2003 fiber scattering model](https://doi.org/10.1145/1201775.882345).
The logistic azimuth and path attenuation follow the
[2016 fiber model](https://doi.org/10.1111/cgf.12830).
The reciprocal normalization is specific to this evaluator.

## Reproduce

From the repository root, run `./build/bin/z23-capsule check zhairshade --root=.`.
The sample program reports the chestnut highlights and transmission halo, plus
light and dark furnace albedos. Tests independently integrate the full sphere,
compare against `zhs_furnace`, exercise reciprocity and validation, and check
a golden digest built from quantized linear RGB values in a defined byte order.
