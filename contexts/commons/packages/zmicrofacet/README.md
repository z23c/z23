# zmicrofacet

Evaluate one spectral channel at a time in an orthonormal tangent frame.
Directions are unit vectors pointing away from the surface with positive z.
The x and y axes carry GGX slope scales in [0.001, 1]. Equal scales give
isotropic reflection. The BRDF excludes the incident cosine.

## Reflection and sampling

`zm_d` gives the normal density D, normalized with the projected cosine.
`zm_g2` uses height-correlated Smith visibility. `zm_single` combines both
with Schlick reflectance. For exact unpolarized conductor reflectance,
`zm_conductor` takes the incident cosine and relative optical constants
eta and k.

`zm_sample` maps two independent uniform values in [0, 1) to a visible
half vector h. The output may reuse the input direction. `zm_pdf` is its
density per steradian of **normal** solid angle. For a reflected direction
use wi = 2 dot(wo,h) h − wo and divide the density by 4 dot(wo,h).
A reflection below the surface contributes zero. Pass sample counts times
densities in the same measure to `zm_balance` or `zm_power`. Both split
a zero pair equally.

## Energy

Call `zm_prepare` once per isotropic roughness. The caller owns the table.
It stores unit-reflectance directional albedo at 257 squared cosine knots.
Each entry integrates azimuth analytically and cosine by Gauss quadrature.
The average integrates the linear interpolant against twice the cosine.

Add `zm_ms` to `zm_single` for Kulla–Conty compensation. Supply the cosine
average of Fresnel, F0 + (1 − F0)/21 for Schlick. With unit reflectance the
added lobe returns the missing energy 1 − E(wo). The table models equal
slope scales only. The white furnace tests cover scales from 0.05 to 1.

`zm_layer` uses fractional coverage in [0, 1]. Clearcoat covers its fraction
with a dielectric lobe of slope scale 0.12 and F0 of 0.04. Sheen covers its
fraction of the remainder with a grazing retroreflection lobe bounded by
1/π. The compensated base receives the remaining weight. The weights sum
to one and each lobe is reciprocal.

Table queries require a successfully prepared table. Preparation and
sampling report failure with false and leave the destination unchanged.
