# zhairbrdf

A double precision hair and fur scattering model for a cylindrical fiber.
All storage belongs to the caller. Include `zhairbrdf/zhairbrdf.h`, compile
`src/zhairbrdf.c` as C23 and link the math library. See `app/main.c` for
five pigment mixtures.

## Coordinates and units

Both directions point away from the interaction. Supply the tangent
component as `sine` in [-1,1] and the azimuth around the tangent as `phi`
in [-π,π]. Angles are in radians. The returned RGB value includes the
projected cosine. Integrate it directly against d(sin θ) dφ over the
sphere. A sample contributes `result.value.c[k] / result.pdf` per channel.

Use `zhair_melanin` with nonnegative eumelanin and pheomelanin concentrations,
or `zhair_albedo` with linear RGB channels in (0,1] and azimuthal roughness.
Absorption is per fiber radius. The albedo fit is approximate. Both
conversions write the result only on success and allow in-place conversion.

Initialize a model with `zhair_init` before use and keep it unchanged during
evaluation. The signed cross section offset h lies in [-1,1], relative
index eta in [1.01,3], cuticle tilt alpha in [-0.12,0.12], longitudinal
roughness beta_m in [0.12,1] and azimuthal roughness beta_n in [0.01,1].
Initialization streams quadrature rows without heap allocation and returns
false for invalid parameters or failed convergence. Reuse the model for
many directions. Scalar functions return NaN for invalid inputs.

## Scattering and sampling

The R, TT and TRT paths use angular shifts of -2α, α and 4α. Higher orders
share a uniform azimuth and a geometric attenuation sum. The longitudinal
density uses a scaled Bessel function and the squared chord distance to
avoid cancellation. The azimuthal density averages the two mirrored
trimmed logistic peaks for an unoriented cross section.

This reciprocal variant takes the geometric mean of forward and reverse
longitudinal densities. Fresnel reflectance, refracted path length and
refraction angle use the mean of their endpoint values. A symmetric
diagonal scaling computed by Simpson quadrature on the clear fiber
restores unit row integrals to numerical precision. The same scaling
applies after absorption. The grid concentrates samples near grazing.

Pass four independent uniform variates in [0,1) to `zhair_draw`. These
select the path, sample the polar deflection and rotation, and select
and sample an azimuthal peak. The proposal uses incident clear fiber
attenuation and the forward tilted longitudinal density. Both evaluation
and sampling report the complete mixture density per unit solid angle.
`zhair_attenuation` gives the four incident RGB path weights including
absorption. The supplied test compares independent spherical quadrature
with the Monte Carlo estimator and prints a reproducible digest.
