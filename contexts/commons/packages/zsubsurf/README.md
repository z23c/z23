# zsubsurf

The public functions return true on success and leave the destination unchanged
on failure. RGB channels are ordered red, green, blue. Angles use radians.

## Diffusion

For radius r > 0 and channel scale d, the Christensen–Burley reflectance per
unit area is A (exp(-r/d) + exp(-r/(3d))) / (8 π d r). The two RGB presets
are illustrative dermal and epidermal scales in millimetres. Use consistent
length units throughout. Albedo is in [0,1]. The result may replace either
RGB input.

The radial density is (exp(-r/d) + exp(-r/(3d))) / (4 d). Its CDF is
1 - (exp(-r/d) + 3 exp(-r/(3d))) / 4. Both extend to r = 0. Sampling takes
u in [0,1) and uses bracketed Newton steps in r/d. Choose a uniform azimuth
and divide the radial density by 2 π r to obtain the area density.

## Fiber

Use elevations from the plane perpendicular to the tangent and the outgoing
minus incoming azimuth. Integrate the returned scattering density against
cos(theta_o) dtheta_o dphi. The arrays follow R, TT, TRT order. The model
uses index 1.55, a signed offset in [-1,1], tilt within ±π/8, roughnesses
in [0.01,1] and independent pigment amounts in [0,1]. Absorption is per
fiber radius. Higher internal reflections are omitted.

## Skin

Pass incident and half-vector cosines, normal reflectance and narrow fraction
in [0,1], with ordered GGX widths in [0.001,1]. The two reflected densities
integrate over projected half-vector area to the Schlick Fresnel fraction.
Transmission is the remaining scalar fraction. Multiply the diffusion
profile by the transmission at entry and exit for two interface crossings.

For directional evaluation, supply the outgoing cosine and the cosine of
the normalized half-vector to `zs_skin_brdf`. It applies Smith masking and
uses the smaller of the two directional Fresnel fractions to keep the BRDF
reciprocal and within the incident reflection budget. Integrate both lobes
against cos(theta_o) dΩ. Masked energy is omitted.
