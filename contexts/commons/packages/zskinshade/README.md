# zskinshade

Caller-owned ISO C23 skin shading in scene-linear Rec.709. The library
evaluates direct skin lighting and prepares diffusion data for rendering.
The RGB optical depths and mean free paths are rendering parameters for
three broad spectral bands.

## Direct lighting

Initialize a skin with `zss_skin_preset` or set melanin, hemoglobin and
oiliness in `[0,1]` with `zss_skin_init`. The six presets span light to
deep pigmentation. Melanin darkens the body albedo and shortens the
effective diffusion lengths. Hemoglobin absorbs more strongly in green
than in red. Oiliness controls the primary lobe's weight and roughness.
Both roughnesses can be adjusted independently in `[0.01,1]`.

Supply outward unit normal, view and light vectors to `zss_eval_direct`.
Sum its diffuse, specular and transmitted contributions, then multiply
by the incident scene-linear light radiance. The result includes incident
angular weighting. The view must face the surface for any contribution.
Set curvature to zero for a planar surface and penumbra to zero for a
hard terminator. Curvature is in inverse meters, up to 1000. Thickness
and mean free paths are in meters. Transmission uses Beer-Lambert
attenuation through the supplied thickness.

## Diffusion data

The profile is a mixture of three area-normalized Gaussians per channel.
Each channel integrates to one against the radial measure `2*pi*r dr`.
Use `zss_profile_enclosed` to inspect the cumulative radial integral.
Set a custom mean free path only within the public bounds and keep
red longer than green and green longer than blue.

Use `zss_lut_bake` with caller-owned row-major RGB storage. A 64 by 32
table samples signed light cosine horizontally and convex curvature
vertically. The bake integrates the positive incident cosine over a
sphere of radius `1/curvature`, using chord distance for the profile and
renormalizing the sampled mass on the sphere. Penumbra broadens the
terminator in cosine space. The sampled table's angular integral is
bounded after bilinear reconstruction. Use `zss_lut_eval` with the baked
descriptor, or upload the table and use the documented axes for sampling.
This lookup yields an angular response for scattering unit-albedo
irradiance. The direct evaluator also applies a conservative dielectric
entry factor at each illuminated patch before integrating.

Use `zss_kernel` to fill an array of offsets in meters and linear RGB
weights. Each axis uses the same taps and each channel sums to one.
Convert the offsets to screen units at the shaded surface. The taps
integrate the profile's one-dimensional marginal over bins, assigning
outer tails to the endpoint bins. Applying the two passes approximates
the two-dimensional mixture. The lookup and blur are alternative ways
to account for spatial diffusion in the diffuse lighting contribution.

## Energy accounting

The two GGX lobes share a dielectric index of 1.40 and their weights sum
to one. The body term uses the remaining budget after average Fresnel
and a directional Fresnel upper bound. Diffuse and transmission split
this budget per channel using the body albedo and its complement.
The audit integrates front-side reflection and opposite-side transmission
for planar skin and reports a directional upper bound. A point near a
curved terminator can receive energy transported from illuminated
neighbors. The normalized spherical profile preserves that angular
energy budget over the surface.

The capsule demo prints terminator, kernel, transmission and furnace
measurements. The package test also integrates the radial profile and
the direct lighting evaluator, checks validation and pins a quantized
numerical digest.
