# zskinsss

Standalone C23 skin shading in double precision. Link with the math library.
The caller supplies all storage. See `app/main.c` for a cheek lit at grazing incidence.

## Diffusion

Use one unit for distances, pixel pitch and sphere radius. Example RGB diffusion
lengths in millimeters are (1.2, 0.5, 0.2). Evaluate each channel with its own
positive length d and albedo A in [0,1]. For x = r/d, the Christensen–Burley
radial PDF is (exp(-x) + exp(-x/3))/(4d). The area profile is A times this
PDF divided by 2πr. At zero radius the profile is infinite for positive A,
while the radial PDF remains finite. The CDF is independent of albedo.
Pass a uniform variate in [0,1) to `zskinsss_sample` and choose an independent
uniform azimuth for a disk sample.

For each Penner lookup texel, supply the light cosine in [-1,1] and curvature
1/R. A sphere ring at chord distance r has area element 2πr dr. The lookup
renormalizes the radial distribution over the available chords [0,2R],
averages clamped illumination analytically around each ring and integrates
256 equal-probability samples. Zero curvature gives the exact planar cosine.

## Screen space

The Jimenez-style kernel projects the radial distribution onto one axis
using 64 angular samples and normalizes the retained odd window per channel.
Use disjoint arrays for the weights, linear depth, linear RGB input in [0,1],
temporary image and output. Each image holds width times height elements.
The horizontal and vertical passes return missing or depth-rejected tap
weight to the center. The guard is the maximum absolute depth difference.

## Surface reflection

Supply GGX slope parameters 0.001 ≤ oil ≤ pore ≤ 1, oil fraction and normal
reflectance in [0,1], positive view and light cosines and the cosine of their
relative azimuth. Multiply the returned BRDF by incident radiance and the
light cosine. The two lobes share Schlick Fresnel and use Smith masking.
For either direction at polar angle θ, the smallest possible half-angle
cosine is cos((θ + π/2)/2). Fresnel there bounds the directional reflectance
of either masked lobe. The diffuse term uses the remaining fraction on entry
and exit, a conservative reciprocal approximation.

Functions return false for invalid inputs or unrepresentable outputs.
