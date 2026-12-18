# zreflect

C23 reflection routines for linear HDR rendering. Apache-2.0, HASH_PQ_ONLY.
Link the files in `src/` with the standard math library and add `include/`
to the include path. All storage belongs to the caller. Functions return
false for invalid inputs. Keep outputs disjoint from inputs and provide
capacities in elements.

## Material response

Use the exact dielectric or complex-index conductor functions per channel.
Supply positive incident and transmitted indices and the unsigned incident
cosine, swapping media on exit. The metallic approximation blends a 0.04
dielectric reflectance with linear base color and limits the grazing term
by roughness.

For environment lighting, use `zref_lut` to tabulate the split sum. At row
y and column x the parameters are y/(height−1) roughness and x/(width−1)
view cosine. Multiply the filtered radiance by `F0 * scale + bias` per channel.
The two coefficients integrate the fifth-power Fresnel basis using visible
GGX normals, alpha equal to roughness squared, and separable masking.
Finite sample counts approximate the integral. Single scattering can lose
energy at high roughness. Its unit-reflectance normal-incidence limit at
roughness one is 1 − ln(2).

## Local lighting

Store RGB triples in x, y, z order on a power-of-two square. Map each direction
to its L1-normalized xy coordinates, folding the negative z hemisphere over
the diamond edges. Both coordinates increase from −1 to +1 with array index.
Supply a nondecreasing list of roughness values in [0,1], starting at zero
for an exact mirror copy. Each level halves the side down to a minimum of
one texel. Allocate the sum of all level areas. Every filtered level samples
the original map with seam-aware bilinear interpolation and normalized
cosine weights. Use a positive sample count, for example 1024 for baking.

Set each probe's orthonormal axes and world origin, local bounds, world
capture center and positive fade distance. For a point inside the proxy,
each nonparallel ray component gives the time to its forward face. The
smallest time is the first exit. Adding the returned vector to the capture
center therefore recovers that same wall point for every view of it.
Sample each probe in its own corrected direction and combine radiance using
the normalized smooth interior weights. Outside all interiors the weight
query fails. Overlap rooms to maintain coverage.

## Mirrors

Matrices act on column vectors. Reflect the camera using the world plane,
reverse winding, then pass the plane in reflected camera space to the
oblique projection routine. Orient the plane toward retained geometry.
The transformed plane must face increasing clip depth and retain a far
corner. Replacing row two makes clip z + w a positive multiple of signed
plane distance, placing the mirror exactly on the near boundary.

The digest is SHA3-256 over caller-supplied bytes. Use a fixed serialization
for comparisons across machines. Floating-point math library results and
native byte order can vary by platform.
