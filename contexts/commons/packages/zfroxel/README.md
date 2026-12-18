# zfroxel

Caller-owned C23 single-scattering volumes. Link src/*.c with the math library
and add include/ to the header search path. Run tests/test_zfroxel.c for
quadrature and slab checks or app/main.c for a spotlight example.

## Coordinate and lighting conventions

The camera is at the origin looking along +Z, with +Y up and a 90 degree
field of view on both axes. Depth is radial distance in metres. Slice edges
are near × (far/near)^(k/nz) including both endpoints. Each cell samples
the midpoint along its pixel ray. Index cells as (k*ny+y)*nx+x.

Set scale_height positive even with zero global density. Extinction per metre
falls exponentially above y=0 and stays constant below it. Closed boxes add
extinction. Albedo scales scattering. Light directions follow photon travel.
Use positive forward_g and negative backward_g for two opposing lobes.
Point and spot intensity falls as inverse distance squared beyond one metre,
with zero contribution at the undefined light center. Visibility returns a
factor in [0,1]. A null callback gives full illumination.

The separate atmosphere helper returns RGB molecular scattering, scalar
aerosol scattering and total RGB extinction per metre for nonnegative
altitudes. Scale heights are 8000 and 1200 metres, aerosol albedo is 0.9.
For spectral extinction evaluate each channel independently. The grid uses
one extinction for all channels and RGB source radiance per metre.

## Storage and failure

Zero initialize history to disable it. Otherwise supply a previous grid of
the same size and optionally one previous index per current cell. SIZE_MAX
marks newly visible cells. Each component moves toward history by weight
times the difference clamped to ±clamp. Keep all inputs and callback state
disjoint from output. Discard the grid on failure, including late callback
errors. Nonrepresentable slice intervals are rejected during traversal.

Integration returns accumulated radiance and remaining transmission.
Composition adds transmitted surface radiance. At zero extinction a step
adds source times distance. Small positive optical depths retain attenuation.

HASH_PQ_ONLY. The 64-bit digest is a noncryptographic regression checksum
of binary64 channel bits in x,y,z,extinction order, least significant byte
first. It excludes padding. Identical cells give identical digests. Different
math libraries may round generated cell values differently.
