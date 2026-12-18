# zwetsurface

Caller-owned ISO C23 wetness, standing water, and raindrop normals for outdoor
materials.

Zero-initialize a `zws_state` per surface. Fill `zws_air.weather` from the
current weather conditions and supply relative humidity, temperature in
degrees Celsius, and wind speed in metres per second. Call `zws_step` with
elapsed seconds. Rain charges a surface film and eligible cavities. The
evaporation rate rises with warmer, drier, breezier, clearer conditions.
Porosity slows film drying and reduces the share of rain that pools.
Shelter blocks incoming rain in proportion to its value.

`zws_surface` describes the geometric normal, porosity, shelter, cavity
capacity in millimetres, and maximum pooling slope in degrees from horizontal.
A cavity can hold standing water only on an upward face within the slope limit.
As a starting point, try porosity 0.8 to 0.9 for asphalt, 0.6 to 0.8 for concrete,
brick or wood, 0.7 to 1.0 for soil or fabric, and 0 to 0.05 for glass or metal.
Adjust these material inputs for surface finish and sealing.

Call `zws_apply` with the state, the original linear PBR material, and its
world-space shading normal. It returns a material and a unit normal. The film
darkens porous diffuse color toward its square and smooths roughness toward
0.08. Standing water blends roughness toward 0.02 and normals toward +Y as
depth approaches 1 mm. Dielectric reflectance approaches the water response
(IOR 1.333, F0 approximately 0.02). The modifier encodes the water response
in a single metallic-roughness material.

Set `zws_ripple` from the sample's world X/Z position in metres, elapsed
animation time in seconds, incoming rain rate in mm/h, and a scene seed.
`zws_ripple_normal` also exposes the unit ripple normal for a flat water plane.
Seeded, staggered impacts produce expanding rings with bounded lifetimes.
The field repeats every 65,536 metres along each axis and every 65,536 seconds.
Use the same seed and world origin across adjacent surfaces.

Invalid input returns `ZCONTRACT_INVALID_ARG` and leaves caller storage
unchanged. A zero-duration step validates the inputs and preserves state.

The example runs five surfaces through 300 seconds of rain and 600 seconds of
drying. The package test checks runoff, shelter, monotonic drying, PBR bounds,
deterministic ripples, and fail-closed behavior.

## River banks

On terrain or channel changes, call `zws_channel_raster` on a successful
`zrf_build` network. It samples each grid center once with `zrf_sample_flow`.
Reuse the byte raster for every tile. Keep sampling and cooking outside the
60 Hz loop. Invalidate tiles whose halo intersects a changed sample.

`zws_bank_cook` reads five extra cells per side, clipped at world edges,
and writes only the requested rectangle. At 2 m spacing this covers 10 m.
The cached byte is squared distance to the nearest wet sample center in
cell units, saturated at 25. The crossing in `app/main.c` uses
`1 - sqrt(mask[i]) / 5` as a visual wetness floor on a copy of the rain
state. For uncapped distances on small grids use `zws_bank_squared`.

The two-pass algorithm comes from Broken Engine at revision
`5b6aef0019776f941d6a61708df36967ca56004f`, via Engine Reuse 02
`bank_trial.h` (SHA-256
`3dcdd68ab6cd2cdcea70a1c203e69387a3e6aba76e48ccbc963c807a27363b9b`).
The C23 implementation in `src/banks.c` retains the upstream MIT notice
and source link. It uses integer intersections and in-place strided passes.

Build `tests/test_banks.c` as a separate test program. It checks every
distance and all four cropped tiles against an exhaustive reference.
Run it with `--rows-only` to deliberately omit vertical propagation.
The reference check must fail with exit status 1.
