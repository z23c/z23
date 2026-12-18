# zcarpaint

ISO C23 automotive paint BRDF with a dielectric lacquer layer, colored pigment,
metallic flakes and pearlescent color flop. The library uses caller-owned
storage and the C standard library.

## Evaluate

`zcp_get_preset` fills a material for Candy Red, Midnight Metallic Blue, Pearl
White, Matte Graphite, or Chameleon Teal Violet. Pass it to `zcp_eval_surface`
with the light and view directions pointing away from the surface in the UV
tangent frame, with +Z along the geometric normal. Supply finite nonzero
directions whose normalized Z is at least four times the smallest positive
normal double. The result is linear RGB BRDF in inverse steradians. For
lighting, multiply by incident radiance, the incident cosine and solid angle.

Colors, weights, slopes and roughnesses range from zero to one. Roughness
is GGX alpha with a floor of 0.01. Coat IOR ranges from 1 to 3 with air
outside. Thickness and RGB absorption coefficients are finite and nonnegative
in matching length and inverse length units. Their product must be finite.
The UV footprint is a finite nonnegative radius in the same units as the UV
coordinates. For ray or raster footprints, use the largest UV radius.
`zcp_sample_flake` exposes the local normal, coverage and attenuation for
a material's seed, slope limit and cell density. Failed calls leave the
output unchanged.

The seed jitters one Voronoi center per UV cell. The field repeats every
65,536 cells along either axis. Flake coverage falls smoothly to zero
at a quarter cell from the center. At radius `r` in cell units the local
lobe receives weight `1 / (1 + r²)`; the remaining weight goes to an
approximately broadened GGX lobe with the analytic mean coverage `π/48`.
Orange peel uses a separate low-frequency field of smooth slopes, with
its amplitude also filtered by the footprint.

The original seed-only material and `zcarpaint_eval` entry point also
remain available for evaluation without UVs.

## Light transport

The clearcoat uses a GGX lobe with Smith masking and the Schlick Fresnel
curve at a preset IOR of 1.5. The coat lobe follows the orange-peel normal,
while Snell refraction uses the nominal layer normal. The base combines
Lambert pigment and metallic GGX in a convex mixture. Its color blends
between facing and grazing using a smoothstep of one minus the geometric
mean of the exterior light and view cosines. Metallic colors act as
effective normal-incidence reflectances in the base medium.

The coat GGX factor uses the smaller of the incident and outgoing Schlick
values. Each tilted GGX lobe limits its projected area on each leg to the
smaller of the local and nominal projected areas. Its cosine-weighted
hemisphere integral is thus at most one. The coated base receives
`(1 − F_i)(1 − F_o) / ior²` times Beer–Lambert attenuation over both
refracted legs. The inverse squared IOR accounts for the change in projected
solid angle. For fixed incidence, the coat contributes at most `F_i`
and the base at most `1 − F_i`. Partial coat coverage blends the coated
and bare surfaces. The terms are symmetric under exchange of light and
view. This single-pass approximation omits internal returns.

The model draws on [Filament's clearcoat](https://google.github.io/filament/main/filament.html#materialsystem/clearcoatmodel),
[Weidlich and Wilkie's layered transport](https://www.cg.tuwien.ac.at/research/publications/2007/weidlich_2007_almfs/)
and [Belcour's layered BSDF](https://belcour.github.io/blog/research/publication/2018/05/05/brdf-realtime-layered.html).
[Rump and colleagues](https://kandel.informatik.uni-bonn.de/publications/rump-2008-measurement)
describe separating a direction-dependent paint color from spatial glitter.

## Preset provenance

The Midnight Metallic Blue and Pearl White facing RGB values use the Blue
and White fitted diffuse coefficients from Table 1 of
[Guenther et al., Efficient Acquisition and Realistic Rendering of Car Paint](https://www.johannes-guenther.net/carpaint/).
The remaining parameters are authored for this GGX model, including the
chameleon's teal and violet endpoints. The five presets represent finish
styles. Full fits to measured samples of those specific finishes would
require directional and spatial measurement data.

## GPU layout

`zcp_pack_ubo` converts the material to a 96-byte block aligned to 16
bytes. Each float field must fit in binary32. Upload the block to a matching
std140 declaration in the following order.

| Byte offset | GLSL type | Components |
| ---: | --- | --- |
| 0 | vec4 | Facing RGB, base GGX alpha |
| 16 | vec4 | Grazing RGB, metallic weight |
| 32 | vec4 | Absorption RGB, thickness |
| 48 | vec4 | Flake weight, alpha, maximum slope, UV cell density |
| 64 | vec4 | Coat coverage, IOR, alpha, orange-peel slope |
| 80 | uvec4 | Seed low word, seed high word, zero, zero |

## Verify

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zcarpaint.c -lm -o test-zcarpaint
./demo
./test-zcarpaint
```

The demo checks all five presets for reciprocity, hemispherical reflectance
and close versus distant sparkle variance. It hashes the UBO words and
quantized reflectance in low-byte-first order with 64-bit FNV-1a.
