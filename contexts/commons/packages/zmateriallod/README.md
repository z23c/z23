# zmateriallod

Distance and projected texel footprint select one of four material quality
tiers. Cache the four variants returned by `zml_simplify` when the source
material or normal variance changes. Call `zml_select_tier` per draw with a
caller-owned previous tier, a distance in metres, projected pixels per metre
at the detail scale, and the global render quality. The default thresholds
are 24, 90 and 260 metres or 32, 8 and 2 pixels per metre. Either metric
can trigger simplification. Medium quality leaves the thresholds unbiased.

| Tier | Active features beyond the base response | Estimated ALU | Samples |
| --- | --- | ---: | ---: |
| Full | Normal, clearcoat, subsurface, anisotropy, detail, parallax, AO | 120 | 9 |
| Standard | Normal, clearcoat, AO | 70 | 4 |
| Fast | AO | 38 | 2 |
| Impostor | Constant Fresnel with Lambertian tint | 12 | 1 |

The stable tier holds through a deadband on both approaches. Inside that
band, mix the fine and coarse endpoints in linear radiance using
`coarse_weight`, or use it as the coverage probability for a dithered
transition. The blend follows the same curve in both directions. Narrow
thresholds narrow the adjacent deadbands so the blends remain disjoint.

Standard adds the lost detail-normal variance to squared roughness and takes
the square root, clamped to one. Fast incorporates the removed clearcoat and
sheen into the single-lobe roughness, dielectric reflectance and base tint.
Impostors use the base tint plus the constant neutral Fresnel term supplied
by the variant. All tiers preserve opacity and emission.

Calibration uses a split-sum directional reflectance approximation with
roughness-dependent specular loss, bounded diffuse and Fresnel terms, and
layered clearcoat and sheen. It fits linear RGB against the cosine-weighted
hemispherical mean. `zml_energy_drift` integrates that response with
four-point quadrature and compares linear luminance. `zml_simplify` rejects
variants that exceed 5% drift from the full tier. The budget excludes emission,
occlusion and texture variation. The cost figures are shader operation and
sample estimates. The library uses caller-owned storage and leaves outputs
and tier state unchanged on failure.
