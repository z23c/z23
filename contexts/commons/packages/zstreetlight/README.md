# zstreetlight

Pure ISO C23 caller-owned municipal downtown streetlight network, winter
optics evaluator, and Forward+ GPU light query engine. Sole package dependency:
`zcontract/zcontract`.

## Capabilities

- **Fixture & spectrum library (`zstl_fixture_preset_get`, `zstl_spectrum_rgb`)**:
  cobra-head, heritage globe, and pedestrian bollard presets paired with
  HPS 2200K sodium, Heritage 2400K, Warm LED 3000K, and Neutral LED 4000K
  linear Rec.709 spectra and downward cone angles.
- **4-block downtown generator (`zstl_network_generate_downtown`)**: places
  cobra-heads at block corners/intersections, heritage globes along storefront
  sidewalks, and bollards along pedestrian walkways.
- **Winter snowfall halo & wet-asphalt reflection streaks (`zstl_eval_halo`,
  `zstl_eval_wet_streak`)**: computes Mie snowfall halo radius, scatter color,
  and grazing-angle Fresnel wet-asphalt reflection streaks.
- **Forward+ spatial query (`zstl_query_nearest_gpu`)**: returns top-K nearest
  active lights within radius in a packed 64-byte `zstl_gpu_light` uniform
  layout, sorted deterministically by distance then pole index.
