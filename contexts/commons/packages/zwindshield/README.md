# zwindshield

Caller-owned 2D windshield snow, frost, slush, dual-wiper clearing, defroster
heat diffusion, visibility metric, and RGBA shader overlay mask simulation in
pure ISO C23.

## Features

- **Caller-Owned 2D Grid**: `zwnd_cell` grid provided by the caller with zero
  heap allocation (`snow`, `slush`, `frost`, `temp_c` per texel).
- **Wind-Driven Snow & Ambient Frost**: snowfall deposition scaled by forward
  speed and crosswind shear, ambient subzero frost nucleation with edge chill,
  and melt/drainage above freezing.
- **Articulated Dual Wipers (`Wiper_L`, `Wiper_R`)**: tandem physical-metre
  wiper kinematics with `OFF`, `INTERMITTENT`, `LOW`, `HIGH` modes and single
  mist sweep. Clears snow and slush across each swept angular sector while
  respecting frozen frost resistance until warmed.
- **Bottom-Vent Defroster Diffusion**: twin bottom-edge heater ducts inject
  warm airflow into a 2D diffusion + upward convection solver that progressively
  melts frost from the lower windshield upward.
- **Visibility & GPU Overlay**: driver viewing-cone weighted scalar visibility
  factor `[0..1]`, full glass metrics, and 8-bit RGBA overlay mask export
  (`R=snow`, `G=frost`, `B=slush`, `A=opacity`).
- **Fail-Closed & Deterministic**: strict finite/range checks leave state and
  outputs untouched on failure, with a `zcontract` 64-bit state digest.

Apache-2.0. See [LICENSE](LICENSE).
