# zstorefront

Pure ISO C23 caller-owned modular downtown storefront generator and strict
Snowplow GLB asset-contract validator. Dependencies: `zcontract/zcontract` and
`zmaterial/zmaterial`.

## Capabilities

- **Modular storefronts (`zstf_storefront_build`, `zstf_block_row_generate`)**:
  builds parametric facades for six downtown shop types (`bakery`, `cafe`,
  `bookshop`, `hardware`, `pharmacy`, `civic_lobby`) with warm illuminated
  interior depth boxes, emissive neon/backlit signage, and snow-dusted awnings.
- **Physically based materials (`zstf_material_preset`)**: constructs and
  validates `zmat_pbr` presets for display glass, facade brick, emissive signs,
  awning fabric, snow caps, and warm interiors via `zmaterial`.
- **Strict GLB asset-contract validator (`zstf_validate_glb_memory`,
  `zstf_validate_asset_bundle`)**: validates GLB 2.0 containers, JSON/BIN chunk
  framing, all 6 Snowplow GLB filenames (`Z23_Snowplow_Truck.glb`,
  `Z23_Snowplow_Cabin.glb`, `Z23_Winter_Downtown.glb`, `Z23_Winter_Traffic.glb`,
  `Z23_Winter_StreetFurniture.glb`, `Z23_Winter_Vegetation.glb`), and all 24
  required truck named nodes (`Chassis`, `Cab`, `Wheel_FL/FR/ML/MR/RL/RR`,
  `Blade_Pivot/Lift/Angle`, `Hydraulic_L/R`, `Salt_Hopper`, `Salt_Spreader`,
  `Steering_Wheel`, `Wiper_L/R`, `Beacon_L/R`, `Headlight_L/R`, `Driver_Seat`,
  `Camera_Cabin`).
