<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Project Snowplow — GLB Asset Contract

This document specifies the binary glTF 2.0 (`.glb`) asset contract, node hierarchy, PBR material rules, collision proxies, coordinate scale, and permissive provenance requirements for the Project Snowplow winter downtown open-world mode in `z23-openworld`.

When optional external `.glb` bundles are absent, `z23-openworld --snowplow` renders an isomorphic procedural C23 fallback matching the exact 24-node truck kinematics, dimensions, and shader material channels defined below.

---

## 1. Coordinate System & Scale (`zcontract` Alignment)

All assets MUST conform strictly to the `zcontract` spatial convention:

| Property | Contract Rule |
|---|---|
| Handedness | Right-handed Cartesian (`+X` right / East, `+Y` up, `-Z` forward / North) |
| Linear unit | `1.0` unit = `1.0 m` (metres) |
| Angular unit | Radians in runtime transforms; glTF node rotations stored as unit quaternions (`|q|^2 = 1 ± 1e-12`) |
| Scale | Baked to `(1.0, 1.0, 1.0)` on every static mesh node; no negative scale / inverted winding |
| Winding & normals | Counter-clockwise (CCW) outward front faces, unit-length outward vertex normals, MikkTSpace tangents with handedness `w in {-1, +1}` |
| Vehicle origin | Ground contact plane at `Y = 0.0 m`, longitudinal center at `Z = 0.0 m`, front bumper toward `-Z`, lateral centerline at `X = 0.0 m` |
| Building origin | Sidewalk ground datum at `Y = 0.0 m`, front storefront facade flush with `Z = 0.0 m` facing `-Z` (rotated by `90°` increments at placement) |
| Furniture & tree origin | Base pivot resting on sidewalk/curb datum at `Y = 0.0 m` |

---

## 2. The Six Core GLB Assets

Every asset is packaged as a single self-contained binary glTF 2.0 `.glb` with embedded geometry buffers and embedded textures (PNG or KTX2/UASTC). External URI references are forbidden.

| # | Asset Filename | Purpose | Target Triangle Budget | Key Contents |
|---|---|---|---|---|
| 1 | `Z23_Snowplow_Truck.glb` | Hero articulated 3-axle municipal heavy snowplow truck (`~8.4 m` L × `2.55 m` W × `3.35 m` H, `3.6 m` moldboard blade) | `35,000 – 65,000` tris (LOD0), `<= 12,000` (LOD1) | Chassis, safety-orange cab, 6 wheels across 3 axles, hydraulic articulated plow blade, salt hopper/spreader, roof beacons, headlights, interior driver anchor, and all 24 exact named nodes |
| 2 | `Z23_Snowplow_Cabin.glb` | High-detail 1st-person driver cabin interior aligned to `Camera_Cabin` | `20,000 – 45,000` tris | Steering column & wheel, backlit instrument cluster, plow lift/angle hydraulic levers, A-pillars, heated side mirror stalks, defroster vents, dual windshield wipers, radio/beacon switches |
| 3 | `Z23_Winter_Downtown.glb` | Modular 4-block winter downtown architectural kit & player house | `4,000 – 18,000` tris per building module | Multi-story brick/brownstone/limestone storefronts (`2–5` stories), recessed glowing storefront windows with parallax/interior backing cards, awnings, snow-draped parapets, illuminated player house shell |
| 4 | `Z23_Winter_Traffic.glb` | Winter civilian & municipal traffic vehicle kit | `6,000 – 14,000` tris per vehicle | Winter sedan, compact SUV, municipal utility van, transit bus; separated wheel nodes (`Wheel_FL/FR/RL/RR`), emissive headlight/taillight masks, roof snow-cap material slot |
| 5 | `Z23_Winter_StreetFurniture.glb` | Blue-hour winter streetscape props | `300 – 2,500` tris per prop | Warm sodium cobra-head & heritage streetlights (`2700 K`), traffic signals, fire hydrants, bus shelters, parking meters, municipal grit/salt bins, bollards, street signs |
| 6 | `Z23_Winter_Vegetation.glb` | Urban winter trees & planters | `1,500 – 6,000` tris per tree | Snow-laden spruce/pine evergreens, dormant winter deciduous street trees with snow-dusted limbs, cast-iron tree grates & masonry planters |

---

## 3. Exact 24 Named Truck Nodes (`Z23_Snowplow_Truck.glb`)

`Z23_Snowplow_Truck.glb` MUST contain all **24** named scene nodes below with exact case-sensitive spellings. Runtime kinematics in `openworld_snowplow_sim.c` bind directly to these names (`sp_truck_node_name()`).

| # | Exact Node Name | Parent Node | Local Pivot Origin (m, Truck Space) | Articulation / Runtime Driver |
|---|---|---|---|---|
| 1 | `Chassis` | *(root)* | `(0.00, 0.85, 0.00)` | Rigid body root; frame rails, axles, bumper, mudflaps |
| 2 | `Cab` | `Chassis` | `(0.00, 1.85, -1.75)` | Fixed to chassis (optional subtle spring-damper suspension pitch) |
| 3 | `Wheel_FL` | `Chassis` | `(-1.12, 0.54, -2.55)` | Steer around `+Y` (`±0.52 rad`), roll spin around `+X` |
| 4 | `Wheel_FR` | `Chassis` | `(+1.12, 0.54, -2.55)` | Steer around `+Y` (`±0.52 rad`), roll spin around `+X` |
| 5 | `Wheel_ML` | `Chassis` | `(-1.12, 0.54, +1.05)` | Dual rear-tandem forward left; roll spin around `+X` |
| 6 | `Wheel_MR` | `Chassis` | `(+1.12, 0.54, +1.05)` | Dual rear-tandem forward right; roll spin around `+X` |
| 7 | `Wheel_RL` | `Chassis` | `(-1.12, 0.54, +2.45)` | Dual rear-tandem aft left; roll spin around `+X` |
| 8 | `Wheel_RR` | `Chassis` | `(+1.12, 0.54, +2.45)` | Dual rear-tandem aft right; roll spin around `+X` |
| 9 | `Blade_Pivot` | `Chassis` | `(0.00, 0.72, -3.55)` | Front push-frame hitch mount attached to chassis nose |
| 10 | `Blade_Lift` | `Blade_Pivot` | `(0.00, 0.00, -0.35)` | Vertical lift translation `Y in [0.00, +0.55] m` and pitch tilt around `+X` |
| 11 | `Blade_Angle` | `Blade_Lift` | `(0.00, -0.10, -0.35)` | Moldboard yaw swing around `+Y` (`[-0.55, +0.55] rad`) pushing snow laterally |
| 12 | `Hydraulic_L` | `Blade_Pivot` | `(-0.55, 0.12, -0.10)` | Left angling/lift hydraulic ram; tracks `Blade_Angle` left clevis |
| 13 | `Hydraulic_R` | `Blade_Pivot` | `(+0.55, 0.12, -0.10)` | Right angling/lift hydraulic ram; tracks `Blade_Angle` right clevis |
| 14 | `Salt_Hopper` | `Chassis` | `(0.00, 1.75, +1.45)` | Rear V-box stainless/orange salt & sand bed mounted over tandem axles |
| 15 | `Salt_Spreader` | `Salt_Hopper` | `(0.00, -0.82, +2.25)` | Rear spinner disc & chute; spins around `+Y` when spreading |
| 16 | `Steering_Wheel` | `Cab` | `(-0.58, 0.12, -0.45)` | Rotates around column axis proportional to `steer_angle * 6.5` |
| 17 | `Wiper_L` | `Cab` | `(-0.48, 0.25, -1.16)` | Left windshield wiper; sweeps `±0.55 rad` around windshield normal |
| 18 | `Wiper_R` | `Cab` | `(+0.48, 0.25, -1.16)` | Right windshield wiper; sweeps `±0.55 rad` around windshield normal |
| 19 | `Beacon_L` | `Cab` | `(-0.78, 1.38, -0.15)` | Left roof amber strobe beacon; rotating reflector phase `0` |
| 20 | `Beacon_R` | `Cab` | `(+0.78, 1.38, -0.15)` | Right roof amber strobe beacon; counter-rotating phase `π` |
| 21 | `Headlight_L` | `Cab` | `(-0.88, -0.55, -1.48)` | Left forward high-output plow headlight emitter & spotlight anchor |
| 22 | `Headlight_R` | `Cab` | `(+0.88, -0.55, -1.48)` | Right forward high-output plow headlight emitter & spotlight anchor |
| 23 | `Driver_Seat` | `Cab` | `(-0.58, -0.22, +0.18)` | Driver seat anchor for seated avatar placement |
| 24 | `Camera_Cabin` | `Cab` | `(-0.58, 0.56, +0.08)` | 1st-person driver eye camera anchor facing `-Z` through windshield |

---

## 4. PBR Material, Texture & Shader Channel Rules

All meshes use the glTF 2.0 Metallic-Roughness PBR model matching the `openworld_snowplow_shaders.h` GLSL 330 renderer:

1. **Base Color (`baseColorTexture` / `baseColorFactor`)**
   - Stored in **sRGB**. Albedo luminance MUST stay within physically plausible dielectric bounds (`0.04` for dark wet asphalt / rubber tires up to `0.85` for fresh clean snow; never pure `0.0` or `1.0`).
   - Municipal snowplow safety orange reference: linear `(0.76, 0.21, 0.03)` (`#E86614` sRGB).
2. **Metallic-Roughness (`metallicRoughnessTexture`)**
   - Stored in **linear** color space:
     - `G` channel = **Roughness** (`0.08–0.18` wet asphalt / glass, `0.22–0.35` painted cab metal, `0.55–0.78` snowpack, `0.78–0.92` brick/concrete).
     - `B` channel = **Metallic** (`0.0` dielectric snow/brick/rubber/asphalt, `0.85–1.0` bare steel moldboard cutting edge, chrome hydraulic rods, stainless salt hopper).
     - `R` channel = optional **Ambient Occlusion** (ORM packing supported).
3. **Normal Map (`normalTexture`)**
   - Stored in **linear** color space, OpenGL tangent-space convention (`+X` right, `+Y` up, `+Z` outward).
4. **Emissive (`emissiveTexture` / `emissiveFactor` + `KHR_materials_emissive_strength`)**
   - Stored in **linear** color space; HDR strength drives the real-time separable Gaussian bloom + ACES filmic pipeline:
     - Warm storefront interior windows: `emissive_strength = 2.0 – 3.0`, warm tungsten `(1.00, 0.72, 0.36)`.
     - Sodium vapor streetlamps: `emissive_strength = 3.5 – 4.5`, warm sodium `(1.00, 0.68, 0.28)`.
     - Snowplow `Headlight_L` / `Headlight_R`: `emissive_strength = 5.0 – 6.5`, crisp warm-white `(1.00, 0.94, 0.80)`.
     - Rotating `Beacon_L` / `Beacon_R`: `emissive_strength = 5.5 – 7.0`, municipal amber `(1.00, 0.45, 0.04)`.
     - Traffic taillights: `emissive_strength = 2.5 – 3.5`, deep red `(1.00, 0.08, 0.04)`.
5. **Snow Accumulation & Wetness Convention**
   - Upward-facing exterior surfaces (`N.y > 0.55`) support dynamic shader snow-dusting via `uMatExtra.x` (`snowCap`).
   - Interior meshes (`Z23_Snowplow_Cabin.glb` and recessed interiors) MUST set `snowCap = 0.0` so snowfall never frosts interior surfaces.
6. **Texture Resolution Caps**
   - Hero truck & cabin textures: max `2048×2048`.
   - Downtown building trim sheets & traffic: max `1024×1024`.
   - Street furniture & vegetation: max `512×512`.

---

## 5. Collision Proxy Rules

Renderable meshes are NEVER used directly for triangle-soup collision. Every `.glb` bundle that participates in physics MUST supply lightweight collision proxy nodes:

- **Naming:** Prefix `COL_` followed by the owning node or volume identifier:
  - `COL_Chassis` — primary truck body bounding hull (`2.55 m × 2.90 m × 7.60 m`)
  - `COL_Blade` — dynamic plow sweep box attached under `Blade_Angle` (`3.60 m × 1.05 m × 0.45 m`)
  - `COL_Building_<id>` — axis-aligned boxes for downtown facades and player house walls
  - `COL_Prop_<id>` — cylinder/box proxies for streetlights, hydrants, and tree trunks
- **Geometry:** Closed, convex, watertight hulls (`<= 32` vertices per proxy) or oriented boxes.
- **Visibility:** Tagged with glTF `extras.z23_collision_only = true` so the GPU renderer skips drawing them while the physics solver extracts their exact bounds on load.

---

## 6. Permissive / CC0 Provenance Tracking

Every external `.glb` admitted into Project Snowplow MUST satisfy strict open provenance and brand-free repository hygiene:

1. **Admitted Licenses Only:** `CC0-1.0`, `Apache-2.0`, `MIT`, or `BSD-3-Clause`.
   - **Forbidden:** `CC-BY-NC`, `CC-BY-ND`, `GPL`/`LGPL` copyleft asset packs, proprietary marketplace rips, AI-scraped copyrighted meshes, or third-party vehicle/retail trademarks and logos.
2. **Content-Addressed Manifest (`zcontract` SHA3-256):**
   - Each `.glb` is tracked by a JSON provenance record recording:
     - `asset_name` (one of the 6 canonical `.glb` filenames above)
     - `sha3_256` (64 lowercase hex digest of the exact `.glb` bytes)
     - `license_spdx` (`CC0-1.0` / `Apache-2.0` / `MIT` / `BSD-3-Clause`)
     - `author` and `source_url` (or `procedural_c23` for built-in geometry)
     - `verified_nodes` (count of verified required named nodes; `24` for `Z23_Snowplow_Truck.glb`)
     - `triangle_count` and `max_texture_dim`
3. **Validation Gate:** Before any `.glb` replaces the procedural C23 fallback at runtime, the loader verifies:
   - SHA3-256 digest matches the signed/pinned manifest entry,
   - glTF 2.0 header magic (`0x46546C67`) and version (`2`) are valid,
   - All required node names (24 nodes for `Z23_Snowplow_Truck.glb`) exist with valid finite transforms,
   - No external URI escapes the `.glb` binary chunk.
