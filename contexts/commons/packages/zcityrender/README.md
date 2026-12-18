# zcityrender

Pure ISO C23, caller-owned modular winter downtown architecture and GPU mesh/instance baker (`zcrn_` prefix).

## Capabilities

- **4-Block Winter Downtown Architecture**: Composes `zcity` (`zcity_layout_generate`), `zroadmesh` (`zrm_generate_road`), and `zbuilding` (`zbld_solve_stair`) to bake multi-story brick/stone/cornice facades, recessed illuminated storefront bays, warm lit upper windows, pitched and parapet snow-capped roofs, wet asphalt roads/curbs/sidewalks, streetlamps (with anchor output), and traffic/pedestrian proxies.
- **Articulated 24-Node Municipal Snowplow Truck Hierarchy**: Evaluates parent-child 4x4 column-major transforms and world AABBs for the exact 24 GLB contract nodes (`Chassis`, `Cab`, `Wheel_FL`, `Wheel_FR`, `Wheel_ML`, `Wheel_MR`, `Wheel_RL`, `Wheel_RR`, `Blade_Pivot`, `Blade_Lift`, `Blade_Angle`, `Hydraulic_L`, `Hydraulic_R`, `Salt_Hopper`, `Salt_Spreader`, `Steering_Wheel`, `Wiper_L`, `Wiper_R`, `Beacon_L`, `Beacon_R`, `Headlight_L`, `Headlight_R`, `Driver_Seat`, `Camera_Cabin`) and bakes indexed PBR truck geometry.
- **3-Tier LODs, AABB Culling & Cell Residency Streaming**: Bakes `LOD0_HIGH`, `LOD1_MEDIUM`, and `LOD2_LOW` index slices per block cell, extracts normalized 6-plane frustums (`zcrn_frustum_from_vp`), performs AABB frustum culling (`zcrn_frustum_test_aabb`), and advances bounded per-frame cell residency streaming (`UNLOADED -> LOADING -> RESIDENT -> EVICTING`), emitting GPU draw commands.
- **Indexed PBR GPU Buffers**: 64-byte aligned `struct zcrn_gpu_vertex` (`pos[3], normal[3], uv[2], color[4], rough_metal_emissive_mat[4]`) + `uint32_t` indices ready for OpenGL VAO/VBO or Vulkan `zvkpresent` upload.

## Constraints

- ISO C23, caller-owned buffers and workspace, zero heap allocations.
- Dependencies: `zcontract/zcontract`, `zcity/zcity`, `zroadmesh/zroadmesh`, `zbuilding/zbuilding`.
