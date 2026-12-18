# zheadlight

Pure ISO C23, caller-owned municipal vehicle lighting, volumetric snowfall scattering, rotating amber beacon kinematics, wet-asphalt Fresnel specular evaluation, and std140 GPU UBO packing (`zhdl_` prefix).

## Capabilities

- **Dual Asymmetric Headlights (`Headlight_L`, `Headlight_R`)**: OFF / LOW / HIGH beam modes with ECE/SAE asymmetric vertical cutoff and curb-side kick-up, regularized inverse-square + smooth range attenuation, and column-major shadow-map `view`, `proj`, `view_proj`, and 6 frustum planes (OpenGL `[-1, 1]` and Vulkan `[0, 1]` depth conventions).
- **Volumetric Snowfall Scattering**: Henyey-Greenstein phase function (`zhdl_hg_phase`) and Beer-Lambert optical ray-marching (`zhdl_march_volumetric_snow`) through active headlight cones and roof beacons.
- **Dual Rotating / Strobing Amber Beacons (`Beacon_L`, `Beacon_R`)**: OFF, ROTATOR, STROBE (double-flash), and ALTERNATING municipal warning light profiles with phase offsets and sweeping beam attenuation.
- **Wet-Asphalt Fresnel Specular**: Integrates `zreflect` (`zref_dielectric`) with Schlick grazing blend, GGX microfacet specular lobe, water-film roughness smoothing, snow-cover blending, and wet pore diffuse darkening.
- **std140 GPU UBO Packing**: Fixed 384-byte (`96` float, 16-byte aligned) `struct zhdl_gpu_ubo` ready for direct GLSL 330 `glBufferSubData` or Vulkan UBO upload, plus deterministic quantized `zcontract_digest` fingerprinting.

## Constraints

- ISO C23, zero heap allocations (`malloc`/`free`-free), caller-owned storage.
- Dependencies: `zcontract/zcontract`, `zreflect/zreflect`.
