# zsnowspray

Pure ISO C23, caller-owned GPU-ready winter particle simulation and interleaved GPU instance buffer packer (`zspr_` prefix).

## Capabilities

- **Blade-Tip Powder Plume**: Velocity and lateral cast coupled to truck speed, moldboard yaw angle, blade contact, and snow depth.
- **Turbulent Wind-Advected Wake**: Deterministic 3D spatial turbulence + ambient wind advection + aerodynamic drag trailing the truck body.
- **6-Wheel Slush/Snow Spray**: Tandem-axle 6-wheel emitters (`FL`, `FR`, `ML`, `MR`, `RL`, `RR`) with ballistic gravity and ground splash decay.
- **Camera-Wrapped Ambient Snowfall**: Toroidal 3D volume around the moving camera so dense falling snowflakes never drift out of frame.
- **Per-Particle Local Illumination & GPU Packing**: Evaluates headlights and rotating/strobing amber beacons via `zheadlight` plus up to 16 local streetlights, packing 48-byte vec4-aligned `struct zspr_gpu_instance` (`[pos.xyz, size]`, `[vel.xyz, age_norm]`, `[lit_rgba]`) for Vulkan SSBOs or OpenGL VBOs, plus tight 11-float interleaved `(pos_xyz, size, vel_xyz, lit_rgba)` buffers for `glBufferSubData`.

## Constraints

- ISO C23, caller-owned particle & instance arrays, zero heap allocations.
- Dependencies: `zcontract/zcontract`, `zheadlight/zheadlight`.
