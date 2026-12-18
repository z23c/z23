# ztruck

Caller-owned multi-axle heavy municipal vehicle dynamics (2, 3, or 4 axles) in
pure ISO C23.

## Highlights

- Configurable 2-, 3-, or 4-axle chassis; default is a 3-axle 6x4 / 6x6 tandem
  municipal snowplow truck (~18,000 kg GVW with configurable salt hopper mass).
- Canonical GLB scene-graph node names exposed in `ztruck.h`: `Chassis`, `Cab`,
  `Salt_Hopper`, and `Wheel_FL`, `Wheel_FR`, `Wheel_ML`, `Wheel_MR`, `Wheel_RL`,
  `Wheel_RR` via `ztrk_wheel_name()`.
- Dynamic inertia tensor and CG shift from hopper payload mass.
- Ackermann steering geometry on steered axles and dynamic longitudinal/lateral
  load transfer coupled with `zsuspension`.
- Per-wheel surface friction via `zsurfacegrip` and combined slip forces via
  `ztire`.
- Diesel engine, transmission (forward + reverse), lockable differential, and
  6x4/6x6 torque distribution via `zdrivetrain`.
- Grade hill-climbing, service and engine braking, and front-hitch snowplow
  drag/reaction wrench coupling.
- Deterministic FNV-1a replay digest via `zcontract`. Zero dynamic allocation.
