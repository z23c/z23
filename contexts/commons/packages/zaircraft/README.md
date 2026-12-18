# zaircraft

Practical 6-DOF rigid-body flight dynamics for fixed-wing aircraft, helicopters and twin tilt-rotors, in strict SI units: metres, kilograms, seconds, radians, kelvin, newtons, and newton-metres.

This is an approximate coefficient model for simulation and games. It is not certified aircraft engineering, not a flight-test reduction, and not computational fluid dynamics. Structural loads, flutter, detailed propeller effects, and structural flexibility are outside the model. Do not use it to design, certify, or operate a real aircraft.

## Frames

Both frames are right-handed and use **+Z up**.

**World.** +X east, +Y north, +Z up. East × north = up. Altitude is `pos_m.z` in metres above the ISA sea-level datum. `ground_elev_m` is the ground's world Z. Height above the ground is `pos_m.z - ground_elev_m`. Gravity is `9.80665 m/s²` toward −Z.

**Body.** +X out the nose, +Y out the **left** wing (port), +Z up. Nose × left wing = up. `ori` rotates body vectors into world.

Body rates in `omega_rad_s`:

- `+x` rolls the right wing down
- `+y` pitches the nose down
- `+z` yaws the nose left

Angle of attack `alpha` is positive nose-up (`atan2(-w, u)` on body air-relative velocity). Sideslip `beta` is positive when the nose is left of the velocity vector. Positive elevator is trailing-edge down. With the trainer's negative `cm_de`, stick aft is a negative elevator and raises the nose.

## Model

- International Standard Atmosphere troposphere and lower stratosphere from `0` to `20 000 m`. Sea level is `1.225 kg/m³` and `288.15 K`. The lapse rate is `0.0065 K/m` up to `11 000 m`; temperature is constant above that.
- Lift, drag, and side force from `cl0`, `cl_alpha`, `cd0`, induced drag `induced_k * cl²`, and `cn_beta`.
- Past `alpha_stall_rad`, lift blends down toward a flat-plate sine and drag rises. `cl` stays finite.
- In ground effect (`0 <= height < wing_span_m`) induced drag is scaled by `(16 h/b)² / (1 + (16 h/b)²)` and lift is increased by up to 20 percent at the surface.
- Thrust is `throttle * max_thrust_n` along the nose. Fuel burn is `sfc_kg_per_n_s * thrust`. At zero fuel, thrust is zero. Fuel is clamped at zero.
- Pitch, roll, and yaw moments use `cm_*`, `cl_da`, `cl_p`, `cn_dr`, `cn_r`, and `cn_beta`, with rate hats `ω * length / (2 V)`. Inertia is diagonal.
- `zair_step_rk4` integrates position, world velocity, quaternion attitude, and body rate with classical RK4 and renormalizes the quaternion. If the aircraft sinks through `ground_elev_m`, height is set to the surface and downward speed is removed.
- `zair_solve_level_trim` solves steady level flight: lift plus the vertical part of thrust balances weight, thrust balances drag along the flight path, and pitch moment is zero. It assumes the ground is at world Z = 0 when it applies ground effect.

## Trainer

`zair_default_trainer` fills a light single-engine trainer in the region of a 1 100 kg aeroplane with a 16.2 m² wing and an 11.0 m span (mean chord `16.2/11` m). Inertias and coefficients are round reference values, not a flight manual.

## Numerical limits

- Caller-owned structs. The library allocates nothing.
- Rejected calls return `false`. Output structs are cleared to zero. `zair_step_rk4` leaves `*st` unchanged when it rejects.
- Inputs that are non-finite, have non-positive mass or inertia, non-positive wing geometry, a stall angle or lift slope that is not positive, `cm_de == 0`, negative drag terms, or controls outside elevator/aileron/rudder `[-1, 1]` and throttle `[0, 1]` are rejected.
- `dt_s` is in `(0, 1]`. Airspeed below about `1e-6 m/s` produces zero aerodynamic force. Trim asks for at least `12 m/s`.
- Quaternion RK4 is not a symplectic attitude integrator. Long steps near stall can tumble. Products of inertia are zero. Mach corrections are opt-in.

## Optional models

Include `zaircraft/zaircraft.h`. All storage belongs to the caller.
New calls return false on rejection and leave outputs unchanged.

- `zair_rotor_eval` integrates untwisted blade elements with uniform inflow.
  The positive-thrust solution uses oblique momentum balance with a bounded
  vortex-ring approximation during descent. The ground multiplier is
  `1 / (1 - (R cos(tilt) / (4 max(h, R/2)))²)`. Height is measured at the hub.
  Power includes propulsive and induced work, omitting profile and drive losses.
  Flapping and differential control are lumped moments. Autorotation, wake
  interference and rotor speed dynamics are outside this model.
- `zair_vtol_step` takes a commanded tilt in radians. It blends altitude
  and speed control, trims the elevator, damps body rates and applies rotor
  loads held over one rigid-body step. Use small steps (0.01 s in the demo).
  Shaft energy is external and does not consume fixed-wing fuel. The demo
  sweeps tilt over 25 s to allow the wing to pick up lift.
- `zair_mach_params` adjusts a fresh copy of the baseline parameters for
  air-relative speed and ISA altitude. Pass the copy to the existing force
  evaluator or integrator. The slope levels off near divergence and the
  fourth-power wave increment saturates at 0.10. Intended through Mach 1.2.
- `zair_wind_step` returns world velocity from linear shear above the surface,
  a Gaussian downdraft layer and filtered gusts. Start with zero filter
  memory and a seed. Specify positive advection speed even in hover, positive
  length scales in metres and per-axis stationary RMS in m/s. Resolve the
  shortest correlation time (length divided by advection speed) with several
  samples. Pass the resulting wind into either integrator.

## Build

```sh
cc -std=c23 -I include src/*.c tests/test_zaircraft.c -lm
cc -std=c23 -I include src/*.c app/main.c -lm
```

## License

Apache-2.0. See LICENSE.
