# zchassis

A fixed-step C23 ground vehicle model with caller-owned storage. Link with
the standard math library. The package has no package dependencies.

## Replay the example and tests

From the package directory, run the following commands.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -Iinclude src/*.c app/main.c -lm -o demo
./demo
cc -std=c23 -O2 -Wall -Wextra -Werror -Iinclude src/*.c tests/test_zchassis.c -lm -o check
./check
```

The demo brakes the coupe from 30 m/s on dry asphalt, wet asphalt, gravel and ice.
It hashes each 10 ms sample of distance, speed and each wheel's slip and
rotor temperature, then engine speed and forward speed during a standing
start to 100 km/h, with FNV-1a-64. Values are rounded to thousandths and
encoded as eight little-endian bytes modulo 2^64.

## Sports coupe

Include `zchassis/zchassis.h`. Initialize the car with
`zchassis_sports_coupe()` and motion with `zchassis_start(&car, speed)`.
Zero-initialize `struct zchassis_controls`, set its `pedals` fields and call
`zchassis_run(&car, &controls, &motion, .01, &motion)`. Check the boolean
result. A failed step clears the output. Steps of 1 µs through 50 ms use
substeps of at most 1 ms. Replay with the same build, math library and step
sequence. All storage belongs to the caller.

- The dry, wet, gravel and ice coefficients are 1.08, .76, .55 and .17.
  Peak force varies with load, temperature and wear. The tire reserves
  longitudinal force first and reduces lateral capacity inside the ellipse.
  Each wheel reports aligning torque in N m. Tread starts at 20 °C.
- The suspension approximates link geometry with a rising motion ratio.
  Body pitch and roll change corner travel and velocity. The bars couple
  opposite corners on each axle. The last quarter of travel adds quadratic
  stop force. This flat-road model has no unsprung mass or vertical flight.
- Set `layout` to `ZC_RWD`, `ZC_FWD` or `ZC_AWD` (equal axle shares).
  The three torque samples in N m correspond to idle, peak and redline.
  The automatic shifts at 93% and downshifts below 36% of redline with
  an overspeed guard. Set `automatic` false for manual operation. Pulse
  `shift` once per gear, through neutral to reverse. A clutch pedal of one
  disconnects the engine. Engagement ramps over 125 ms.
- Disable `abs_enabled`, `tcs` and `esc` independently for unassisted driving.
  Brake and traction controllers use predicted wheel torque at the slip
  target. The yaw controller applies differential braking. These idealized
  controls and tire coefficients are simulation presets.

## Original single-reduction model

Start with `zchassis_default()` and zero-initialize the input and state.
Set all four rotors to ambient (20 °C). For a rolling start set each
omega to vx divided by tire radius. Call `zchassis_step` at a fixed interval
from 1 µs to 50 ms. It subdivides intervals into equal steps of at most
2 ms. State and output may be the same object. A failed call returns false
and zeros the result, including an in-place state. Use distinct storage for
other inputs and outputs.

Use SI units and radians. Body axes point forward and left. Positive steer
turns left. Pitch is nose up and positive roll loads the right side.
Wheel arrays run front left, front right, rear left, rear right. Throttle
and brake range from zero to one. Steer is the virtual front-center angle
(up to ±1.2 rad with the turn center outside the track). Tire slip ratio
is circumferential speed minus forward speed divided by the greater of
1 m/s and absolute forward speed. Positive slip angle demands left force.

## Model scope

- Pure longitudinal and lateral Magic Formula curves share a circular
  friction limit. Peak grip decreases with load relative to 4 kN.
  Surface multipliers are 1.0, 0.55, 0.65 and 0.25 respectively.
- Static balance is 50/50. Compression and compression rate describe road
  excitation. Travel limits clamp bump displacement. Spring, shock and
  anti-roll loads redistribute weight. Axle and side transfer use the
  previous acceleration. Wheel lift redistributes load across contacts.
  Pitch and roll follow damped second-order responses to acceleration.
- A quadratic engine torque curve peaks at 340 N m at 4000 rpm. A fixed
  reduction drives the rear axle. The open differential splits evenly,
  limited slip biases toward the slower wheel and the locked axle solves
  a common angular speed against both tire reactions.
- ABS limits pressure toward 11% braking slip. Friction work heats each
  rotor with 3200 J/K capacity. Fade starts at 350 °C and bottoms at
  25% torque. Cooling approaches ambient with a 120 s time constant.
  Below 0.025 m/s braking settles a straight rolling vehicle to rest.

This is a flat-road simulation with prescribed road motion, simplified
body modes and idealized brake control. It omits vertical flight, tire
temperature, gear changes and hydraulic delays. The tests exercise the
default passenger car, including a speed-controlled skidpad and repeated
stops with rolling speed restored between runs.
