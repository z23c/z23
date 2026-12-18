# zairground

Caller-owned C23 runway and flight dynamics for tricycle gear, taildraggers,
and rotorcraft skids. The library integrates one rigid body across ground
contact and flight. The caller supplies the controls, wind, surface, state
and any propeller station scratch.

## Coordinate and input conventions

- SI units. The world is east, north, up. Body axes point forward, left, up.
  The scalar-first quaternion rotates body vectors to world. Positive yaw
  turns left, positive pitch rate lowers the nose, and a negative elevator
  input commands nose-up on the reference airframe. Positive steer and rudder
  command left.
- The contact points are relative to the unloaded aircraft center of gravity
  in auxiliary, left-main, right-main order. The auxiliary point is the nose
  wheel in a tricycle and tailwheel in a taildragger. Its steer input describes
  the wheel angle, so the same wheel angle produces opposite low-speed yaw
  on the two layouts.
- Position Z is absolute altitude. Contact and ground effect use height
  above the runway. Wind is the world velocity of the air mass, so subtract
  it from ground velocity for aerodynamic and propulsion loads. The runway
  is a level, unbounded contact plane. Applications keep their own runway
  bounds and provide the controls for tracking and flare.

## Simulation loop

Call `zairground_reference` and `zairground_park` for an east-facing start,
or seed `state.aircraft` and `ZAG_AIRBORNE` with zero contact telemetry for an
air start. Apply the parking brake through `controls.parking_brake`. Set
`controls.flare` during a descending approach to enter `ZAG_APPROACH_FLARE`
within the configured flare height. Supply at least `propeller.count` station
entries to `zairground_step` for fixed-wing operation. Skids use the rotor
controls and accept an empty scratch buffer.

Failed calls leave state unchanged. Propeller scratch can contain intermediate
results. Use disjoint arguments. Use a positive step of at most 1/30 s.
Semi-implicit substeps at 240 Hz or faster resolve contact within each step.
The rate increases for stiffer gear. Beyond twice nominal gear travel or the
substep budget, the step fails and preserves the last state.

## Loads and phases

The gear uses a progressive spring, separately tunable compression and
rebound damping, and an overtravel bump stop. Positive normal load sets WOW.
Each patch reports stroke, load, the most recent touchdown sink rate and its
peak load. Tire cornering and combined grip depend on runway surface. Rolling
resistance and toe brakes oppose motion along each wheel. Brake torque
telemetry reports the applied brake contribution during motion. The static
parking hold uses available grip and has no wheel torque telemetry.

Airspeed drives the wing, propeller and control-surface moments. The effective
wing strip uses configured area, span, stall angle and zero-lift offset.
Near the runway it gains lift continuously as induced drag falls. Fixed-wing
throttle scales the forces and torque of a governed-speed propeller. Fuel
mass is caller managed. Runway steering fades with ground speed and unloads
with the auxiliary gear. Aerodynamic yaw authority rises with dynamic
pressure and includes the vertical-tail response to sideslip. The skid model
uses the rotor ground cushion and shares the strut contact solver.

WOW and flight controls distinguish taxi, takeoff roll and rotation from
flight. Touchdown is visible for at least one caller step when contact is
sustained. Rollout starts as the gear takes weight, continues through braking
to a stop, and allows another taxi or departure under renewed power. Skids
use parked, ground-motion, airborne and landing phases without a wheel roll
or rotation phase.

## Reproduce

From the repository root, run
`./build/bin/z23-capsule check zairground --root=.` to compile the package and
run the tests. The standalone app and tests share the taxi, crosswind
departure and paired dry/wet landing scenarios at 60 and 120 Hz. The tests
pin a digest of quantized observations and check malformed-input rejection
and skid contact.
