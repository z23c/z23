# Flight control surfaces and guidance

This caller-owned C23 library models a fixed-wing aircraft controller for
simulation. It converts pilot inputs and optional heading, altitude, and speed
targets into rate-limited surface angles, control moments, and throttle demand.

Initialize a configuration from aircraft geometry, full-control aerodynamic
coefficients, and stall angle with `zfc_config_from_aircraft`. Zero-initialize
one `zfc_state` per aircraft. At each step, supply an independent flight sample
and command to `zfc_step`. The returned moments are control increments to be
combined with the simulation's baseline aerodynamic loads. Lift deltas are
positive upward and drag deltas are positive rearward.

The API uses radians, seconds, metres, pascals, newtons, and newton-metres.
Positive roll means right wing down, positive pitch means nose up, and positive
yaw means nose right. Heading increases clockwise from north. Signed pilot
controls use −1 to +1, and flap, spoiler, and throttle commands use 0 to 1.

| Surface | Travel (deg) | Slew (deg/s) |
| --- | ---: | ---: |
| Aileron | ±25 | 60 |
| Elevator | ±30 | 45 |
| Rudder | ±28 | 50 |
| Flaps | 0–40 | 8 |
| Spoilers | 0–55 | 45 |
| Pitch trim | ±8 | 3 |

Primary surfaces and pitch trim use inverse dynamic-pressure scheduling above
the configured reference pressure, initially 2500 Pa. Direct law takes pilot
commands with these actuator and pressure limits. Normal law also blends in
bank, load, and angle-of-attack protection and adds rudder feedback to damp yaw
rate relative to a coordinated turn. The bank limit is 67 degrees. The civil
load bounds are −1.0 and +2.5 g. The aerobatic bounds are −3.0 and +7.5 g.
Protection reduces outward command authority approaching a bound and requests
recovery beyond it. Actual bank and load depend on aircraft dynamics and
available actuator authority.

In normal law, heading hold takes the shortest turn and commands up to
30 degrees of bank. Altitude hold commands up to 8 m/s vertical speed and
15 degrees of pitch. Speed hold adjusts throttle about the pilot's baseline
and clamps it to 0–1. Individual holds can be combined. Invalid inputs and
unrepresentable loads leave caller state and output intact.
