# zcabin

Caller-owned first-person municipal snowplow cab interior, instrumentation,
suspension-driven seat/eye pose interpolation, and left/right wing mirror
camera frustum synthesis in pure ISO C23.

## Features

- **Instrumentation**: damped `Steering_Wheel` multi-turn rotation, speedometer
  (m/s, mph, normalized needle), heavy diesel tachometer with redline lamp,
  hydraulic pressure gauge (PSI + low-pressure warning), blade height and yaw
  angle indicator needles, and salt-hopper level gauge with low-salt alert.
- **Cab Switches**: headlights, high-beam (gated by headlights), flashing amber
  roof beacon, wiper mode (`OFF`/`INTERMITTENT`/`LOW`/`HIGH`), defrost toggle
  and blower level, plow floodlights, and salt spreader master switch.
- **Pose Interpolation**: 3-DOF cab suspension (heave, pitch, roll) plus
  air-ride `Driver_Seat` vertical spring-damper driving interpolated poses for
  `Steering_Wheel`, `Driver_Seat`, and `Camera_Cabin` in right-handed `+Y` up,
  `-Z` forward `zcontract` coordinates.
- **Wing Mirrors**: left and right adjustable wing mirror camera orthonormal
  bases and 6-plane clipping frusta (`ax + by + cz + d >= 0`) with point
  containment test.
- **Fail-Closed & Deterministic**: zero heap allocation, strict finite/range
  validation leaving state and outputs untouched on error, and `zcontract`
  64-bit state digest.

Apache-2.0. See [LICENSE](LICENSE).
