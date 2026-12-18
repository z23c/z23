# zracing

Multiplayer racing and vehicle-physics qualification app for the Z23 C23
Creator SDK. The world is a caller-owned `struct zracing_world`: up to 64
racers step at a fixed 60 Hz with no heap allocation.

The step integrates an engine torque curve, a 6-speed gearbox, aerodynamic
drag, four-wheel suspension compression, lateral tire slip, Ackermann
steering, and track-boundary clamping. The closed circuit is a procedural
Catmull-Rom spline. Sectors stream in a small window and carry curvature,
banking, elevation, and ordered checkpoints (lap count and shortcut
rejection). Tuning profiles (`aero`, `grip`, `engine_power`,
`suspension_stiffness`, `mass`) are checked against safe bounds. Career
progress (best lap, XP, unlock tier) serializes to a 24-byte record with a
CRC-32.

Client prediction keeps an input-history ring and reconciles delayed server
snapshots with bounded render correction. Ghost capture replays the same
inputs to a bit-exact digest. `zracing_inspect_json` emits a structured
state document for AI inspection.

Apache-2.0 licensed.
