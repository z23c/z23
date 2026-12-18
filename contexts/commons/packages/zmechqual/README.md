# zmechqual

This M4 T4 fixture qualifies a simulated 6061-T6 radial arm with a square
section. Call `zmq_qualify_all(&report)` for the 12 mm reference or
`zmq_qualify(side_m, &report)` to vary the width from 2 to 20 mm. A width
inside that range can still fail the quality or strength checks. Failure
returns zero and clears any supplied report. The caller owns the report.
The largest local object is the fixed capacity CAD mesh. No heap is needed.

## Physical model

* zcad extrudes a square through 60 mm. zmesher partitions the eight
  corners into six positively oriented tetrahedra. Each must have radius
  ratio above 0.05 and minimum dihedral above 0.02 rad. Their volumes must
  sum to the analytic volume within 1e-15 cubic metres.
* zmaterialdb supplies density, Young's modulus and yield strength. The arm
  rotates about a transverse axis through one end. zmechanism reflects its
  inertia through a 16 to 64 tooth reduction with 92% efficiency.
* zmotor integrates a 12 V brushed DC drive for 401 one-millisecond ticks.
  A viscous brake applies 0.04 Nm per rad/s of previous output speed.
  The fixture checks instantaneous output power, step work against motor
  energy increments, gearbox loss and the motor's complete energy audit.
  Peak brake torque must stay at or below 3 Nm. The brake moment gives
  nominal root bending stress `6T / side³`, strain `stress / E` and yield
  margin `yield / stress - 1` which must reach at least one. This simplified
  load case excludes stress concentrations and fatigue.
* Every 20 ticks the fixture records brake torque and output angle.
  Sensor readings are `1.04T + 0.03` Nm and `0.97θ - 0.02` rad.
  zcalibrate fits inverse affine models on 11 alternating readings.
  Each maximum absolute error on the other 10 must decrease and be
  strictly below 1e-9 in its respective unit without extrapolation.

## Reproduction

Compile the package and all six manifest dependencies with their include
directories, the test or app entry point, C23 and the math library.
The digest is FNV-1a-64 over report measurements in declaration order,
raw before compensated, excluding the digest itself. Round each nonnegative
value to the nearest billionth (half up) and feed its integer count as eight
little-endian bytes. This avoids struct padding and native byte order.
The reference digest is `e4ec1f9b102c9d89`.
