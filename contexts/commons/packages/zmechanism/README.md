# zmechanism

Small ISO C23 models for mechanical assemblies. Include
`zmechanism/zmechanism.h` and link the source with the system math library.
Functions in this header return true on success. Failure clears every field of a
non-null result. Pass a readable array of the stated length and separate
caller-owned output storage. The library allocates no heap memory.

## Conventions

- Each gear stage uses output teeth divided by input teeth. Speed divides by
  the combined ratio R, torque multiplies by R times total efficiency E,
  and load inertia reflects as J/(R² E). Positive axes follow each shaft's
  driven direction. Reverse the axis for each external mesh when expressing
  speeds in one global frame. Backlash is the full clearance in output
  radians. Each subsequent stage divides upstream clearance by its ratio.
  Pass the previous gap and the ideal output increment to the backlash
  step. Accumulate only the returned motion.
- For a solid circular shaft, J = πd⁴/32, stiffness = GJ/L, twist = T/k
  and signed surface stress = Td/(2J). Use Pa, m and N·m.
- The spring clamps the supplied position to its stops and reverses only
  outward velocity by the restitution fraction. The returned force is
  −k(x−rest)−cv after contact. It excludes the impact impulse. Use N/m
  and N·s/m for translation or N·m/rad and N·m·s/rad for rotation.
- The four-bar ground runs along positive x from the origin. Angles are
  counterclockwise in radians. Branch +1 places the joint left of the
  directed line from crank tip to rocker pivot. Transmission angle is
  the included angle in [0, π]. Tangency is allowed. Coincident circle
  centers, impossible quadrilaterals and unreachable poses fail.
- An open belt uses the smaller wrap angle. Enter radii and center distance
  in m and slack tension in N. The driver torque limit is the driver radius
  times slack tension times expm1(friction × wrap). Slip starts strictly
  above this limit in either direction. The output speed is nominal.

## Numerical domain

Physical dimensions, load inertia, stiffness, slack tension and friction
are positive. Damping and clearance can be zero. Restitution lies in [0,1]
and efficiency in (0,1]. All inputs must be finite. Nonzero scalar inputs
have magnitude 1e−20 through 1e20, except backlash steps accept magnitudes
up to 1e40 including arbitrarily small increments. Intermediate gear ratios
and efficiencies must stay within 1e−40 through 1e40 and accumulated play
at most 1e40. The Capstan exponent must be positive and at most 600.
Four-bar lengths may span at most a factor of 1e8 to keep the shortest
link resolved near tangency. These bounds keep products representable with binary64 arithmetic.

## Run

```sh
cc -std=c23 -O2 -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -O2 -DZMECH_BENCHMARK -Iinclude src/*.c tests/test_zmechanism.c -lm -o test_mechanism
./demo
./test_mechanism
```

The test hashes newline-separated numerical results formatted to 12
significant digits with FNV-1a-64. Assertions use unrounded values.

Apache-2.0

## Articulated dynamics

Include `zmechanism/zmechanism.h`. Zero-initialize the model and state.
Supply a separate workspace. Index the root first with parent −1, then
each child after its parent, up to 32 links. At zero displacement the
frames align. Place the joint at its offset in the parent frame. Use
positive masses and nonnegative principal moments about the center of
mass in body axes. Point masses work when every projected inertia is
positive. Set the first quaternion component to one for identity.

Forward dynamics uses three linear passes. It reports joint accelerations
and body spatial accelerations with gravity subtracted. The composite
calculation locks all joints and accumulates subtree inertias. Energy
sums kinetic energy and gravitational potential relative to world zero.
Each call overwrites scratch. A failed step preserves the input state.
Choose classical RK4 or semi-implicit Euler with a positive time step
and constant generalized efforts. The 16-link benchmark measures mean
process CPU time over 2,000 forward solves including repeatability checks.
