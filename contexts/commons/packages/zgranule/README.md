# zgranule

A three-dimensional discrete-element solver for dry spheres, sand and gravel.
The demo drops three grains beside a wall.

Initialize a zeroed `zg_world` and a second, separate output world. Set one
shared material, gravity and the active grains and planes. Call
`zg_step(input, output, dt)` and exchange the two pointers on success.
On failure keep the input and discard the output. Array indices identify
contacts. Clear `contacts` after moving or reordering bodies externally.

Use consistent units. Positions are sphere centers, spin is in radians per
unit time and each plane admits points with dot(normal, position) at least
offset. Supply inward unit normals. Young and shear moduli are effective
contact values. Restitution is in (0, 1]. Kinetic friction cannot exceed
static friction. Rolling resistance sets the moment limit as a fraction of
normal load times effective radius.

The normal spring follows the Hertz law. Tsuji damping scales with the
fourth root of indentation and is calibrated for separation at zero load.
Mindlin shear displacement is projected into the contact plane and updated
once per step. Sliding uses kinetic friction. An unloaded shear spring at
a sticking plane permits a coupled rolling and translation solve. Holding
a sphere on a slope requires both friction and rolling resistance.

Velocity Verlet uses two half kicks around a drift. Its conservative part
is symplectic. Resolve the shortest impact with many steps and check
convergence by halving the step. The grid uses the largest diameter and
checks 27 cells. There is no continuous collision detection.

Limits are 128 grains, 12 planes and 1024 loaded contacts. Use radii,
masses and moduli from 1e-12 to 1e12, time steps from 1e-15 to 1e6 and
friction and rolling coefficients from zero to 1e6. Vector magnitudes
must stay within 1e12 and centers within two billion cell widths of the
origin. Coincident centers or exceeded bounds cause a failed step.
