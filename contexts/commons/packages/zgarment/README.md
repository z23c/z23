# zgarment

Fixed-step XPBD for cloth meshes and hair chains. Link the four C23 sources
with the math library and include `<zgarment/zgarment.h>`. See `app/main.c`
for a strand and `tests/test_zgarment.c` for a triangulated cape.

## Frame contract

Zero-initialize a caller-owned world and supply a separate work buffer.
Use metres, kilograms and seconds. Set positive mass even for pins. Set
iterations and substeps in [1,128], dt in [1e-7,1], mass in [1e-9,1e6].
Set max_capsules before adding bodies. Vector magnitudes, coefficients,
positive lengths and radii are bounded by 1e6. Use nonnegative damping,
compliance, friction and aerodynamic coefficients.

For each frame, set pin targets and capsule next_a and next_b in world
coordinates. For stationary objects use the current coordinates. A successful
step advances endpoints, particle state and time. On false, the world stays
unchanged. Check inputs, pin clearance, pose increments and substep count.
The scratch buffer may be reused after either result.

Edge rest values are lengths. Tethers run from pinned i to free j and limit
extension only. Bend rest is a signed angle in radians in [-pi,pi] from
the normal of (i,j,k) to that of (j,i,l) about i to j. Degenerate faces
skip lift and bending. Multipliers reset each substep. Wind adds a sinusoidal
gust with frequency in Hz. Face coefficients include density scaling.
Use strand_drag for point drag on chains without faces.

Contacts sample particles at substep endpoints. A zero-length capsule is a
sphere. Friction uses relative tangential motion at the closest bone point.
Contact clearance takes priority over link residuals. Conflicting pins or
unresolved overlaps can fail a step. Fast sweeps can cross between samples.
Increase substeps for fast motion or large explicit aerodynamic forces.
Finite iteration counts give approximate constraints.

The cape tests use 10 iterations per substep at 30, 60 and 120 Hz. Gravity
and 10 m/s wind use 4 substeps per frame. The moving capsules use 32 to
keep contact corrections small. At every frame boundary the tests require
absolute edge strain below 1% and, during the sweep, nonnegative clearance.

The digest is a diagnostic CRC of dynamic particle state and time for
same-build replay on the same platform. It provides no authentication.
