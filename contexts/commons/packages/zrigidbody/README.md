# zrigidbody

Double precision rigid body dynamics in C23. All data belongs to the caller.
Link the source with the standard math library. Each routine returns true
on success and leaves its output untouched on failure.

## Frames and mass properties

Use consistent units and radians. Quaternions are scalar first and rotate
local vectors into the parent frame. Supply a nonzero finite rotation for
every part, including points. The identity is `{1,0,0,0}`.

Give `zr_assemble` a nonempty array, its used count and its capacity in
elements. Keep the output separate from the array. Each part has positive
mass, uniform density and a center in assembly coordinates. Set unused
size components to zero.

| Shape | Size x | Size y | Size z |
| --- | --- | --- | --- |
| Box | width | depth | height |
| Sphere | radius | | |
| Cylinder | radius | | axial length |
| Capsule | radius | | length between hemisphere centers |
| Point | | | |

The cylinder and capsule follow local z. The result includes the center
of mass and the tensor about that center in assembly coordinates. Point
sets can produce singular tensors. Pass a symmetric tensor to
`zr_diagonalize` for increasing principal moments and a rotation from
principal to assembly axes. Every moment must be positive and the two
smaller moments must sum to at least the largest.

## Stepping

The state tracks the mass center and its velocity in world coordinates.
Orientation maps principal axes into the world. Supply angular velocity
and torque in principal coordinates and force in world coordinates.
Use nonnegative time increments.

* `zr_implicit` solves the backward Euler gyroscopic equation by Newton
  iteration. `zr_step` uses that result for the quaternion exponential
  in `zr_rotate` and advances position with the updated velocity.
* `zr_coast` advances free motion. It solves the same equation over a
  half step for the midpoint rate and rotates about that rate through
  twice the arctangent of half the step times the rate magnitude.
* `zr_measure` returns world angular momentum and rotational energy.

For free backward Euler motion the momentum increment is perpendicular
to the final body momentum. The squared momentum magnitude therefore
decreases by the squared increment. The midpoint rule instead makes the
increment perpendicular to the average momentum. Its matching rotation
preserves world momentum and the midpoint equations preserve energy up
to numerical error. The demo follows an intermediate axis spin.

A large step can lose accuracy or exhaust the 48 Newton iterations.
Retry a failed solve with a smaller step after checking the input range.
