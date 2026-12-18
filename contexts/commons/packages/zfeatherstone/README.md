# zfeatherstone

Double precision articulated tree dynamics in C23. See `app/main.c` for a
damped pendulum advanced in one millisecond steps.

## Frames and coordinates

Start with zeroed structures. List up to 32 bodies in parent order. A parent
of -1 attaches to the world. Each moving joint takes one entry in each joint
array in body order. Fixed bodies contribute inertia and take no entry.

The offset locates the joint in the parent frame. At zero displacement the
frames align. Give a unit axis for rotation in radians or translation in
length units. Supply a positive mass, a local center of mass and three
positive central moments along the body axes. The caller chooses physically
realizable moments. Gravity is a world acceleration.

Motion vectors hold angular then linear velocity. Force vectors hold moment
then force. After `zf_fk`, each link holds its local velocity and Plucker
motion transforms from parent and world in `up` and `world`. Apply the
transpose to carry a force in the opposite direction.

## Dynamics

Pass separate storage for every argument, including the work area. The
model routines return false on invalid data, overlap or nonfinite results.
Only the work area can change on failure. Spatial primitives operate
directly on values and assume valid inputs.

- `zf_aba` computes acceleration from applied effort in linear time.
- `zf_rnea` recovers the required applied effort in linear time.
- `zf_crba` fills the symmetric mass matrix in the leading joint block.
  Each column visits the ancestors of its joint.
- `zf_rk4` advances by one positive time step at constant applied effort.
  Each stage evaluates the joint drives again.

The drive adds kp times position error minus kd times speed. Outside the
lower and upper bounds, stiffness acts toward the nearer bound and damping
opposes further travel away from it. Zero gains disable these effects.
Inverse dynamics subtracts the same drive contributions.
