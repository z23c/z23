# zimpulse

A double precision sequential impulse solver for caller-owned arrays. Build
with C23, the include directory, src/zimpulse.c and the math library.
See app/main.c for a single contact and tests/test_zimpulse.c for a pendulum
and a stack.

## One substep

1. Zero initialize the records. Supply disjoint body and constraint arrays,
   their counts and capacities, a time step in seconds and a sweep count.
   Apply external forces to velocities first. Positions are centers of mass.
   Supply inverse inertia diagonal in world coordinates. Zero inverse mass
   fixes a body and zero inverse inertia locks the corresponding rotation.
2. Refresh world-space arms from each center to its anchor. Supply a unit
   axis pointing from A toward B for contacts, or along the free joint axis
   attached to A. For joints supply the small world rotation vector of B
   relative to its desired orientation on A as angular_error.
3. Call zi_solve. On success integrate position with velocity plus push,
   and orientation with spin plus turn. Carry only velocity and spin to the
   next substep. The caller updates geometry and selects active contacts.
4. Set warm for a persistent constraint at unchanged step size and basis.
   Clear lambda when changing pairs or frames. The residual measures the
   largest absolute impulse change in a trial sweep of each constraint
   against the final velocities, including penetration correction.

## Constraints

Contact lambda entries hold the normal and two tangent impulses. Restitution
uses the incoming closing speed above threshold. The friction update uses
the largest eigenvalue of the tangent effective inverse mass matrix and
projects the impulse pair onto a disk of radius friction times normal impulse.
Positive depth requests a separate separating speed of erp times depth
divided by the step duration.

Ball joints constrain three anchor coordinates. Hinges add two angular
rows. Sliders constrain two transverse coordinates and all three rotations.
Row six drives hinge angular speed or slider linear speed, with impulse
bounded by effort times step duration. Effort is torque or force and zero
disables the motor. Joint cfm adds inverse mass to the diagonal and
erp sets the fraction of geometric error recovered per step.

Use finite inputs, nonnegative material and compliance values, and erp and
restitution in [0,1]. Scalar magnitudes, vector norms and impulse magnitudes
are limited to 1e12, with inverse inertia bounded per component. Time steps
start at 1e-12 and sweep counts range from 1 to 1000000. Invalid inputs
return false before solving. Discard the step if numerical results exceed
bounds during solving. Rows with zero effective inverse mass are skipped.
