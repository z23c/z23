# zkinematics

Double precision articulated inverse kinematics in C23. The caller owns the
body, goals and results. Each call uses fixed local storage. Allow about
128 KiB of stack for a solver step.

## Frames and derivatives

Initialize the body to zero. Put the root first with parent -1 and give
each later joint an earlier parent index. Use up to 32 joints and 96 angles.
An offset translates in the parent frame before rotation. A hinge uses one
angle about its normalized local axis. A ball uses three intrinsic rotations
in X, Y, Z order. Angles are in radians. Each centroid is local to the
rotated frame. Use consistent length and mass units.

Call `zk_forward` for world origins, orientation columns and mass center.
Call `zk_measure` with a joint index and local point for its world position
and geometric Jacobian. Each column contains a world linear velocity and
angular velocity per radian, in joint order then angle order. With `ZK_COM`
the local point is ignored and the linear columns are mass averages.
Angular columns are then zero.

## Iteration

Set one to twelve point goals. Weights multiply squared errors on each
world axis. Zero skips an axis. Higher weights give soft priority. For
balance, plant the feet at their measured positions, add a hand goal and
choose a mass center target inside the support polygon with weights
`{1,0,1}`. To constrain orientation, target three noncollinear points
on a frame.

Call `zk_step` once per iteration and measure residuals until the chosen
tolerance or iteration limit. A successful step can be stationary at a
singularity or a bound. With weighted Jacobian J, weighted error e and
p = posture times (rest minus current angles), the update is

    p + Jᵀ (J Jᵀ + damping² I)⁻¹ (e − J p)

An augmented QR solve evaluates this expression. Damping makes the
null-space projection approximate. Larger damping can increase posture
influence on primary goals. The step scales uniformly to fit max_step
per angle, then clamps each angle to its limits.

## Inputs

Use disjoint objects and finite values of magnitude at most 1e12.
Hinge axes need length above 1e-12. Masses are nonnegative with total
at least 1e-12. Current and rest angles must lie inside inclusive limits.
Use damping at least 1e-12, posture in [0,1], positive max_step and
nonnegative weights with at least one active axis. Failure returns false
and preserves the caller's data.

Build the two-link example from this directory with
`cc -std=c23 -Iinclude src/*.c app/main.c -lm`.
