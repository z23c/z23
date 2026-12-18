# zhairphys

A discrete elastic strand with 2 to 128 vertices. Compile both source files
with the public include directory and link the math library. The caller owns
the rod and results. Calls use bounded automatic storage and require disjoint
arguments. A failed call returns false and leaves the destination unchanged.

Initialize with positions, bending stiffness, torsional stiffness and line
density. Initial lengths become rest lengths. Stiffnesses may be zero.
Positive lengths, density and time steps start at 1e-15. The upper magnitude
bound for scalar inputs and vector components is 1e30.

## Geometry and energy

Edge i starts at node i. Initial reference axes follow spatial parallel
transport. Each step transports them in time by the shortest rotation.
Sample u and v track those axes. Rotating them by theta radians gives m1
and m2. The separate bishop_u and bishop_v follow spatial transport from
the first edge on every evaluation.

Interior sample i compares edges i-1 and i. Reference twist measures the
signed rotation from the transported left axis to the right axis, unwrapped
to the nearest previous value. Keep changes below half a turn per step.
Integrated twist adds the difference in edge angles. Each elastic term
uses half its stiffness times squared deviation divided by the mean of the
two rest lengths. Rest strains default to zero. To prescribe a curl, set
k1_bar and k2_bar at node i to the dot products of sample i kb with
sample i-1 m1 and m2 respectively. Set m_bar to sample i integrated twist.
A rigid rotation acts on positions, reference_t, reference_u, velocities
and loads. Keep theta and all three rest strains unchanged.

The curvature binormal equals twice the tangent cross product divided by
one plus their dot product. Let d be half the squared norm of the tangent
sum. For d below 1e-24, turn halfway around the incoming u axis, then
transport by the shortest rotation from the reversed tangent. Spatial
curvature there follows incoming u with magnitude sqrt(8e24). Both time
and space transport reject 1e-24 <= d < 4e-24 because shortest rotation
has no unique limit at reversal. Avoid stepping across that band.

## Motion

Set pinned on nodes and locked on angular degrees of freedom. Pin two
successive nodes to fix the end tangent. Node load is a force. Gravity is
an acceleration. Linear drag acts relative to wind. Damping acts on both
linear and angular velocity. Angular inertia uses edge mass times unit
squared radius. The step uses symplectic Euler with implicit damping,
then mass weighted length projection with accumulated multipliers.
Zero compliance gives rigid constraints. Use 1 to 10000 sweeps and reduce
the time step as stiffness increases. Two pinned endpoints retain their
positions even if the prescribed edge length is incompatible.

Evaluation returns elastic energies and internal forces and torques,
including reactions at anchors. The digest covers active state fields
in index order using binary64 values with signed zeros unified.
