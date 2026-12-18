# Anatomical joint limits

The solver projects local bone orientations around the neutral bind rotation.
It provides six constraint types and conservative adult animation presets.
Orient each preset's axes to the rig's bind frame, including the direction
of positive flexion on each hinge. All angles are in radians.

- Use `zjl_project_joint` for hard projection and `zjl_measure_violation`
  for the shortest-arc angle between the input and its hard projection.
- Use `zjl_limit_delta` or `zjl_limit_velocity` for chart-space motion.
  The swing chart is the exponential map in the plane perpendicular to the
  twist axis. The ellipse uses closest-point projection in that plane.
  Radii below `1e-15 rad` use the major-axis segment for exterior inputs,
  within `1e-7 rad` of the exact closest point.
  Saddle joints allow two independent swing coordinates and remove axial twist.
- Use `zjl_project_pose` with topologically ordered bones and caller-owned
  scratch. An optional update callback lets a coupled solver revise the next
  chain proposal between hard passes. The report gives input and final
  violation, largest applied rotation and sum of squared applied rotations.

Quaternion outputs use the input hemisphere. At an antipodal swing, the
decomposition uses identity twist by convention. An elliptical projection
at the same singularity chooses a twist that moves the swing direction
toward the major axis within the allowed interval. Near that singularity,
the pose pass can inset the cone slightly to preserve feasibility after
converting back to the rig's float storage.

The example covers 200 deterministic perturbations with 15 movable joints.
The pelvis and one spine segment are fixed in its 17-bone skeleton.
