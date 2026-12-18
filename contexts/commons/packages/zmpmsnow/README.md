# zmpmsnow

Double precision moving least squares material point simulation on a square
or cubic grid of unit spacing. The demo drops a snow block and prints the
height and plastic volume ratio of its lower corner.

Initialize a configuration with `zmp_defaults` and each particle with
`zmp_rest`. Set positions, velocities, masses and reference volumes.
Supply separate arrays of particles and at least `side^dim` nodes to
`zmp_step`. Node indices vary fastest along x. Only the leading dimensions
of each vector and matrix participate. Use coordinates in [1, side−2].
Choose a time step small enough to resolve wave speeds and particle motion.

Each step scatters mass and momentum with quadratic splines and an affine
velocity field. The grid retains mass and velocity after gravity and wall
contact. Nodes within two cells of a face stop all motion for sticky walls,
remove normal motion for slip walls, or remove only inward motion for
separating walls. Gather updates velocity, affine gradient C, position and
elastic deformation F using (I + dt C) F.

Snow uses fixed corotated elasticity with exponential hardening. A Jacobi
singular value decomposition limits elastic compression and extension.
Sand uses logarithmic strain elasticity and a Drucker–Prager cone with
friction angle in radians. Mud shifts the cone apex by the cohesion
parameter in principal logarithmic strain. The plastic volume ratio tracks
the determinant removed by projection.

A false result indicates invalid input, insufficient grid space or numerical
failure. A failed step may leave grid data and earlier particles changed.
Keep a copy of particle state when retrying with a shorter step.
