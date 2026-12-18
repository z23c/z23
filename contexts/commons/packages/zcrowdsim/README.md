# zcrowdsim

A C23 local velocity solver for moving disks and stationary segments.
Build the passing demo from this directory with
`cc -std=c23 -Iinclude src/zcrowdsim.c app/main.c -lm`.

## Running a step

Supply positions, current velocities, preferred velocities, radii and speed
limits. Provide separate buffers for at least one next velocity per agent
and twice the sum of the wall count and the number of other agents in planes.
Plane storage may be omitted for a lone agent without walls. Capacities count
elements. All arrays and the statistics object must be disjoint.

`zcrowdsim_run` solves from a common snapshot, then moves all agents together.
Preferences persist across steps. To steer toward destinations, recompute them
before each one-step call. Use a horizon covering the approaching encounter
and a neighbor radius covering possible travel plus both radii. Short horizons
can leave perfectly symmetric approaches stalled. Local avoidance cannot
guarantee progress in every layout.

Each neighbor contributes half the relative correction from the nearest
velocity obstacle boundary. Overlaps use the step duration for recovery.
Each wall contributes a full supporting constraint at its closest point,
including endpoints. This conservative bound permits sliding along the face.
The solver clips chords of the speed disk in input order. For incompatible
constraints it minimizes the largest signed velocity deficit across all
planes. In that case even a wall constraint may be violated.

## Results and limits

Statistics include the minimum center distance and surface clearance over
continuous linear motion during all completed steps. Both use DBL_MAX without
pairs. Fallbacks count agent solves. The last step's stalled count includes
agents moving below 1e-8 with preferred speed above 1e-8.

Use positive agent and step counts. Coordinates, velocity components, radii,
speed limits, neighbor radius and times have magnitude at most 1e12.
Radii, wall lengths and step durations must be at least 1e-9. The horizon
must span at least one step. Speed limits and neighbor radius are nonnegative.
Invalid input returns false before motion. If a position would leave range,
the call returns false with only prior complete steps applied.
