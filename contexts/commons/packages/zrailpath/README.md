# Railway track geometry and train motion

The library models trains moving on a directed spline network in either
direction. All persistent storage belongs to the caller. Track control points
and optional knot breaks are borrowed, so keep their arrays alive and
immutable. Serialize calls on a network and treat its public records as
read-only after initialization. IDs are zero-based. A removed train's slot can
be reused.

Initialize a network, add segments, and connect their ends or attach a turnout
to an incoming stem. Edges join at coincident endpoints with matching
tangents and gauge. Each segment has at most one incoming edge. Segments
use open, unweighted, regular splines with a horizontal tangent component
throughout. Join separate segments to close a loop. A gauge of zero selects
1.435 m. Each segment has equal-length blocks and a monotonic arc-length
table. Track sampling returns three-dimensional curvature and a cant angle
computed from signed lateral curvature, scaled by the caller and limited to
0.35 radians. Coordinates are right-handed with Y up.

Place a train by its front end with enough connected track behind it for the
whole consist. Car length, bogie spacing and inter-car gaps are distances
along the track. The bogies lie on the centerline. The car center is their
chord midpoint. Its forward axis follows the chord and its banked up axis
comes from the two track samples. Choose track radii and car dimensions
appropriate to the vehicle being modeled.

Step trains individually with signed throttle between −1 and 1, service brake
between 0 and 1, and an optional emergency brake that cuts traction.
Brake rates are limited to 100 m/s². Steps accept up to 10
seconds and subdivide into intervals of at most 0.05 seconds. Force uses
traction, grade and Davis resistance with speed in metres per second.
Velocity is signed in the direction of the segment. The turnout stays locked
while the last stem block or either first branch block is occupied. A train
can reverse through the same lined route. Topology stays fixed while any
train is present.

A signal reads red for a block occupied by a train and yellow for a clear
block immediately before a red block in the requested direction. The solver
looks ahead along the selected route and brakes toward a clearance point
before foreign occupancy, an unlined junction or the end of track. It also
uses line-speed limits for the consist and upcoming segments. A new hazard
inside the service braking distance can cause an immediate speed reduction.
The entire train reserves
blocks, including its overhangs and inter-car gaps. Each step commits the
train pose and block reservations together after validation.
