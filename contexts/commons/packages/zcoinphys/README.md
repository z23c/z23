# zcoinphys

A rigid coin simulation with metres, seconds and radians. Positive Z points up.
Each solid cylinder has unit mass, a 12 mm radius and a thickness of 3 mm.
Gravity is 9.81 m/s². The axis is a unit vector along the cylinder. Spin is
angular velocity in world coordinates.

## Running a table

Keep a separate zcoin_world in static storage for each table. Its contact
buffers occupy about 2.2 MB. Initialize it with zcoin_init and two friction
coefficients satisfying 0 ≤ kinetic ≤ static ≤ 2. Add up to 256 coins with
zcoin_add and 16 fixtures with zcoin_attach. Both copy their inputs, which
must lie outside the world.

Use a plane with zero extents and a unit normal pointing toward the play area.
Use positive half sizes for an axis-aligned box. A finite box provides a shelf
with a drop edge. Drive the pusher by setting fixture velocity or acceleration
before zcoin_step. The simulation advances its center. See app/main.c for a
complete stroke and return.

Pass a duration from 0.0000001 to 0.02 seconds. Read coin positions and axes
after each successful step. Preserve indices, quiet times and solver storage.
A failed step restores the bodies, fixtures and previous active contacts.
Inactive buffers and scratch can change. The solver returns false on invalid
input or when the 2048 contact pairs, 512 substeps or convex iteration bounds
would be exceeded. Use shorter frames for very fast motion.

## Contact model

A 25 mm spatial grid visits neighboring cells in fixed order. Parallel coins
use intersecting circular caps or overlapping side segments. Tilted pairs use
analytic cylinder support and an expanding convex hull with a 0.1 nm distance
tolerance. Axes within 1e-7 radians use the parallel formulas. An 8 micrometre
contact margin preserves resting patches. Clipping against the shelf removes
support beyond its edge, so impulses on the remaining chord turn the coin.

Each substep matches up to four points per pair and reuses normal and tangent
impulses. A pressure solve distributes stack loads before sequential impulses
enforce nonpenetration and the friction cone. Separate corrective velocities
reduce overlap. Contact groups sleep together after 0.35 seconds at rest.

The qualification run checks stack height and energy, sticking and sliding,
tipping on either side of the edge, a 64-coin stroke with eight drops, fast
impacts, tilted contact, capacity and invalid inputs. Its digest mixes rounded
measurements in a fixed byte order.
