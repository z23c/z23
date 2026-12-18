# zwatercontact

Multi-point hull contact for boats, ships, seaplane floats, and amphibious
vehicles. Geometry, body state, contact history, and scratch storage are all
caller-owned.

## Setup

Use metres, seconds, kilograms, and radians in a right-handed frame with +Y
up and local -Z forward. Each station supplies a local center, maximum
displacement volume, wetted area scale, immersion radius, drag coefficient,
and entry coefficient. Place stations across the beam and along the length
to approximate the hull's waterplane and righting moments. Use the center of
mass in the same local coordinates and diagonal inertia about that center.
Body position is the world center of mass. Velocity and angular velocity
are expressed in world axes. The quaternion rotates local vectors into
world space.

Provide a surface callback that fills elevation, an upward normal, and the
local water velocity at the requested world X, Z, and time. Compose sea
surface motion and river current in the callback if both apply. Include
the vertical surface velocity for wave entry calculations. A frozen water
field is suitable for a static contact query.

Allocate one history element and one scratch element per station. Initialize
history to zero for a dry start. For a wet start, seed history with a contact
query to avoid artificial entry pulses. The contact query computes loads and
submerged fractions without moving the body or advancing history.

## Contact and integration

The station's immersion is a spherical-cap fraction of its prescribed
volume, measured against the local wave plane. The displaced volume
contributes vertical buoyancy and a moment about the center of mass.
Longitudinal, keel, and heave resistance oppose local relative motion.
Planing fades in above a station-diameter Froude number of one and acts
perpendicular to the local relative flow. Entry adds an impulse when the
station changes from dry to wet while closing on the surface. The entry
coefficient scales a layer of water with the station area and radius.

The integration step includes gravity and keeps the supplied world-space force
and torque constant across its semi-implicit substeps. It limits substep size
using the hull's hydrostatic stiffness, limits drag and impact impulses per
station, and updates world angular momentum
before advancing the quaternion. A step may span up to one second and
requires at most 4096 substeps. A settling hull needs sufficient displaced
volume, a stable waterplane around the center of mass, and positive drag.

The result contains continuous water loads and stern wake from the last
sample in the step, plus accumulated entry impulses and the strongest bow
spray event in the step. Wake direction points downstream relative to the
water. Width is in metres, foam is in [0, 1], and the Kelvin angle is a
half-angle in radians. Bow spray reports relative entry speed in metres
per second and its world origin for effects or splash audio.

Keep inputs, history, scratch, and result storage disjoint. If validation,
surface sampling, or integration fails, live body state, history, and
results retain their original bytes. Scratch contents may change. Callback
side effects remain under the caller's control.
