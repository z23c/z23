# Hand placement and articulation

The solver positions a wrist and elbow, aligns the palm with a surface normal,
and returns 15 parent-local rotations and five world-space fingertips. All
storage belongs to the caller. Call `zhandik_default_hand` for the reference
rig, or supply bind origins, three link lengths and two collision radii for
each digit. The digit order is thumb, index, middle, ring and pinky. The thumb
joints are CMC, MCP and IP. The other digits use MCP, PIP and DIP.

The palm frame is right-handed, with −Z along the open fingers and −Y facing
the object. The solver projects the world-space forward hint into the surface
tangent plane. Provide a nonzero normal and a nonparallel hint. Bind origins use
right-hand coordinates. When applying the left-hand result to a rig, negate
each digit's palm-local bind X coordinate. Bone translations run along local
−Z and stay at their bind lengths. Rotations use the animation library's
`x, y, z, w` order.

Define the object in the **requested** palm frame. Its pose stays fixed in
world space when the wrist reaches its limit. The cylinder is capped, uses +X
as its axis and takes a radius and axial half-length. The sphere takes a radius,
the box takes three half-extents, and the plane bounds the solid half-space on
its −Y side. All distances are in metres and angles are in radians.

Open and flat-palm presets keep the fingers extended. The remaining presets
sweep from the open pose toward their respective curl and abduction angles.
Finger capsules and fingertip spheres stop at the first target contact along
each path. A second shared sweep checks self-collision while blending those
paths. Each joint stays within its flexion limits, with no hyperextension. The
DIP angle follows 0.67 times the PIP angle for the four non-thumb digits. A
positive gap can remain if a link contacts first or the preset's path misses the
surface. An overlapping open pose returns `ZCONTRACT_DENIED`.

`tip_clearance_m` is the signed distance from each fingertip centre to the
target surface less that fingertip's radius. `min_clearance_m` is the minimum
of these five values, and `max_gap_m` is their largest positive value or zero.
A precision pinch intentionally leaves the three unused fingers extended.
The reach clamp eases wrist movement near full extension while preserving both
arm lengths. `reach_saturated` identifies goals outside the hard reach
interval.
