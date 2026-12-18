# zgrasp

Synthesize world-space wrist poses, palm normals, finger curl, and opposing
contact targets for animated hands. Primitive hulls include finite cylinders,
boxes, spheres, and ring-shaped handles. Postures include power, precision pinch,
lateral key, spherical palm, and two-hand carry.

The coordinate frame is right-handed with +Y up. Cylinder and ring axes are
object-local +Y. Object poses are centered at the center of mass and use unit
quaternions in XYZW order. The approach vector points toward the object. In the
returned wrist frame +Y points toward the fingers and +Z points out of the palm.

A single-hand grasp must fit the grip width and mass limits. Grip width is the
local X dimension of a box, the cylinder or sphere diameter, or the handle's tube
diameter. A carry uses an opposing pair and checks the combined mass and maximum
wrist separation. Hand index zero is left, and index one is right. A caller can
solve again against the same local object geometry to update both hand targets
as an object moves. Arm reach and whole-body motion require a character rig.

The wrist-to-palm capsule uses the requested palm thickness as its radius.
Two capsules per digit model the thumb and grouped fingers. Each digit's first
capsule starts at the palm center. AABBs are tested against conservative bounds
on these capsules during the final half-hand-span along the normalized approach
vector. Both carry hands follow that same path direction. This can reject a
tight diagonal corridor. For a single hand or the requested hand of a carry,
the solver requires a positive dot product between its palm normal and the
reverse approach vector. The other carry hand uses the opposing contact.

The slip check sums the active hands' friction budgets using the friction
coefficient times each hand's normal force. It treats the full translational
load from gravity and the requested world acceleration as tangential demand
and reports the signed difference in newtons. Force closure, rotational loads,
and joint torques require additional contact information.

All storage is caller-owned. Invalid input, unreachable grips, and obstructed
approaches preserve the output. Measurements use SI units. A missing obstacle
array is valid when its count is zero. Shape and hand dimensions must be
resolvable at the object's world position.
