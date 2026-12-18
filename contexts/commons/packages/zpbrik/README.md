# zpbrik

Double precision articulated motion in C23. Compile the three translation
units in src with the include directory on the header path and link the
standard math library. The caller holds the rig. Scratch lives on the stack.

## Pose

Initialize a zeroed rig with 1 to 64 bones in parent order. Bone zero has
parent −1 and a world offset. Each other offset locates a joint in its
parent frame. Set each local rotation to a nonzero quaternion in w,x,y,z
order. Identity is (1,0,0,0). Give each joint a nonnegative point mass
with total mass at least 1e−12. Use ordinary scene units with input
components bounded in magnitude by 1e12.

Call zp_update to normalize rotations, apply limits and compute world poses
and the mass center. Hinge and cone axes use the parent frame. Low and high
bound signed twist in radians between −π and π. A hinge permits only twist.
A cone also permits swing up to the given angle between zero and π.

## Contacts

zp_solve fits up to 16 world targets with an analytic Jacobian and adaptive
damping. A look target aims the tip's local positive Z axis. A coincident
look target leaves the direction unconstrained. With no support polygon
the root position stays fixed. For balance supply 3 to 64 strictly convex
vertices in boundary order in the XZ plane. The solver includes horizontal
root translation and the mass Jacobian. A final horizontal correction gives
balance priority when contacts conflict. Include planted feet as goals.

zp_fabrik fits one limb from an ancestor to a descendant with segment
lengths of at least 1e−9. Both solvers accept 1 to 4096 iterations. A true
result reports a valid pose. Check the residual for reachability. Invalid
requests leave the output unchanged. Keep output storage separate from inputs.

zp_foot takes a horizontal midpoint, heel and toe terrain heights, half the
sole length and a roll angle. The toe points along positive X. Positive
roll pivots about the heel and negative roll about the toe. Keep the
midpoint and terrain samples fixed during stance.

zp_warp samples between the middle two of four uniformly spaced contact
poses at a parameter from zero to one. Cubic Hermite position tangents use
centered differences. Quaternion squad follows hemisphere aligned keys.
The demo tracks a changing foot contact across nine samples.
