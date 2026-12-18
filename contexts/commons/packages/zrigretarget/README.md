# zrigretarget

An allocation-free C23 pose and contact library. Compile the four C files in
`src` with `-Iinclude` and link with `-lm`. Run `tests/test_zrigretarget.c` for
qualification or `app/main.c` for a single planted step. No external dependencies.
HASH_PQ_ONLY. The pose checksum has no security role.

## Pose convention

Use metres, radians and active unit quaternions in (x,y,z,w) order. Supply
1–256 corresponding joints in parent-first order. For each joint the rotation
is `dst_bind_world * (inverse(src_bind_world) * src_pose_world)`. The parent
world rotation carries the target bone's parent-local unit direction into
world space. Set each non-root length to the desired positive length.
Root parent, axis and length are ignored. Root position is displacement from
the clip origin scaled by destination over source hip height. Add any scene
origin separately. Inputs and results belong to the caller. Retargeting uses
a bounded temporary pose on the stack so failure never publishes a partial pose.

## Playback

1. Retarget each frame. For a root or hand correction, pass its current
   unwarped position and its unwarped position at the end of the window to
   `zrr_warp`. The cubic correction starts at zero and holds its full offset
   after the window. Its derivative vanishes at both ends, preserving the
   clip's velocity there. Apply root displacement to the whole pose before IK.
2. Capture the foot's world position once at touchdown. Reuse this same
   contact with `zrr_foot_lock` through stance. Ramp the weight from zero to
   one during entry and back down during release. Hold one for a fixed foot.
3. Feed that point to `zrr_ik` with the moved hip and a nonzero world pole
   direction pointing toward the desired knee side. Bend zero is straight,
   π fully folded. The solver clamps reach and bend, so a contact beyond
   those limits requires moving the hip or relaxing the requested trajectory.
   A coincident target uses negative Y as the reach direction. A parallel
   pole falls back to a transverse coordinate axis. The same solver accepts
   shoulder, elbow and wrist geometry.

Boolean functions reject invalid input without changing output. Keep output
separate from input buffers. Unit checks allow 1e-8 error in squared quaternion
norm or axis length. Use binary64 doubles. `zrr_digest` folds each pose's xyz
then xyzw bits least-significant byte first with 64-bit FNV-1a, preserving
signed zero. A zero checksum is reserved for invalid input. Identical bits
give identical checksums. Floating-point math can vary across platforms.
