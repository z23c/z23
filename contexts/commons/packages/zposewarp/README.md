# zposewarp

Environmental pose warping for sampled rigid skeletons. The caller supplies
topologically ordered local transforms, including the character placement at
the root, and keeps foot lock state between frames. The coordinate system is
+Y up and +Z forward. Distances are in metres and angles are in radians.

1. Sample the animation. If a root warp window is active, apply
   `zpw_trajectory_warp` to the sampled root position and heading. Its quintic
   correction preserves the start and matches the target at the clip endpoint.
2. Use `zpw_orientation_warp` to steer the pelvis toward horizontal velocity.
   Spine weights distribute the correction needed to keep the head on its
   aim heading. Pass a steering fraction in [0,1] to build up the lower-body
   turn during a transition.
3. Call `zpw_stride_warp` for each leg. It scales the ankle offset along travel
   by actual speed divided by clip speed, within the leg's reach envelope.
4. Supply world ankle contacts, normals, and stance flags to
   `zpw_ground_and_lock`. Initialize the two locks to zero at the start of
   playback. An active stance retains its first contact as the character
   moves, and swing decays the lock exponentially until its weight falls below
   `1e-4`. The pelvis lowers within the configured allowance to keep the
   grounded legs inside their reach margin.
5. Use `zpw_hand_reach` for each hand target. It solves the supplied arm chain
   and blends joint rotations, carrying the sampled twist through the
   smallest rotation that aligns each link. Use `zpw_skin_palette` to produce
   rigid bind-to-pose transforms for deformation.

The solvers use bounded stack storage. Out-of-reach goals return
`ZPW_LIMIT` with a constrained pose. A zero hand weight leaves the pose
as sampled. For positive weights, status describes the full-weight solve.
Invalid inputs leave outputs unchanged.

The app and test run the same eight scenarios and print a digest of their
quantized results. Run the capsule check from the repository root to reproduce
the compiler, sanitizer, app build, digest, and lint checks.
