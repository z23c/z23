# Distance-dependent skeletal animation

Supply an immutable skeleton and a channel per bone, with silhouette bones first
and increasing detail in longer prefixes. Every included bone must follow its
parent in the array. Bones outside the active prefix use their local bind pose.
Provide four caller-owned transform slots per bone per actor. Keep the actor
record and these slots together between frames, and read the local pose after
each visible update.

| Tier | Animated bones | Evaluation cadence at 60 Hz | IK eligibility |
| --- | --- | --- | --- |
| Hero | Full skeleton | Every frame, 60 Hz | Enabled |
| Near | Core and limbs | Every frame, 60 Hz | Configurable |
| Mid | Trunk and major limbs | Every second frame, 30 Hz | Disabled |
| Far | Silhouette | Every fourth frame, 15 Hz | Disabled |
| Culled | None | Phase clock only | Disabled |

Distance is in metres and coverage is the fraction of the screen area occupied
by the actor. A tier requires both tests to pass. To leave the current tier its
distance limit is multiplied by one plus the hysteresis, and its minimum
coverage is divided by the same factor. Visibility culling takes effect
immediately.

The actor ID determines its evaluation slot. Mid and far poses interpolate
between sampled endpoints at display cadence, with up to one evaluation
interval of playback delay. The first update for a newly initialized actor
starts from bind pose. After culling, the first visible frame samples the live
phase immediately and subsequent samples resume the assigned slot. A visible
tier change fades from the last displayed pose to the new tier using
shortest-path quaternion interpolation and linear translation and scale.
A rapid second transition starts from the pose currently on screen. IK
eligibility is exposed for the caller's IK pass.

Clip time advances even while culled. Keys may leave a gap at the loop seam,
which is interpolated across. When keys are authored at both clip endpoints,
give them matching poses for continuity. Asset preparation validates the
skeleton, channel times and transforms. Frame validation precedes updates so
an invalid input leaves the entire crowd and its statistics unchanged.

Bone counts measure the animated prefix sampled each frame and the equivalent
full skeletons for all actors, including those culled. The demonstration
reports these counts for 1,024 actors. Pose interpolation, skinning, rendering
and scene cost have separate budgets.
