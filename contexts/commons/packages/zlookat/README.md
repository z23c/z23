# zlookat

A caller-owned ISO C23 gaze solver for torso, neck, head, and binocular local
rotations. The eyes track the residual after applying the current body
rotations, so they lead a gaze shift and compensate as the body catches up.

Start with `zlookat_defaults` and set `eye_center_m` to the rest eye midpoint
relative to the character root. Initialize one `zlookat_state` per character
with a capacity from 1 to 32. Register or refresh interest with
`zlookat_set_target`, remove it by ID, and call `zlookat_step` with the rigid
root pose and elapsed seconds. A point uses world metres. A direction uses
world axes and represents an infinitely distant focus. Positive yaw turns
right from forward (−Z) and positive pitch turns toward +Y.

Apply the returned current local deltas in hierarchy order to co-oriented
neutral joint axes. The solver models the three body rotations about a
shared eye midpoint and places the eye centers half an IPD to either side
along the turned head's X axis. A rig with translated pivots or differently
oriented bind axes can map these deltas to its own joint frames. The returned
blend weight is already part of the solve. The gaze error is the larger of
the two angular errors to the effective focus and is zero while disengaged.

The default body shares are 20% for the torso, 15% for the neck, and 35% for
the head. Eyes cover the residual within their local bounds. The angle
ranges include neutral and endpoints. Rates constrain the combined local
yaw/pitch motion. The near point is at least 0.25 m and at least one IPD
from the eye midpoint. A point exactly at that midpoint uses the neutral
forward near point.

The field of view fades near its yaw and pitch boundaries. Selection scores
eligible interests by priority times salience, adds the configured
hysteresis to the incumbent score, and breaks ties by ascending ID. Salience
decays linearly during successful steps. Expired entries occupy slots until
removed or refreshed. A capacity of one supports direct gaze control.
Optional seeded fixation jitter is deterministic for the same step sequence.

The capsule demo prints the saccade, vergence, disengagement, attention, and
validation results. The regression test checks frame-by-frame limits and
velocity caps and compares a golden digest of quantized numerical results.
