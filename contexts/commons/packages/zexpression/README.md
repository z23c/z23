# zexpression

Caller-owned procedural face and social-presence controller. One fixed step
blends an emotional preset, a world gaze target, a timed viseme timeline, and
the active dialogue line into action-unit weights, both eyes, a breathing
scalar, and head and hand weights.

Storage belongs to the caller. No function allocates memory. `zexp_init`
clears one `zexp_actor`. `zexp_step` leaves that actor and the output
untouched when the step is rejected.

## Step

`dt` is seconds in `[0.001, 0.05]`. The emotional target is a `zfac_emotion`.
Presets move through a critically damped spring, so a new emotion eases in
instead of popping. A small decaying impulse rides on the cheeks and mouth
corners.

Gaze uses a head origin of `(0, 0, 0)`, with `+X` right, `+Y` up, and `+Z`
forward. A large target change starts a short saccade and a blink. Between
saccades the eyes drift slightly. Lids rise when the gaze pitches up and
lower when it pitches down. Autonomous blinks use a deterministic gap of
three to six seconds and a 150 ms close-then-open curve. A blink already in
progress, or a saccade, suppresses the next autonomous blink.

Viseme cues are `zb_cue` rows in non-decreasing start time. Speech mouth
shapes blend with the emotional mouth so `jaw_open` and the other action
units stay inside `[0, 1]`. Eye yaw stays within 35 degrees, eye pitch within
25, head yaw within 65, and head pitch within 35.

While the dialogue line's speaker matches the actor, the head nods on a
fixed cadence and a point gesture weight rises. Another speaker lets both
fall back to rest. Breath is a slow sinusoid in `[0, 1]`.

`zexp_digest` is an FNV-1a-64 of one normalized output.

## Check

From the repository root:

```sh
./build/bin/z23-capsule check zexpression --root=.
```

Apache-2.0. See [LICENSE](LICENSE).
