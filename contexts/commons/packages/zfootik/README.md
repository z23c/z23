# zfootik

Solve two-segment limbs in world space with Y up and Z forward.
Distances share one unit. Angles are radians. Supply both arrays and one
initially zeroed contact per foot.

## A planted stride

1. Call `zfootik_contact` with a point, upward ground normal and pitch and
   roll limits in [0, π/2]. The first planted sample captures point and
   tilt. Further planted samples preserve both. Pass false to release and
   follow the new sample. Tilt takes +Y along the shortest arc to the
   adjusted normal. Limits apply to slopes in the YZ and YX planes.
2. Set both targets to the contact points. Call `zfootik_drop` with the
   original hips. It finds the least downward translation that puts both
   distances between the difference and sum of the bone lengths, keeping
   hips at or above the feet. An empty interval returns `ZFOOTIK_LIMIT`
   and leaves the drop unchanged.
3. Subtract the drop from both hip Y coordinates. Call `zfootik_solve`
   with soft distance zero for exact contact. See `app/main.c`.

## Limb frames

Supply a pole point on the desired side of the root-to-target line.
The joint bends toward its projection. A collinear pole selects a reference
direction and sets `fallback`. Coincident endpoints use +X as the reach axis.
At a singularity the bend plane is ambiguous. For continuity across frames,
keep the pole off the line or use the previous joint as pole.

Rotations are unit world quaternions (w, x, y, z). Local +X follows each
segment and +Z follows the cross product of reach direction and pole offset.
An unreachable target sets `limited` and returns `ZFOOTIK_LIMIT` with
usable poses. Status allows a tolerance scaled by reach and root height
for rounding at reach boundaries. Geometry always clamps to reach.

For a moving limb choose a soft distance s up to twice the shorter length.
With reach R and onset R − s, an excess x above onset contributes
s x / (s + x). Its slope starts at one and tends to zero. The end eases
away from the target inside the soft zone. Bone lengths stay fixed.

Use nonempty, disjoint input and output ranges. Invalid inputs, overlap
and insufficient capacity leave the batch unchanged. Coordinate magnitudes
and maximum drop are bounded by 1e100. Lengths range from 1e-100 to 1e100.
To retain joint precision, the longer bone and root distance from the
origin may each be at most a million times the shorter length.
Link with the standard math library.

## Weighted contacts

For a gradual release, replace step 1 with `zfootik_blend`. Keep a separate
zeroed anchor per foot and pass the output point to step 2. Supply a live
world-space sample each frame and a stance weight in [0,1]. The first
positive weight captures a contact. Weight one holds it, intermediate
weights mix the live point and tilt toward the anchor (linear position,
normalized linear quaternion), and zero releases it. Drift strictly above
`unlock_distance` recaptures the live sample even at full weight. The
distance is in [0,1e100]. Leave the anchor unmodified between calls.

## Crowd benchmark

From this directory, compile the tests with
`clang -std=c23 -O3 -DZFOOTIK_BENCH -Iinclude src/zfootik.c tests/test_zfootik.c -lm`.
Run the executable to time 200 frames of 1,000 independently phased bipeds
using process CPU time. Each update includes procedural samples, both
contacts, pelvis compensation and two-leg IK. Bytes count the resident
character arrays including inputs and outputs, excluding stack and code.

## Source and license

The drift recapture rule adapts [CyKine FootLock::update](https://github.com/MrMybal/CyKine/blob/c583e3e9ddb11336b54275bfa673fdc0917dbecf/src/rigging/FootLock.cpp#L36)
(Git blob `b2fe34ee65b943b0f95337d935aa1f37c24a5797`). Here the caller
supplies stance weight and terrain samples. The weighted blend is local.
The analytical solver, pole plane, slope limits and two-leg reach interval
predate this adaptation. No tier manager or promotion code is included.

Upstream notice for the adapted rule follows.

MIT License

Copyright (c) 2026 MrMybal CyberAlien

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
