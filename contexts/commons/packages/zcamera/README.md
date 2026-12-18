# zcamera

A caller-owned C23 camera with no external dependencies. Link the standard math
library with `-lm`. Compile `src/*.c` with `-Iinclude` and either
`app/main.c` for a moving orbit or `tests/test_zcamera.c` for the test suite.

## Coordinates and visibility

Use column vectors and column-major matrices. The camera looks down negative Z.
Compose projection times view. Clip coordinates satisfy -w ≤ x, y, z ≤ w.
Perspective takes a vertical angle in radians between zero and π, positive
aspect, and positive increasing depth distances. Orthographic bounds increase
on each axis and can include signed depth distances. Use a nonzero up vector
independent of the view direction.

Frustum extraction combines the fourth row with each of the first
three rows by addition and subtraction. Calculations use double precision
before storage as floats. Extreme depth ratios can round the far plane away
in float storage. Extraction rejects a plane with zero normal.

The visibility queries test all six inward planes. Contact counts as visible.
A box uses its most positive corner along each normal. These are conservative
culling tests, so a shape outside near a frustum corner can still be visible.

## Rig

Initialize a perspective lens, nonzero up, positive frequency in Hz and
trauma in [0,1]. Set the desired position on an orbit around the desired
target to follow that orbit. The target updates directly. Position follows
a critically damped spring with angular frequency 2π times the frequency.
The velocity and unshaken position persist between calls.

Positive steps decay trauma quadratically as
`max(0, sqrt(trauma) - dt_s)^2`. The resulting trauma bounds each axis of
the world-space shake. SplitMix64 advances three times per shaking frame.
Zero elapsed time reports the unshaken position without advancing the rig.
Use separate storage for the shaken output and rig.

Each operation reports success with a boolean. On error, supplied outputs
are zeroed and the rig stays unchanged. All inputs are finite.
The tests hash quantized samples as little-endian 32-bit integers using
FNV-1a-64. The demo hashes one visibility byte per frame.

Apache-2.0. See LICENSE.

## Cinematic rig

Compile all four C files for the extended API. Storage belongs to the caller.
All angles use radians and time uses seconds. The package has no cryptographic
dependencies and is compatible with HASH_PQ_ONLY. The replay checksum is for
regression testing only.

* Initialize a spring with position and zero velocity. For a constant goal,
  error evolves as `(error + (velocity + omega*error)*dt)*exp(-omega*dt)`.
  A crossing after retargeting stops at the goal. Initialize a boom with its
  full length for immediate placement. A cast uses the nearest obstacle along
  the entire desired extension, retracts immediately and springs back as the
  limit recedes. An overlapping pivot or zero-length ray returns false.
* Use a world-space subject anchor and heading to build each shot. Heading
  zero looks along negative Z. Negative orbit pitch raises the camera above
  the anchor. For a bowling rail sample approach to chase, then chase to pin
  deck. Supply elapsed time divided by segment duration to each blend.
  Position uses cubic Hermite easing. FOV and shortest-arc quaternion SLERP
  use quintic easing. Both endpoint masks apply during a transition.
* Pass optional local motion to `zcam_view`. Trauma accumulates up to one,
  decays in units per second, and scales six gradient channels by its square.
  Frequency measures lattice cells per second. Bounds apply to vector lengths.
  The phase wraps every 65536 cells. Keep the unshaken pose for the next tick.
* With `zcam_reverse_z`, clear depth to zero and use a greater depth test.
  NDC depth is near divided by eye-space distance. The legacy six-plane
  frustum extractor requires the original finite, symmetric clip convention.
  `zcam_digest` consumes the exact bits of each binary32 matrix entry in
  little-endian order and returns zero for a null pointer.
