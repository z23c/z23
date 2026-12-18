# zmotion

ISO C23 motion matching, inertial transitions and facial animation. Apache-2.0.
Compile from this directory with the standard math library.

```sh
cc -std=c23 -Iinclude src/zmotion.c tests/test_zmotion.c -lm -o test_zmotion
./test_zmotion
cc -std=c23 -Iinclude src/zmotion.c app/main.c -lm -o demo
./demo
```

All storage belongs to the caller. Supply valid, distinct arrays of the specified
lengths. On failure every supplied output is cleared, including mutable state
and all frame_count normalized records. Zero frames means no records to clear.
Use finite inputs, positive rates in inverse seconds and nonnegative time steps.

## Locomotion

Build once and keep the normalized array unchanged for the database lifetime.
The original frames and exported statistics can then be discarded. The 27
components follow declaration order, with left then right xyz feet and future
xz pairs at 0.2, 0.4 and 0.6 seconds. Use one coordinate system throughout.
The trajectory predictor integrates critically damped velocity from zero
initial acceleration. Positions are absolute. Directions are unit velocity
or zero at rest.

The database uses double population statistics. Constant channels have unit
inverse deviation. The float export saturates at FLT_MAX for tiny deviations.
Queries use the internal statistics and round representable coordinates to
the same precision as stored frames. Ranking uses the sum of weighted squared
differences minus the bonus for the current clip's next frame. All weights
and the bonus must be nonnegative. Ties prefer smaller frame indices, then
earlier input order. The reported cost has a floor of zero.

At a clip change initialize one zmot_inertia per scalar pose channel with the
outgoing minus incoming value and velocity. Step the critically damped offset
each update and add it to the incoming channel. Unwrap angles before blending.

## Face

Channels 0 through 9 represent jaw opening, left/right smile, left/right brow
raise, left/right blink, brow lower, cheek raise and lip press. Channels 10
through 15 follow AA, EE, OO, FV, MBP and TH. Silence fades all six to zero.
Lipsync uses exponential smoothing and preserves expressions and gaze.
Intensity, alpha and rig weights are in [0, 1]. Blend also accepts finite
out-of-range weights and clamps the result. Gaze uses +Z forward, +X right
and +Y up, with nonnegative angular limits. Coincident points are invalid.

The test hashes selected binary32 results in low-byte-first order with
FNV-1a-64. The expected digest is `d0e0eed4edb5cb16`.
