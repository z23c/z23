# zposeblend

Blend local skeletal poses using caller-owned arrays. Compile src/zposeblend.c
with the include directory on the search path and link with -lm.
The demo combines a moving leg with a masked torso turn.

## Motion samples

Pass velocity pairs and a query in the same units to `zp_weights`.
Cartesian bands project the query onto each directed sample segment.
Polar bands use the same construction on (r cos θ, r sin θ, r), adding
radial separation to the direction chord without an angle seam at ±π.
The origin represents idle. Samples must be distinct. Collinear sets and
single samples work.

Each sample takes its smallest clamped reverse projection, applies cubic
smoothstep, then shares the total with the other samples by normalization.
The closest sample has positive support even outside the hull. Weights are
continuous, with possible slope changes where the limiting band switches.
The two passes take quadratic time and constant extra space.

## Local poses

Quaternions use (x,y,z,w). Translation uses parent coordinates.
Use `zp_pose` with ZP_NLERP or ZP_SLERP to blend corresponding joints.
ZP_EXTRACT takes weight one and a null mask. It stores the translation
difference and the inverse base rotation multiplied by the target.
ZP_APPLY adds the weighted displacement and postmultiplies the base by
the spherical interpolation from identity to the relative rotation.

For `zp_mask`, list each parent before its children and use SIZE_MAX for
roots. Local weights multiply down the tree. Keep the pelvis at one,
set the leg branches to zero and adjust the spine to control upper-body
influence. A null pose mask gives every joint the global weight.

## Transitions

At a cut, save outgoing minus incoming position, velocity and acceleration
for each scalar channel. Add `zp_quintic` evaluated at elapsed time to
the incoming channel. The outgoing clip is no longer needed. The offset
and both derivatives reach zero at the positive duration and stay there.
Use local rotation vectors for angular offsets before composing rotations.

For an asymptotic tail, `zp_damper` uses the critically damped solution
with a positive rate in inverse seconds. From rest this approaches zero
monotonically. An imposed initial velocity can carry either curve past zero.

## Buffers

Capacities count elements. Supply nonempty arrays, finite values, nonzero
rotations, weights in [0,1] and nonnegative elapsed time. Pose output may
replace either entire pose. Keep every other output separate from inputs.
Calls return false on invalid arguments or nonfinite results and leave
output unchanged.
