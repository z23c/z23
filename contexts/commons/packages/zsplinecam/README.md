# zsplinecam

Build the example with `cc -std=c23 -Iinclude src/zsplinecam.c app/main.c -lm`.
Times are seconds and angles are radians. Unit quaternions (w,x,y,z) rotate
camera axes into world space. Identity looks along negative Z with Y up.

## Following a target

Initialize a caller-owned `zsc_rig` with a pose and zero velocities.
Use `zsc_lead` to offset a goal by world velocity times lead time and bank
about local forward. Pass the goal to `zsc_step` with positive frequency
and elapsed time. Each error component follows

    x(t) = (x + (v + omega*x)*t) * exp(-omega*t)

Angular error is the shortest rotation vector of current times inverse
goal. Angular velocity stores its world-space derivative. The exponential
map returns the new orientation. Steps compose for a fixed goal and frequency
within one rotation chart. From rest the motion converges monotonically.
Inherited momentum is stopped at the first crossing of each component.

## Composing a shot

1. Pass spheres to `zsc_fit` with vertical field of view in (0, pi), width
   divided by height and margin in [0,1). Aim at the enclosing sphere center.
   The running enclosure can be conservative for three or more targets.
   A margin of 0.1 reserves the outer tenth of each half-viewport. Distance
   equals radius divided by the sine of the smaller safe half-angle.
   Zero margin gives tangency.
2. Call `zsc_sample` with a fresh unshaken pose. Trauma in [0,1] decays
   linearly. Its square scales world translation and local roll.
3. Sweep along the intended arm allowing for camera size and shake.
   Give `zsc_extend` the desired distance and available clearance, using
   the desired distance for an open path. Apply the returned length along
   the swept direction. Obstructions take priority over framing.
4. Multiply column vectors by view then projection. Both matrices use
   column-major storage. Positive near and far distances map to depths
   1 and 0 after division by clip W.

Supply finite values and orientations of ordinary unit scale. Failure
returns false and leaves outputs unchanged. Pose inputs are copied so a
pose can receive its own result. Keep shake state and output pose separate.
