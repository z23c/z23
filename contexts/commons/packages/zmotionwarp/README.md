# zmotionwarp

## Pose search

Reserve one block per 16 poses. Pass the array and its length to
`zmw_init`, then append raw samples in clip order. Each vector starts
with three planar root samples at 0.2, 0.4 and 0.6 seconds. Each sample
contains x, z and the x and z components of the forward direction.
Follow these with left and right foot positions, left and right foot
velocities and hip velocity, all in xyz order. Use a common local frame
for poses and queries.

Supply a mean, positive reciprocal standard deviation and nonnegative
weight per channel. Raw components and metric values have magnitude at
most 1e30. Search minimizes the sum of weighted squared differences
after centering and scaling. Equal costs select the earliest insertion.
The distance to each block box bounds every pose inside. Group similar
samples together to reduce the number of evaluated poses.

Keep the database and its storage disjoint and leave both unchanged
between calls. Provide a separate search result. All routines return
false on rejected inputs and leave their destination unchanged.

## Transitions

Pass both poses at the cut and the incoming clip sampled at elapsed time
to `zmw_blend`. Keep quaternion signs continuous within each clip.
Use unit rotations in wxyz order and world angular velocities in radians
per second. The output can replace the sampled pose.

The positional and shortest rotation vector offsets follow
`(x + (v + rate*x)*t)*exp(-rate*t)`. The rotation Jacobian converts
between rotation vector derivatives and angular velocities. A resting
offset decays monotonically. An initial velocity directed away from the
goal can increase the offset briefly as the outgoing velocity is preserved.

## Contact window

Call `zmw_warp` with the original window endpoints, desired impact,
original frame and fractional progress from zero to one. The horizontal
path rotates and scales about the start. Height and shortest heading
corrections use the same smooth cubic weight. For horizontal travel of
1e-8 or less the correction is a translation. As requested horizontal
travel increases from twice to four times the original distance, the
warp blends smoothly to pure translation and stays there for larger ratios.
Phase zero preserves the sample. At phase one the original end maps to
the target. Yaw is in radians from positive x toward positive z and
wraps at plus or minus pi throughout the window.
In-place sampling is supported.

Position and velocity components have magnitude at most 1e9. Yaw,
elapsed seconds and spring rate have magnitude at most 1e6. Elapsed
time is nonnegative and rate is positive.
