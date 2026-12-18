# zspringbone

Use one chain per ponytail, coat strip or antenna. The caller supplies storage
for up to 64 links and a frame with up to 32 world-space bodies. See
`app/main.c` for a moving anchor and a shoulder.

Initialize with a world origin, unit quaternion (vector part then scalar),
and unit rest directions in the driving parent's frame. Link lengths range
from 0.00001 to 1000. Each cone is measured in radians from its transformed
rest direction. Read the world positions in `point[0..count]` after each step.

Time is in seconds. Use a step from 0.000001 to 0.1 with stiffness times
the squared step at most one. Verlet displacement scales with the timestep
ratio and decays exponentially with drag. Acceleration combines gravity,
stiffness times displacement toward the rest tip, wind times the sine of
angular frequency times time, and spatially varying gusts. Inertia zero
carries the history with the parent. One retains world motion up to
`max_lag` units. A zero lag cap locks history to the moving frame.

Equal endpoints specify a sphere. Other pairs specify a capsule with round
ends. Collision tests cover the nodes at the sampled instant. Use short links
and small steps for narrow obstacles. The solver fixes links from root to
tip and allows 64 passes per link. A blocked root, unresolved contacts or
an unrepresentable pose return `ZSB_BLOCKED`. Invalid inputs return
`ZSB_INVALID`. Both leave the chain unchanged. Input arrays and the frame
must be separate from chain storage. Keep world coordinates within ±100000.

Compile with the include directory on the header path and link the math library.
