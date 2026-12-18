# zrigskin

Dual-quaternion skinning, facial blendshape morph accumulation, and pose-space correctives

Supply one four-slot skin record per vertex. Each bone maps bind coordinates
to pose coordinates by a scalar-first quaternion followed by translation.
The first positive influence sets the quaternion hemisphere. At a singular
linear blend the first active rotation supplies the missing surface frame.

Shapes index ranges of sparse position and normal offsets. Repeated entries
add in order. Use zr_pose on joint-local rotations to drive a corrective
shape alongside facial shapes. The cone falls linearly to zero at its radius.
The Gaussian reaches full strength at the target rotation.

The caller provides disjoint output storage. A failed call can leave partial
results. The demo compares wrist twist with both methods.
