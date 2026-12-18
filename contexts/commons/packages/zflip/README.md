# zflip

A step advances equal-volume fluid markers on a unit-spaced MAC grid at unit
density. Set nx and ny to at least two and nz to one for planar motion or
at least two for a volume. Coordinates start at zero and exclude the upper
end of each axis. Initialize unused particle fields to zero.

Supply zflip_size(config) doubles in a separate array. The result views
last until the array is reused. Index a cell by x + y*stride[1] + z*stride[2].
Velocity component a at that index lies on the lower face along axis a.
The upper face is one stride[a] away. Fluid marks cells occupied at the
start of the step. Pressure uses zero in air and has an arbitrary additive
constant in a full box.

Choose linear or quadratic tensor weights. The blend uses alpha zero for
PIC and one for FLIP. APIC uses the rows of C as velocity gradients,
ignores alpha and updates C from weighted velocity moments. At a wall the
stencil folds onto the box and normal face speed vanishes. Tangential
motion remains unconstrained. A zero time interval performs transfers only.

For positive time intervals, gravity and optional curl confinement precede
the pressure solve. Choose diagonal PCG or red-black Gauss-Seidel and set
a positive iteration budget. Success requires maximum absolute fluid
divergence below 0.00001. Midpoint trajectories sample the projected field
with at most half a cell of travel per axis per substep. The step rejects
more than 4096 substeps. Choose smaller time intervals to resolve changes
in fluid occupancy between projections.

A zero size or a false ok indicates failure. A failed step leaves particles
unchanged. The arena may have been used. Inputs must be finite. Mass ranges
from 1e-12 through 1e12, absolute velocity, gradient and gravity components
through 1e10, confinement from zero through 100 and time from zero through
1e6. Grid extents must fit a signed 32-bit integer.
