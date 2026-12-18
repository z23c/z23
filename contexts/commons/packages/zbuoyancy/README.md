# zbuoyancy

Use `zb_evaluate` with outward-wound world-space triangles, y up and SI
units. The x axis runs along the hull. Transform hull and mass center with
the same pose. Supply a closed mesh or leave a rim open entirely above
water. The caller owns all storage. Reserve two patches per input triangle
for the worst case. Keep output buffers disjoint from each other and
from inputs, including callback data. On error the patch buffer may contain
partial results. Scalar inputs and sampled heights must be finite with
magnitude at most 1e20. Use coordinates near the hull for best precision.

## Geometry

Set `water_y` for level water or supply a repeatable `height(x,z,context)`.
Depth varies linearly along each edge between samples. Each wet polygon
produces zero, one or two triangles. Reversed cut edges form signed cap
triangles with a common surface point at the horizontal center of the
hull bounds. Signed tetrahedra give displacement and first moments. This
is exact for affine heights up to rounding. For waves it integrates the
piecewise planar fan, which approximates a curved surface. Use a single
star-shaped waterline around the fan center for nonlinear waves.

The result reports the volume centroid, vertical buoyancy and its torque
about the mass center. Projected waterplane moments are centroidal.
For level water near equilibrium, BM is the corresponding moment divided
by volume and GM adds the vertical offset of buoyancy from mass center.
Positive GM indicates initial stability about that axis. A fully immersed
body has zero BM. Ignore center and stability fields at zero volume.

## Loads

Velocities are relative to still water. Each patch uses the rigid velocity
at its centroid. Pressure and skin friction oppose normal and tangential
motion separately with magnitude equal to half the density times patch
area, coefficient and squared component speed. Damping acts separately
on translation and rotation while immersed. Add the returned force and
torque terms to the body's other loads.

For an impact step set `slam_length` to an effective entrained water
thickness. On descending cut faces the impulse opposes outward normal
motion with magnitude density times thickness, wet area and positive
normal speed. Apply linear and angular impulses once per impact and set
the thickness to zero between impacts. The caller tracks entry events.

Build the example from this directory with
`cc -std=c23 -Iinclude src/zbuoyancy.c app/main.c -lm -o demo`.
