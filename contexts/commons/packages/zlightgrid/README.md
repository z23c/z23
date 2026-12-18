# zlightgrid

Build logarithmic clusters with zlg_build, then call zlg_assign whenever lights
change. Use nz = 1 for tiled shading. Coordinates are view-space with positive
Z forward. tan_x and tan_y are tangents of the half angles. Cells are X-fastest,
then Y, then depth. Shared edges select the higher tile and the far edge is closed.
All arrays are caller-owned, disjoint, and must remain valid and unmodified
during use. Capacities count elements. Treat built grid fields as read-only.
A failed assignment invalidates lookup until the next successful assignment.
No index is written on failure. Empty assignments permit null buffers.

Iterate indices from the returned cell's offset for count entries in input order.
The sphere test uses closest distance to the box. Cone rejection compares the
maximum axial projection to outer_cos times minimum distance. A contributing
point satisfies both tests. Tube centerlines fit in the midpoint sphere enlarged
by half the segment length. Bounds include a floating-point margin.

Zero-initialize lights. Distances are metres. Supply positive range and softening,
nonnegative lumens and, for spots, a nonzero outward axis and
0 <= outer_cos < inner_cos <= 1. The integrated smooth cone converts flux
to peak candela. Other sources distribute flux over the full sphere.
Illuminance is normal-incidence lux before material and surface cosine factors.
Area sources use center or nearest centerline distance for attenuation and
cutoff. Tube end is absolute. Positive radius controls the specular approximation.
Supply a nonzero outgoing reflection direction and roughness in (0,1].
The representative point moves toward the reflection ray by at most the radius.
Multiply the widened specular lobe by specular_scale, the squared ratio of
original to widened width (roughness squared plus half the apparent radius,
capped at one). This is an approximation to extended emission.

Use finite inputs with coordinate magnitudes and flux at most 1e30, positive
length parameters, axis and reflection lengths and tangents in [1e-30,1e30].
Depth edges must be distinguishable. zlg_digest is a diagnostic CRC over
binary64 grid geometry, spans and indices, independent of addresses and padding.
Link the four source files with the math library. See app/main.c.
