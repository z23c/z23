# zroadterrain

Road elevation profiles, grade control, and terrain conformity in ISO C23.
The caller provides all storage.

Pass a row-major rectangular height grid and an ordered centreline to
`zrt_solve_profile`, with one output segment per consecutive point pair. The
grid origin is (0, 0) and the X and Z axes are horizontal. Coordinates and
elevations are in metres. For a 2D centreline set Y to zero. For a 3D
centreline Y is checked for finiteness and the terrain supplies the target
elevations. Each pair must have a positive horizontal run.

The solver samples the terrain bilinearly, fits forward and backward
grade-limited envelopes, and rounds the joins with parabolic vertical curves.
The curves preserve the grade limit through crests and sags.
`zrt_segment_elevation` evaluates a solved curve at a fractional distance along
its segment.

Classification uses the maximum centreline clearance over each entire segment,
including between stations. A fill clearance above the limit gives a bridge,
and cut above the limit gives a tunnel. When both limits are exceeded on one
segment, the larger excess wins and a tie selects tunnel. Add stations to
represent nearby structures as distinct spans.

Pass the same inputs and solved segments to `zrt_conform_terrain`. It writes a
separate height grid and one mask byte per sample. The closest horizontal
segment owns each sample, with ties going to the earlier segment. The corridor
includes rounded end caps. A positive bank angle raises the right-hand side
(`vx*dz - vz*dx > 0`), the `+Z` side for travel along `+X` in right-handed Y-up
coordinates. Here `(vx, vz)` is the segment direction vector and `(dx, dz)` is
the offset from its start to the sample. Cross-slope uses the signed
perpendicular offset from the segment's line, including in the end caps.
The shoulder uses a cubic blend with zero weight derivative at both edges.

| Mask | Surface |
| --- | --- |
| 0 | Natural terrain |
| 1 | Blended shoulder |
| 2 | Roadbed |
| 3 | Bridge shadow |
| 4 | Tunnel overburden |

Natural terrain, bridge shadows, and tunnel overburden retain their original
height bytes. Earthwork sums the cut and fill separately over the stamped
roadbed and shoulder samples, each representing a column of area
`cell_size_m * cell_size_m`. Both the per-segment and total volumes use this
same discrete model.

All capacities are in elements. The grid and output buffers must be disjoint
from any storage the call writes. Both calls validate before writing.
The grade, roadway half-width, and shoulder width must be positive. Cut and
fill limits may be zero. The banking angle must lie strictly between minus and
plus 90 degrees. The implementation bounds horizontal grid
extent, elevations, and option magnitudes to 2^100, with cell size and station
spacing at least 2^-100, to keep intermediate arithmetic finite.

The qualification fixture compares surface masks and fixed-point elevations
and volumes using a pinned 64-bit FNV-1a digest. It includes a hillside, river
crossing, ridge, and rejected inputs.
