# zshellfem

Supply reference and current positions, indexed triangles and interior hinges.
Each hinge lists the common edge followed by the opposite vertices of faces
(0,1,2) and (1,0,3). Set its signed rest angle in radians and initial
dissipation to zero for a flat panel. Use consistent units.

The plane stress Saint Venant–Kirchhoff membrane integrates Green strain over
reference area times thickness h. The hinge weight k is E h³ / (12 (1 − ν²))
times reference edge length divided by the mean of the two reference altitudes.
Bending energy is k d² for the shortest signed angle difference d.

Call zshellfem_eval with commit false for trial positions. On an accepted step
use true to move each rest angle by the excess beyond yield y, adding plastic
work 2 k y (|d| − y) for yielded hinges. Forces and elastic energy use the
updated angles. Total energy includes accumulated plastic work. The caller
advances positions and supplies contact loads. The state digest covers ordered
geometry, connectivity, material and hinge history using binary64 values.

Provide disjoint arrays and at least one force slot per node. A failed call
leaves history and result unchanged. See app/main.c for a bent panel.
