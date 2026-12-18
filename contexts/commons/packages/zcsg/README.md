# zcsg

Construct closed triangle meshes, combine solids, measure them and export STL.
The C23 library uses caller storage and the standard math library.

```sh
cc -std=c23 -Iinclude src/zcsg.c app/main.c -lm -o demo
cc -std=c23 -Iinclude src/zcsg.c tests/test_zcsg.c -lm -o test_zcsg
```

## Geometry

Coordinates are metres. Boxes take full lengths. Prisms have circumradius
r, extend from -height/2 to +height/2 and start on the positive X axis.
Rotations use radians about X, Y, Z in order, then translate.
Triangles wind counterclockwise when seen from outside the material.
Each directed edge needs exactly one reverse and no duplicate. Validation
checks finite coordinates, triangle area and positive total signed volume.
It assumes non-self-intersecting boundaries with consistent shell nesting.

The BSP splits convex fragments on oriented planes. Back leaves are inside.
The first operand owns coincident faces. The second must survive clipping
from both sides of its plane. Subtraction reverses retained cutter faces.
Edge subdivision matches T junctions before triangulation. Integration sums
signed tetrahedra analytically and returns a row-major centroidal tensor
in kg m² for a positive density in kg/m³.

## Storage and limits

Initialize meshes with a triangle pointer, count and capacity. Supply distinct
arrays for each mesh, BSP nodes and polygons. Each BSP node stores a plane.
The polygon arena holds accepted patches and pending splits. Both capacities
depend on the cuts. Increase them if a complex operation fails. Each patch
including stitched vertices can have up to 64 corners. An empty Boolean
result succeeds with zero triangles. Validation and stitching are quadratic.
The implementation uses double precision and an absolute 1e-9 m snap
threshold. Keep features well above this scale. Coordinates, dimensions,
rotation angles and density are bounded in magnitude by 1e30. Ill-conditioned
cuts can fail validation. No voxelization or sampling is used.

On failure, mesh outputs (including in-place transforms), mass records and
export buffers and lengths are zeroed. Workspace contents are unspecified.
Pass valid arrays covering the supplied capacities and distinct output
arguments. STL uses input units. Tags and names take 1–80 printable ASCII
characters. Binary STL uses IEEE binary32 with native integer byte order
converted to little endian. ASCII length excludes its required trailing NUL.
The tolerance comment is part of both solid name lines. It records
millimetres and does not round the geometry.

## License

Apache-2.0. See LICENSE.
