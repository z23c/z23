# zdualquat

Rigid transforms, screw interpolation and dual-quaternion skinning in C23.
The caller supplies all storage. Link with the math library.

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/zdualquat.c app/main.c -lm -o demo
./demo
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/zdualquat.c tests/test_zdualquat.c -lm -o test
./test
```

## Poses

Quaternions use scalar-first order (w, x, y, z). For unit rotation r and
translation vector t, the dual part is (0, t) r / 2. The constructor
normalizes the rotation. The normalizer rescales both parts and projects
the dual part perpendicular to the real part. Other operations expect unit
poses. The inverse conjugates both parts.

Matrices use row indices first, column vectors and translation in the last
column. The product a b applies b first. Matrix import checks the rotation
and bottom row within an absolute tolerance of 1e-12. Use zdq_point for positions
and zdq_direction for normals and tangents. The latter preserves length.

For t in [0, 1], zdq_sclerp evaluates a (inverse(a) b)^t along the shorter
rotation. It scales axial travel linearly and follows a circular arc in the
perpendicular plane. Pure translation has a linear path. The endpoints
preserve the supplied signs.

## Skinning

Supply a palette of transforms from bind space to posed space and one
contiguous row of bone_count nonnegative finite weights per vertex.
weight_count counts doubles and capacity counts output vertices.
Each row needs a positive maximum. The first maximum determines the
reference rotation. A negative real dot product reverses both quaternion
parts before blending. At zero dot product both blending and interpolation
align the signs of the first nonzero real components to break the tie.
The normalized blend moves the point and rotates the normal with the
same rigid transform.

At a wrist with equal weights for identity and a half turn, the midpoint
ring turns through a quarter turn and keeps its radius. Averaging the two
transformed positions instead sends every ring point to the axis. Across
a mesh, different weight rows can produce different rigid transforms, so
global volume can change.

Functions return false for invalid arguments or unrepresentable results.
Supply nonempty arrays with the declared extents. Skin output must be
disjoint from all inputs. A failed row can leave earlier rows written.
Use the output only after success.

zdq_digest computes 64-bit FNV-1a over the point then normal of each
vertex in array order. Components use x, y, z order and binary64 bytes
least significant first, with both signed zeros encoded as zero. The
digest destination must be separate. Identical component values yield
the same digest. A change in rounding can change it.
