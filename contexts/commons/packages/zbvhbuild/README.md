# zbvhbuild

Build a triangle index with `zb_build`. For n triangles supply separate arrays
of n indices and 2n − 1 nodes. The tree borrows all three arrays. Keep them
alive and unchanged through the last query. An empty build needs only a tree
and produces misses. A rejected build leaves the storage unchanged.

Each internal node addresses two consecutive children. Leaves refer to spans
of original triangle IDs. The builder evaluates 15 cuts across 16 centroid
bins on each axis. A leaf holds at most four triangles. Coincident centers
use the middle index. After 32 levels all remaining splits use the middle
index, keeping traversal within 64 stack entries.

The reported cost uses one unit per node traversal and one per triangle test.
A leaf costs its triangle count. An internal node costs one plus each child
cost weighted by its surface area divided by the parent area. For zero parent
area both weights default to one.

## Queries

- `zb_triangle` and `zb_closest` use the dominant ray axis and a shear
  transform. Adjacent faces must use identical shared coordinates. The
  interval is [t_min, t_max). Equal distances favor the lowest input ID.
  The point is (1 − u − v) A + u B + v C. The normal is (B − A) × (C − A).
- `zb_any` stops on the first obstruction. Both ray queries order children
  by slab entry distance and discard entries beyond the current bound.
- `zb_point` returns the closest mesh point and squared distance, including
  segments and vertices of collapsed triangles.
- `zb_digest` folds ordered hit records and miss markers into a 64-bit value.
  It ignores traversal order and the count of triangle tests.

Use binary64 components of magnitude at most 1e50. The largest absolute
direction component must be at least 1e-100. Ray bounds satisfy
0 ≤ t_min < t_max and the upper bound may be infinite. Invalid queries
miss. Keep edge products and distances representable at the chosen scale.
The triangle count may not exceed half the maximum unsigned 32-bit value.

## Example

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -o demo
./demo
```
