# zgjk

Convex distance, penetration and translational sweeps in three dimensions.
Compile the C23 files in `src` together, add `include` to the header search
path and link the math library. See `app/main.c` for a moving sphere example.

## Shapes

Zero-initialize each `zgjk_shape`, then set its kind, center and unit
quaternion (x, y, z, w). The identity has w = 1. Local coordinates rotate
before translation. Dimensions are nonnegative. The absolute limit on
coordinates, dimensions and motion components is 1e30.

| Kind | Local geometry |
| --- | --- |
| Sphere | Radius about the origin |
| Capsule | Segment from −half_height to +half_height on Z, rounded by radius |
| Box | Three half extents in half |
| Cylinder | Radius about Z with end planes at ±half_height |
| Cone | Base radius at −half_height and apex at +half_height |
| Hull | Convex envelope of count local points in a buffer of capacity elements |

The caller retains all inputs and provides distinct output storage.
Hull count must be between 1 and 4096 and fit the buffer. Repeated points
and lower dimensional hulls are allowed. Support directions must be nonzero.

## Queries

On success, `zgjk_query` returns world witnesses a and b and a unit normal.
Moving the second shape by depth times normal resolves overlap.
The vector b − a equals (distance − depth) times normal within rounding
error. Both scalars are zero at contact. Symmetric contacts can have several
valid answers. The digest folds the ordered binary64 fields in low-byte
order with both signs of zero treated alike.

The simplex solver compares affine projections using signed subvolumes.
Spherical margins are restored after solving for the center or segment.
Parallel round solids admit a polygonal axial section. Other overlaps use
an expanding polytope with up to 256 vertices. A seed can contain the
origin on its boundary, in which case expansion starts on a zero-height
face. Collapsed dimensions use a supporting plane through the origin.

`zgjk_cast` advances the first shape along motion_a over the closed interval
[0, 1] with fixed orientations. Sphere pairs and sphere–box pairs use line intersections. For other pairs,
the current support plane bounds each
advance. Initial overlap returns time zero. A clear sweep returns
ZGJK_MISS. Distance and sweep loops each allow 128 steps. ZGJK_LIMIT
indicates exhausted storage, iteration bounds or insufficient numerical
progress. ZGJK_INVALID indicates invalid input. Only ZGJK_OK writes output.

All working storage is local to the call. Allow about 80 KiB of stack
for polytope expansion. Calculations use double precision and scale-relative
tolerances. Keep geometry near the origin and use comparable length scales
to preserve small gaps. Curved contacts are numerical approximations.
