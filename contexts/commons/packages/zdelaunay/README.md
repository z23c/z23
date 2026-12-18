# zdelaunay

Build a planar mesh for terrain samples, navigation sites or fracture seeds.
The caller supplies a `zd_mesh` and an array of 3 to 256 points. All temporary
storage has fixed bounds and automatic lifetime. See `app/main.c` for a
five-site example.

## Mesh

`zd_build` retains the first occurrence of each coordinate pair. It returns
false for fewer than three distinct sites, a collinear set, out-of-range
coordinates, excessive input length or overlapping input and output.
A failed call leaves the output unchanged. Pass an unmodified successful
mesh to queries and keep their output objects separate from it.

Bowyer-Watson insertion cancels shared edges of the triangles whose open
circumdisks contain the new site. Cocircular ties retain the existing
diagonal. A symbolic super-triangle accommodates thin triangles with distant
circumcenters. Its incident faces disappear before adjacency construction.
Each face lists three counterclockwise site indices. Entry `across[j]`
names the face opposite vertex j, with -1 at the exterior. The first
`boundary` entries of `hull` follow the counterclockwise perimeter including
intermediate sites on straight sides. Indices start at zero.

## Arithmetic and queries

Use binary64 round-to-nearest arithmetic without reassociation. Inputs may
be zero or have magnitude from 2^-180 through 2^180. This keeps degree-four
products and their residuals in range. The direct predicate calls require
this domain. Mesh construction, location and clipping check it.

`zd_orient2d` returns +1 for a left turn. For counterclockwise a, b, c,
`zd_incircle` returns +1 inside their circle. Both return zero on equality
and -1 on the opposite side. Near cancellation, TwoSum and TwoProduct
accumulate exact expansions to decide the sign.

`zd_locate` walks from a supplied face index, returning false outside the
hull. Either incident face can contain an edge query. Each exact barycentric
coordinate is the sum of the first n terms of its numerator expansion divided
by the corresponding sum of the shared denominator. The weight array holds
double approximations.

`zd_circumcenter` gives the dual vertex of one face. `zd_clip_cell` intersects
a rectangle specified by lower and upper corners with the site's bisector
half-planes. The polygon runs counterclockwise and can be empty if the site
lies outside the rectangle. Voronoi vertices are rounded to double at each
intersection.
