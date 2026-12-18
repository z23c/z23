# zvoronoi

Planar Voronoi cells, power diagrams, centroidal relaxation and natural
neighbor interpolation in C23. The caller supplies a zv_input and separate
output storage. Zero-initialize the input, then fill up to 64 distinct sites
and 3 to 64 strictly convex domain corners in either winding order.
A rectangle uses its four corners. All routines return false on failure.

## Cells and relaxation

zv_build clips the domain against each radical axis using squared distance
minus weight. Set all weights to zero for ordinary Voronoi cells. Each
incoming entry names the site across the edge from the preceding vertex,
wrapping at zero. ZV_BOUNDARY marks the domain. An empty cell has zero
vertices and area. A triangle fan integrates area, centroid and squared
distance to the generator. The digest covers ordered sites, weights,
vertices and edge labels using binary64 words in low-byte-first order.

zv_lloyd takes one unweighted step and leaves the diagram from before the
step in scratch. Every cell must have positive area. Moving to centroids
decreases the integrated squared distance until the sites are stationary.
The demo in app/main.c compares two energies and prints weighted cell areas.

## Interpolation

zv_sibson uses unweighted site values independently of the clipping domain.
It expands a temporary box until the query cell has no box edges and
intersects that cell with each original Voronoi region. The stolen areas
give nonnegative weights after normalization. The interpolant reproduces
affine fields and is continuously differentiable inside the hull away from
the samples. At a sample it returns the stored value. On a hull segment it
interpolates between adjacent samples. Exterior queries fail.

## Numerical range

The algorithms integrate polygons directly in double precision. Coordinates
are limited to magnitude 1e50, weights and sample values to 1e100.
Use well-scaled geometry for representable moments. Roundoff can affect
nearly coincident sites, nearly collinear edges and convergence close to a
fixed point. Interpolation rescales offsets from the query before clipping.
