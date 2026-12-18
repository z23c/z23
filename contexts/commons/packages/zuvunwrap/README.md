# zuvunwrap

Map a consistently oriented triangular disk to one UV chart for textures
or lightmaps. The mesh must use every vertex. Split seams before solving.

## Usage

See `app/main.c` for a folded patch. Supply one UV and one vertex workspace
entry per point, plus one metric and one face workspace entry per triangle.
Keep all arrays and the result separate. Read outputs only on `ZUV_OK`.
The solver uses double precision and caller storage throughout.

Pass two distinct boundary indices or pass `SIZE_MAX` twice to choose the
boundary pair with greatest Euclidean distance in space. Ties favor the
first pair in index order. The anchors start at (0,0) and (1,0). A final
translation and uniform scale fit the chart into the unit square. The
reported scale is the final distance between the anchors.

## Method

Each triangle uses its first edge as the local horizontal axis and its
oriented normal to define the second axis. The solver weights the linear
basis gradients by the square root of triangle area. Applying the complex
gradient and its adjoint gives the normal equations for the sum of
area times `(u_x - v_y)^2 + (u_y + v_x)^2`. Diagonally preconditioned
conjugate gradients keep both anchors fixed. The relative residual target
is 1e-13 in the preconditioned norm, with at most eight iterations per
vertex. A numerical failure returns `ZUV_NUMERIC`.

The solver checks edge orientation, vertex fans, connectivity and the
disk Euler characteristic. It rejects triangles with a zero edge or a
sine at the first corner of at most 1e-14. Storage and each solver step
are linear in mesh size. Edge pairing scans incident faces, and automatic
anchor selection compares all boundary pairs.

## Metrics

Metrics refer to the returned UV coordinates. Signed area is half the
oriented UV determinant. Negative areas count as flips. For singular
values s and t of the local surface to UV derivative, the conformal ratio
is max(s,t) / min(s,t). Sander L2 stretch is
`sqrt((1/s² + 1/t²)/2)` in surface units per UV unit. A collapsed UV
triangle has infinite ratio and stretch. Scaling the surface changes
stretch even when the chart is a perfect similarity. Use `zuv_measure`
to evaluate any individual triangle.

Least squares can produce folds or overlaps on general curved surfaces.
Inspect areas and chart boundaries before packing.
