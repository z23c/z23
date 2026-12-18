# zpathguide

A caller owns one `zpg_guide`. Initialize it with finite ordered box corners
and a per-pass sample threshold. Flat boxes and points are valid. Keep its
fields intact and serialize updates. Vectors and results pass by value so
input and output storage can overlap. Link the C23 source with the math library.

## Render loop

1. Pick a technique with `zpg_select(q, r)`. Use independent draws in [0, 1)
   for selection and the two coordinates of `zpg_sample`. For the other
   technique draw from the BSDF. Both PDFs use solid angle.
2. Evaluate both PDFs at that direction. For an integrand f, accumulate
   `f / (q * guide_pdf + (1 - q) * bsdf_pdf)`. Equivalently multiply f
   by `zpg_weight` and divide by the chosen technique's probability times
   its PDF. Apply the weight only once.
3. Feed `zpg_splat` a finite nonnegative flux estimate, such as incident
   radiance divided by the mixture PDF. Scale units to keep the room sum
   within one quarter of the largest double. Invalid updates return false.
4. Call `zpg_commit` between passes. The new frozen tree uses just the
   completed pass. The next build starts with its shape and zero flux.
   Above the threshold, a room splits at the midpoint of its longest
   available axis. Both halves inherit the frozen guide and learn separately.

## Density

For square coordinates (u, v), the polar cosine is 2u − 1 and the azimuth
is 2πv. Solid angle is 4π du dv. The inverse uses azimuth zero at either
pole and wraps the seam. Invalid directions give negative coordinates.
Invalid queries give zero density.

A visited leaf with at least 1% of the current flux can split once per
splat, sharing its old mass equally. Depth and node limits stop refinement
while updates continue. A draw picks a column by flux and then a row,
rescaling both draws inside the cell. Each level multiplies density by
four times the conditional child mass. A uniform share of 1/32 keeps full
support. Empty rooms use the uniform density 1/(4π).

The test integrates at every finest cell center and estimates the area of
a square window covering 1/1024 of the sphere. The digest folds bounds,
links, counts and both trees in index order, omitting padding and unused
slots. Compare it across runs with the same binary64 inputs and update order.
