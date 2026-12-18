# zpoisson

Choose two or three dimensions and positive side lengths. Coordinates start
at zero and exclude the upper edge. Set periodic for shortest distances on
all axes. Use the same seed to replay the ordered scatter.

Call zpoisson_workspace for the number of size_t entries, then supply
disjoint configuration, point and scratch buffers to zpoisson_generate.
A zero workspace result indicates invalid dimensions, capacity or size.
Lengths and radii must be in [1e-150, 1e150]. Each axis supports up to
2147483647 cells. A full buffer returns its capacity. SIZE_MAX indicates
an error and any partial output should be discarded.

With no radius function, Bridson sampling starts at one uniform point.
Each active point gets up to 100 cube proposals per visit, filtered to the
spherical shell between one and two minimum radii. The grid has side lengths
at most half the minimum radius. Sampling takes linear time in the number
of points plus grid initialization. Random draws use SplitMix64.

With a radius function, darts sets the total number of uniform trials.
The function must return a finite supported radius at least as large as
minimum and leave all buffers and configuration unchanged. Each pair must
be separated by the larger radius. Search cost grows with the largest
radius relative to minimum and can span the entire grid.

zpoisson_check examines every pair using stored radii. It reports the
closest distance (infinity for fewer than two points), nominal packing
and an ordered FNV-1a digest over the active coordinates and radii as
binary64 bytes, least significant first. Packing sums full disks or balls
of half the local radius divided by domain area or volume, without clipping
at edges. Link with the math library.
Packing overflow is reported as positive infinity.
