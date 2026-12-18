# zbiome

A standalone ISO C23 climate and biome sampler. Link the C math library.

```sh
cc -std=c23 -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -Iinclude src/*.c tests/test_zbiome.c -lm -o test_zbiome
./demo
./test_zbiome
```

The demo prints a map and counts. In enum order, `~.DSgFRTt^=` marks ocean,
beach, desert, savanna, grassland, temperate forest, rainforest, taiga,
tundra, alpine and river. FNV-1a-64 consumes one biome ID per cell in row
order, independent of enum storage width.

## Sampling

Pass a seed, positive lattice spacing in metres, sea level in [-1,1],
nonnegative temperature loss per elevation unit above sea level and river
threshold in [0,1]. All real inputs are finite. Coordinates in metres extend
to ±2^48 lattice spacings per axis, keeping the finest octave in range.
Five octaves of cubic-interpolated double value noise use independent seed
offsets for elevation, temperature, moisture and river ridges.

At or below sea level the primary is ocean. The next 0.05 elevation units
form a beach. Further inland, peaks above 0.75 take precedence over rivers
above threshold. The remaining land uses temperature bands split at 0.2,
0.4 and 0.7. Moisture splits temperate land at 0.5 and hot land at 0.3 and
0.65. The two highest signed habitat margins determine the blend. Lower
enum IDs win exact ties. A cubic smoothstep takes the leading weight from
0.5 to 1 across a margin difference of 0.1. RGB and tree density use that
same blend in [0,1].

Use distinct caller-owned buffers. Region steps are positive, with x
increasing across each row and z down the rows. Supply width × height
grid entries (1 to 65536) and ZBIO_COUNT counters. On rejection, supplied
point outputs and counters are zeroed. The grid is zeroed for an in-range
cell count. Empty and oversized shapes specify no writable grid extent.

Apache-2.0. See LICENSE.

## Terrain and placement

`zbio_surface_eval` uses sea level zero and the inland climate bands above,
with no river override. Elevation spans [-1,1]. Temperature, moisture and
slope span [0,1]. Slopes from 0.65 inland give cliffs, otherwise elevations
from 0.85 give snow peaks. The four smooth fractions are sand, vegetation,
rock and snow. Use ZBIO_SURFACE_COUNT for this extended palette.

Roads and scatter use planar coordinates within ±1e9. Pass two or more
points at least 1e-5 apart consecutively and a distinct
knot array of the same length. Keep the initialized road and knots unchanged.
Initialization rejects cusps: an interior turn whose chord cosine is -0.95 or
less, or a knot tangent shorter than 1e-6 of the shorter adjacent chord.
Half-width is nonnegative, shoulder at least 1e-5 and their sum at most 1e9.
The spline uses square-root chord intervals, linear endpoint extension and
numerical arc length. Evaluate from zero through the final knot's arc.
Distance uses adaptive cubic subdivision (chord error target 1e-8, depth
limit 28). Negative clearance means inside the outer shoulder. Blend height
toward road grade by the returned weight, which falls smoothly from one
at the bed edge to zero at the outer edge.

Supply distinct point and active arrays of positive capacity and a size_t
grid of zbio_grid_size entries. Bounds are half-open and min_dist spans
[1e-6,1e9]. A null site callback disables climate filters. Otherwise set
inclusive elevation bounds, maximum slope and a mask of 1u shifted by
each allowed surface ID. A failed callback or invalid sample excludes
that site. Every road excludes its shoulder plus a 1e-5 numerical margin.
Thirty annulus attempts per active step and 256 seed attempts bound work
even for empty habitat. Success can yield zero points or reach capacity.
Work is linear in grid size plus accepted points for fixed filter and road
cost. Each road query visits every segment.

`zbio_digest` is a noncryptographic replay checksum over ordered binary64
coordinate words. Bitwise replay assumes the same floating-point settings,
math library and deterministic callback. Invalid or empty input returns zero.
