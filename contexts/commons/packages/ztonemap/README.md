# ztonemap

Standalone C23 color math with double components. Include
`ztonemap/ztonemap.h` and link both source files with the math library.
The caller supplies all storage. See `app/main.c` for a frame example.

## Tone mapping

Inputs are exposed scene-linear RGB. Negative values and NaNs become zero.
Positive infinity and values above one eighth of the largest finite double
use that limit. Outputs lie in [0, 1].

* `ztm_agx_reference` applies the minimal AgX inset, log2 range
  [-12.47393, 4.026069], sixth-degree contrast polynomial and outset.
  Both AgX functions return the encoded result before display decoding.
  Raise each component to 2.2 for the corresponding linear display value.
* `ztm_aces_reference` applies the Narkowicz rational fit per component.
  `ztm_aces_hill` applies the Hill input matrix, rational fit and output
  matrix. Both return linear display values.
* `ztm_agx` and `ztm_aces` extend the response for HDR. AgX joins power
  tails at normalized log coordinates 0.1 and 0.9. ACES joins a power
  shoulder at scene value 1. Each join matches value and slope. Above
  1, chroma relative to the mapped peak falls by a factor of
  1 / (1 + ((peak - 1) / 4)²). This lets even a single bright primary
  approach white. Reference curves have flat endpoints. The extended
  neutral ramps also reach equal adjacent values at finite precision.

## Grading and metering

`ztm_lut` samples a cubic table of exactly edge³ triples, red varying
fastest, then green, then blue. Edge must be at least two. Coordinates
clamp to [0, 1]. Ordering the three fractions selects one of six tetrahedra.
Shared faces use the same three vertices with zero weight on the fourth.
Results may replace a table entry. Samples must be finite and at most
one quarter of the largest finite double in magnitude.

`ztm_meter` counts nonnegative finite linear RGB pixels in 64 one-stop
bins spanning log2 luminance [-32, 32), with extremes in the end bins.
`ztm_target` accepts quantiles such as 0.10 and 0.95, weights partial bins
and maps the geometric mean of retained bin centers to 0.18.
Both functions and the table sampler leave output unchanged on failure.
`ztm_adapt` takes positive gains and elapsed seconds. Its time constant is
0.25 s for a brighter scene and 1 s for a darker scene. Invalid inputs
return zero.

## Color conversion

`ztm_to_rec2020` and `ztm_to_srgb` convert linear D65 triples, retaining
negative out-of-gamut values. Nonfinite inputs or magnitudes above one
quarter of the largest finite double return black.
`ztm_pq_oetf` converts absolute luminance in [0, 10000] cd/m² to a
normalized ST 2084 signal. `ztm_pq_eotf` reverses it. Both clamp the input
and treat NaN as zero. Apply the transfer separately to each channel.
