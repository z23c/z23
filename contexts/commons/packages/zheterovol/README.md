# zheterovol

Double-precision transport through a box of unit voxels. The caller owns
all storage. Compile the source with the include directory on the search
path and link the math library. See `app/main.c` for a two-layer fog.

## Medium and rays

The grid spans [0, n) on each axis. Index the majorant array as
`x + nx * (y + ny * z)`. Capacity counts doubles. The callback returns
nonnegative extinction per unit distance at a point in grid coordinates.
Each voxel's finite bound must cover the entire voxel. Zero marks vacuum
and skips the callback. Only visited bounds and sampled densities are
checked. The context may share read-only storage with the bounds.

Directions are normalized internally. Length is a finite, nonnegative
distance from the original origin, including any travel outside the box.
The traversal advances all tied axes together. Each new cell starts a
fresh exponential flight by memorylessness.

## Sampling

Pass any 64-bit seed and carry the returned seed into the next call.
Results are returned by value.

- `zh_delta` reports the first real collision as ZH_HIT with point,
  distance and weight zero. ZH_EXIT gives the full length and weight one.
- `zh_ratio` returns ZH_EXIT with the product of null probabilities
  over the segment. A zero product ends sampling early.
- `zh_pdf` gives density per steradian. `zh_cosine` maps a uniform
  variate in [0, 1] to a scattering cosine. Both use g in (-1, 1)
  and return NaN outside their domains.
- `zh_step` uses shared extinction and three albedo channels in [0, 1].
  Start at depth zero with unit throughput. On ZH_HIT, pass the updated
  path into the next call. Length limits each flight independently.
  From the specified depth onward, survival probability is the largest
  throughput channel capped at one. Survivors divide by that probability.
  ZH_STOP contributes zero. On ZH_EXIT multiply by the incident background.

ZH_ERROR indicates invalid input, an observed bound violation, numerical
failure or exhaustion of one million flight draws in a single cell.
Discard failed estimates and correct the medium or subdivide the grid.
