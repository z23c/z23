# zriverflow

Builds a connected river network from a rectangular heightfield. All input,
scratch, and output storage is supplied by the caller. Elevation is positive
up and row-major sample coordinates start at `(0, 0)` in metres.

Supply `width * height` entries for the heights, cells, nodes, reaches, and
each of the two scratch arrays. Each grid side needs at least three samples.
Elevations are within ±10¹² m, cell size is 10⁻⁶ to 10⁹ m, and rainfall is
either zero or 10⁻¹⁵ to 10³ m/s. Input and output arrays are disjoint. Keep
the network's heights, cells, nodes, and reaches immutable while it is in use.
Scratch can be reused after building.

- `zrf_build` treats perimeter cells as outlets. A priority flood fills
  depressions, then D8 selects the steepest descent over the filled heights.
  Flood predecessors drain flats. Each cell reports a downstream index,
  contributing cell count, and Strahler order. Its catchment area equals that
  count times the square of the cell size.
- With positive rainfall, cells at or above the contributing-cell threshold
  form the channel graph. Nodes label springs, confluences, waterfalls, and
  outlets. Reaches connect adjacent channel centers and carry upstream node
  discharge. At each node, outgoing discharge equals incoming reach
  discharges plus runoff from the cell and its unchanneled donors.
- Hydraulic sections start from square-root discharge scaling for width and
  0.4-power scaling for depth. A common scale factor solves rectangular
  Manning discharge using roughness 0.035 and a routing slope floor of 0.0001
  on the filled field. The final bed and water surface are constrained by
  upstream endpoints. The reported reach slope uses the final bed.
- `zrf_carve_terrain` writes a separate heightfield with parabolic channels
  and banks that blend into the original terrain. The carved center elevations
  follow the downstream bed profile, including through depressions.
- `zrf_sample_flow` interpolates the selected reach's modeled cross-section and
  returns downstream velocity, slope, and foam. Where cuts overlap or the
  original terrain is lower, the carved raster can contain a lower elevation
  than the modeled bed away from channel centers. An isolated outlet is a still
  pool. Dry and out-of-bounds samples have zero flow fields. Queries scan the
  reach and node arrays.

Zero rainfall still computes drainage and stream order. Invalid build inputs
leave scratch and outputs untouched.
