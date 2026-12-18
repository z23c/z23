# zcitydistrict

Generate individual neighborhoods in a 16 km × 16 km city and plan which
districts to stream as the camera moves. Positions use metres on the XZ plane,
with Y up. Each district takes a world seed, a unique district ID, bounds, a
land-use zone, and a terrain grade callback.

- Use `zcd_count_parcels` to size storage, then call `zcd_generate_district`.
  Each axis of the bounds can span 128 to 16,000 metres within the coordinate
  range −16,000 to +16,000. Keep a city's district bounds within a shared
  16 km × 16 km window. Adjacent districts share the exact border coordinate.
- Arterial centerlines occur at 64 + 128 × n metres along both axes, with local
  streets between them. Perimeter streets take four metres from each district
  along a shared edge. Blocks are clipped to those corridors, and fragments
  narrower than 24 metres are left open. The summary lists the arterial
  crossings on each axis in the bounds' half-open interval.
- Lots line both sides of each block and share boundaries only. Their street
  frontage is on the minimum or maximum Z edge. Footprints sit inside the lot
  with zone-specific setbacks. Retail and driveways are flagged on the
  corresponding buildings. Park paths follow the center of each lot between
  street frontage and the block midpoint. Unbuildable grades leave the
  affected lot open and preserve its slot identity.
- Retain the summary and discard parcel storage when it is no longer needed.
  `zcd_plan_streaming` uses the district's center at ground level and the
  camera's three-dimensional distance. Pass the returned tier back as the
  previous tier on the next call. Each tier can hold out to 110% of its
  admission radius. If the budget is exceeded, the planner keeps finer tiers
  first, then nearer districts, then lower district IDs.
- Detail and exterior tiers count parcels and buildings. Each skyline tier
  counts one district impostor. The caller applies the plan and owns all
  storage. On error, output buffers are left intact.
