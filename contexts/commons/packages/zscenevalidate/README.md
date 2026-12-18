# zscenevalidate

Deterministic, read-only world integrity checks for a `zscene` hierarchy and
its `zassetgraph` references. The package is ISO C23 and allocates nothing:
the caller owns the scene, graph, input tables, issue buffer, and report.

## Validation model

`zsv_validate` accepts a world view, configuration, and bounded issue buffer.
The world view's node roster must contain every live scene handle exactly once;
this covers roots as well as descendants without relying on private scene
storage. Asset and collider owners must be live. Link targets may be stale and
are reported as `DANGLING_LINK` diagnostics.

The default configuration enables all eight rules:

- `NON_FINITE_TRANSFORM`: non-finite local or reconstructed world transforms.
- `DEGENERATE_SCALE_OR_QUAT`: negative, near-zero, extreme scale, or a
  quaternion whose length differs from one beyond tolerance.
- `MISSING_ASSET_REF`: an asset id absent from the graph.
- `DANGLING_LINK`: a door, portal, seat, or parent binding with a stale target.
- `EXCESSIVE_DEPTH`: hierarchy depth greater than `max_depth`; roots have depth
  zero.
- `OUT_OF_WORLD_BOUNDS`: world translation outside the configured bounds.
- `SOLID_OVERLAP_ANOMALY`: static-solid AABB penetration greater than the
  configured tolerance.
- `FLOATING_PROP_WARNING`: a grounded prop above its highest overlapping
  support by more than `floating_height`. A prop with no identifiable support
  produces no warning.

Rule masks and thresholds are configurable. `zsv_config_default` supplies
metre-based bounds, a depth limit of 64, scale limits of `1e-4` and `1e4`,
quaternion tolerance `1e-3`, penetration tolerance `0.01`, and floating-height
tolerance `0.25`.

Issues sort lexicographically by rule id, severity, primary handle, secondary
handle or asset id, and measured value. The report counts every diagnostic even
when only a canonical prefix fits the output buffer. A zero-capacity count-only
call is valid. Validation findings return `ZCONTRACT_OK`; malformed arguments,
invalid configurations, aliased outputs, stale table owners, and corrupt
hierarchies return a `zcontract` error. Once output aliases are excluded,
failures also produce an empty invalid report.

`zsv_digest` fingerprints a report and its retained issues field by field for a
stable golden value independent of native structure padding.

## Qualification

Run the package capsule check, package registry check, and cyclomatic complexity
gate from the repository root to verify the acceptance suite and pinned digest.

The application and test share a clean 12-node neighborhood, inject six
independent defects, verify five errors and one warning, repair all six, and
verify a clean result. The test pins the defective report's golden digest and
also checks truncation, rule masks, invalid configurations, output aliasing,
and read-only input state.
