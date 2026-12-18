# ztiretrack

Pure ISO C23 caller-owned multi-axle tire contact footprint and compacted snow
rut recorder, spatial query engine, binary serializer, and GPU decal strip
builder. Sole package dependency: `zcontract/zcontract`.

## Capabilities

- **Multi-axle contact stamps (`zttk_record_axle`)**: expands single, dual, and
  tandem-dual wheel configurations into oriented left/right snow contact quads
  with load- and tread-dependent compaction and sinkage depth.
- **Persistent spatial cells**: hashes quads into fixed caller-owned world cells
  with per-cell ring buffers and deterministic cell eviction.
- **Rut depth and rolling resistance queries (`zttk_query`)**: evaluates
  oriented quad containment across the 3x3 cell neighborhood to return rut
  depth, accumulated compaction, dominant tread pattern, and rolling resistance
  coefficient.
- **GPU decal strips (`zttk_build_decal_strip`)**: emits vertex and index
  buffers (position, normal, UVs, depth, compaction, alpha, tread ID) for quads
  within a query radius.
- **Deterministic persistence (`zttk_serialize` / `zttk_deserialize`)**:
  little-endian binary format protected by a `zcontract` FNV-1a-64 checksum,
  plus a canonical `zttk_world_digest`.
