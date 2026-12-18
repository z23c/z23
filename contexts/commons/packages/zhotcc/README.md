# zhotcc

Standalone C23 streaming hot-compiler wire protocol, PCH/argv planner,
diagnostic parser, binary object verifier, and fixed-capacity content-addressed
artifact cache ring. Built on `zcontract/zcontract`, `zgamemodule/zgamemodule`,
and `zsha256/zsha256`.

All storage is caller-owned with zero dynamic allocation and zero process
execution or dynamic-loader calls. The package provides pure deterministic
planning, framing, verification, and receipt evaluation so host dev runners
outside the package remain bounded and auditable.

## Surfaces

- `zhotcc.stream.v1` canonical little-endian framing for Compile Request
  (`ZHCCREQ1`) and Binary Object (`ZHCCBIN1`) capsules with SHA-256
  authentication and incremental chunked ingestion.
- Deterministic PCH cache key derivation, zero-shell `argv` builders that
  reject `-flto`, linker plugins, path traversal, and shell metacharacters, and
  structured Clang diagnostic parsing.
- ELF64 `.so`, PE32+ `.dll`, and Mach-O 64 `.dylib` binary format verification,
  `zgm_manifest` compatibility checks, and `zgm_deploy_receipt` latency budget
  evaluation against the 2 s Tier-1 budget.
- Caller-owned 8-slot content-addressed artifact ring with instant generation
  rollback lookup.
