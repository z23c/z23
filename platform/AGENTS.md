<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# platform/

Portable base and outside-world seams: `platform/modules/` (`base`, `json`, `util`, and others), `platform/ports/include/` (interfaces), `platform/adapters/outbound/` (implementations for outside systems), `domain/`, `packaging/`, `deploy/`.

Rules:
- Outside systems are reached only through `platform/ports/` and `platform/adapters/`.
- `deploy/` and `packaging/release/` describe production deployment and release. Deploy only reviewed, landed builds, one host at a time; never delete or reindex a canonical datadir.
- `LOG_FAIL`, `LOG_ERR` and `LOG_NULL` return; never discard their value.
- After moving files run `make check-architecture-tree`.
- A new or edited file under `platform/modules/<m>/` is Commons package content: its package root and every dependent's pin move (one new file in `base` moved 15 packages). Run `tools/scripts/zcode_registry_rederive.sh`, then the same with `--check`; `check-zcode-package-registry` reports one drift at a time and names that script.

Tests: `make t-fast ONLY=<group>`, for example `json` for `modules/json`; derive others with `build/bin/z23 code cost <file>`.
