# zcook

Reproducible asset cooking and streaming in ISO C23. All storage is
caller-owned, nothing is allocated, and the library reads no file or clock.
The one public header is `include/zcook/zcook.h`.

## Parts

- **DAG** (`src/cook_dag.c`): up to 512 assets with 64 dependencies each and
  4096 edges. `zcook_dag_plan` returns Kahn waves and rejects a cycle or a
  missing target without returning a partial plan. `zcook_dag_set_source` and
  `zcook_dag_invalidate` dirty one asset and everything downstream of it.
- **Cache** (`src/cook_cache.c`): a recipe key is SHA3-256 over a domain tag,
  asset kind, source hash, importer version, target profile and the sorted
  dependency cooked hashes. The kind is included so that equal source bytes
  cooked by different importers cannot share an output. `zcook_build_run`
  calls the importer only on a key miss. Records are evicted least recently
  used, within separate VRAM and disk budgets.
- **Distributed cooking** (`src/zcook_batch.c`): explicit edits propagate
  through their dependents. `zcook_plan_incremental_waves` reuses cached
  artifacts and assigns misses to the earliest wave allowed by their
  dependencies. Each wave can run concurrently once its required artifacts
  are available. Entries are sorted by wave and then node ID.
- **Streaming** (`src/cook_stream.c`): requests rank by tier, distance to the
  predicted position, camera distance, then id. A frame never exceeds its byte
  budget; larger assets upload in chunks. Requests far from the whole
  predicted path, or behind a camera that is moving away, are cancelled.
  Critical requests are not. Ranking uses the distance to the end of the path.
- **Digest** (`src/zcook.c`): SHA3-256 of the logical state, serialised
  field by field. It does not depend on insertion order.

A cache record says that a recipe produced an output hash. It does not prove
the importer is deterministic or that stored bytes still match that hash; the
caller verifies bytes. Objects are not thread safe. Planning and ranking take
quadratic time within the fixed limits.

## Distributed artifact identity

Populate a cache with `zcook_wave_key` keys and artifact records. The key is
SHA3-256 of the little-endian asset kind, source hash and dependency artifact
hashes sorted by bytes. Bind configuration and dependency roles that affect
the output into the source hash. The existing local recipe key has its own
encoding.

Pass the cooked baseline and new source hashes to the planner. It reads
cached artifact identities directly and leaves the baseline, edits and
cache untouched. For a miss, the predictor supplies the expected artifact
hash without running the importer. A null predictor selects key-addressed
artifact identities. A dependent's key can only be planned in advance
when the artifact identities of its dependencies are known.

The plan includes an artifact hash for each node in ID order. Compare
worker results to those hashes and verify artifact bytes before reuse.
`zcook_verify_dag_equivalence` checks that two fully cooked DAGs have the
same node IDs and the same artifact hash for every ID.

Both plan digests cover the same byte sequence. It starts with the
null-terminated `zcook.wave.v1` domain and the counters in declaration
order, followed by each scheduled entry as node ID, wave index and cook
key. The sequence ends with each node ID and artifact hash in ID order.
All integers in this encoding are little-endian 32-bit values.

The test program is `tests/test_zcook.c`. The demo in `app/main.c` runs a
cold cook, a warm cook, a texture edit and budgeted streaming.

## Build and run

From the package directory

```sh
cc -std=c23 -O2 -Iinclude -Isrc src/*.c tests/test_zcook.c -o test_zcook
./test_zcook
cc -std=c23 -O2 -Iinclude -Isrc src/*.c app/main.c -o demo
./demo
```

Licensed under Apache-2.0.
