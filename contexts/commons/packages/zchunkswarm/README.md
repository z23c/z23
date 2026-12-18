# zchunkswarm

Allocation-free C23 binary chunking, delta discovery, verified swarm
scheduling, and content-addressed dependency mounting. Every structure and
workspace is caller-owned. The package has no sibling dependencies.

## Content-defined chunks and delta deduplication

`zcs_chunk_buffer` applies the FastCDC gear-hash recurrence
`h = (h << 1) + gear[byte]`. A deterministic SplitMix64-derived gear table is
evaluated without global storage. Boundaries depend on content after
`min_size`, use the `avg_size` power-of-two mask, and are forced at `max_size`.
Consequently, inserting or deleting bytes does not shift every later boundary.

Chunks are slices of the original input with an FNV-1a-64 content digest.
`zcs_merkle_root` builds a canonical binary tree over those digests: each pair
hashes `0x01 || left_u64le || right_u64le`, and an odd final leaf is paired with
itself. `zcs_diff_chunks` returns the ascending remote indices absent from a
local digest table, including duplicate missing indices independently.

```c
static zcs_chunk chunks[ZCS_MAX_CHUNKS];
static uint64_t work[ZCS_MAX_CHUNKS];
static size_t missing[ZCS_MAX_CHUNKS];
size_t count = 0, missing_count = 0;
uint64_t root = 0;

zcs_status st = zcs_chunk_buffer(data, size, 256, 1024, 4096,
                                 chunks, ZCS_MAX_CHUNKS, &count);
if (st == ZCS_OK)
  st = zcs_merkle_root(chunks, count, work, ZCS_MAX_CHUNKS, &root);
if (st == ZCS_OK)
  st = zcs_diff_chunks(local_digests, local_count, chunks, count,
                       missing, ZCS_MAX_CHUNKS, &missing_count);
```

The accepted size configuration is
`0 < min_size <= avg_size <= max_size`, with `avg_size` a power of two no
larger than 2^30. A manifest is limited to `ZCS_MAX_CHUNKS` (4,096) chunks.

## Rarest-first verified swarm

A `zcs_swarm` copies up to 256 peer descriptors. Each descriptor points to a
caller-owned availability bitmask and carries RTT, bandwidth, trust, and ban
state. `zcs_swarm_plan` excludes untrusted and banned peers, orders missing
chunks by rarity then index, and selects the fastest available peer by the
integer ratio `rtt_ms / bandwidth_kbps` with deterministic ties. A missing
chunk with no eligible source fails the entire plan.

`zcs_swarm_record_delivery` checks both exact length and content digest before
setting the received bit. A mismatch bans the sender, leaves the chunk missing,
and returns `ZCS_ERR_DIGEST`; the next plan therefore retries that chunk from
an honest peer. Complete reassembly can be checked through `received_count` and
`zcs_swarm_received`.

FNV-1a-64 is deterministic, not collision-resistant cryptography. The swarm
rejects corrupted or one-bit-modified deliveries, but a deployment that must
resist deliberately constructed hash collisions needs a stronger external
manifest authenticity and digest authority.

## Dependency-DAG hot mounting

`zcs_mount_order` accepts up to 32 modules and 32 exact dependency roots per
module. Dependencies mount before dependents. Among ready modules, the lowest
numeric content root mounts first, so input permutation does not change the
order. Missing roots, duplicate module roots, cycles, and insufficient output
space fail without a partial mount sequence.

```c
size_t order[ZCS_MAX_MODULES];
size_t order_count = 0;
zcs_status st = zcs_mount_order(modules, module_count,
                                order, ZCS_MAX_MODULES, &order_count);
```

## Failure and memory contract

No library, test, or app source calls a heap allocator. Public outputs and
output counts are zeroed on failure. Invalid delivery is the intentional state
exception: the corrupt sender remains banned and the chunk remains unreceived.
There are no variable-length arrays, mutable globals, network calls, filesystem
operations, or hidden workspaces in the library.

## CLI

Read at most 1 MiB from standard input:

```sh
zchunkswarm digest < binary   # one lowercase FNV-1a-64 digest
zchunkswarm chunks < binary   # Merkle root and chunk table
zchunkswarm < binary          # same as chunks
```

An empty input is valid and has the FNV-1a-64 empty digest as its Merkle root.
The chunk CLI uses `min=256`, `avg=1024`, and `max=4096` bytes.

## Build and test

```sh
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -fno-sanitize-recover=all \
  -Iinclude src/zchunkswarm.c tests/test_zchunkswarm.c -o test_zchunkswarm
./test_zchunkswarm

gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/zchunkswarm.c tests/test_zchunkswarm.c -o test_zchunkswarm
./test_zchunkswarm
```

Tests cover the published FNV-1a-64 known answers, a 64 KiB binary with 137
inserted or deleted bytes and at least 75% exact chunk preservation, Merkle/delta behavior,
a four-peer swarm with one-bit Byzantine corruption and verified retry from
Peer 3, complete reassembly, and diamond, cycle, missing-root, duplicate-root,
argument, bound, and output-space cases.

## License

Apache-2.0 (see `LICENSE`).
