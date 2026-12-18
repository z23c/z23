# zgeomstream

`zgeomstream` is a standalone C23 demand-paged cluster streamer for hierarchical
geometry. It provides directed-acyclic-graph registration, predictive LOD
priorities, bounded asynchronous reads, decompression, staged uploads, GPU fence
retirement, and a strict VRAM budget. It uses only the ISO C library.

All metadata and transfer storage belong to the caller. No function allocates
heap memory. Calls that access one streamer must be serialized.

## Registration and priorities

Initialize `zgs_streamer` with page and job arrays. Each job starts with distinct
`compressed` and `uncompressed` buffers and their capacities; initialization
preserves those fields and resets the job state. Storage overlap, invalid
pointers, zero capacities, and size overflow are rejected.

`zgs_register_page` copies a `zgs_page_desc`. Page zero is reserved as the parent
ID of a root. Parents may be registered after children. Duplicate IDs, self
links, and every cycle are rejected, including cycles closed through previously
unresolved parents. Pages are kept in increasing ID order. `pinned` pages are
not eviction candidates; a root is normally pinned.

`zgs_update_view` computes screen-space error from each bounding sphere, the
projection scale, and a camera position predicted by velocity and lead time.
Priorities use unsigned fixed point with `ZGS_PRIORITY_FRACTION_BITS` fractional
bits and saturate on large values. `zgs_select_pages` reports the number of
eligible pages and writes them by decreasing priority, then increasing ID. A
small output array produces `ZGS_ERR_CAPACITY` and the required count.

Only missing pages whose parent is resident are eligible. Roots have no parent
requirement. `zgs_request_page` starts one eligible read, while `zgs_schedule`
starts up to a caller-selected number in priority order. The number of jobs is a
hard upper bound on reads, decodes, and uploads in flight.
The scheduler skips pages that cannot fit a job or VRAM and tries each failed
read start only once per call. Skipped reads do not count as starts or return an error.
Use `zgs_schedule_budgeted` to cap the total
uncompressed bytes of new reads for a frame. The pump independently enforces
the upload limit across all ready jobs.

## Pipeline and fences

The callbacks implement asynchronous reads, decompression, upload submission,
retirement submission, and final release. `read_begin` starts a read into the
job's compressed buffer. `read_poll` returns pending, complete, or failed.
Decompression writes exactly the registered uncompressed size. Upload and
retire callbacks receive a monotonically increasing fence.
Completion must be between `completed_fence` and `next_fence - 1`, inclusive.
Out-of-range values return `ZGS_ERR_INVALID` without changing the streamer.

`zgs_pump` first advances fence completion, polls reads, decompresses completed
reads, and submits uploads up to the supplied per-frame byte budget. Uploads
larger than the remaining frame allowance stay ready. A completed upload fence
changes a page from uploading to resident; a child cannot begin loading before
that transition. Failed reads, decodes, or uploads return the page to missing.

Eviction chooses the lowest-priority unpinned resident leaf, with ID order as
the tie breaker. Any child that is resident, reading, decoding, waiting for
upload, uploading, or evicting blocks its parent. Thus leaves retire before
parents, and a coarse parent remains available throughout every child load.

`active_vram_bytes` tracks uploading and resident pages. `retiring_vram_bytes`
tracks evictions awaiting fences. Their sum never exceeds `vram_budget_bytes`.
An eviction is not reusable until `zgs_advance_fence` reaches its fence and the
release callback runs. Physical budget pressure can therefore defer an upload
without dropping its decoded job. Lowering the budget below current active plus
retiring bytes is refused.

## Digest and verification

`zgs_residency_digest` is deterministic FNV-1a-64 telemetry over the canonical
page order, priorities, states, fences, and byte accounting. It does not depend
on registration order or job array placement.

From the repository root:

```sh
mkdir -p build/zgeomstream
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Icontexts/commons/packages/zgeomstream/include \
  contexts/commons/packages/zgeomstream/src/*.c \
  contexts/commons/packages/zgeomstream/tests/test_zgeomstream.c \
  -lm -o build/zgeomstream/test
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Icontexts/commons/packages/zgeomstream/include \
  contexts/commons/packages/zgeomstream/src/*.c \
  contexts/commons/packages/zgeomstream/app/main.c \
  -lm -o build/zgeomstream/demo
./build/zgeomstream/test
./build/zgeomstream/demo
./build/bin/z23-capsule check zgeomstream --root=.
```

Apache-2.0. See [LICENSE](LICENSE).
