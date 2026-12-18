# zpagetab

`zpagetab` is an isolated C23 page table for demand-paged virtual geometry and
virtual textures. It maps `(resource_id, page_index)` to a physical frame,
tracks residency, pins frames, evicts the least recently used page and queues
page faults. It uses only the ISO C library. All state is caller-owned; no
function allocates heap memory, performs I/O or starts a worker. Loading,
uploading and releasing device memory belong to the caller.

## Storage and lifetime

Build a `zpt_config` from a `page_counts` array (one page count per resource),
a frame count, a request queue capacity and a byte budget. Allocate
`zpt_entry_count(config)` entries plus one resource row, frame and queue slot
per configured count, pass them as `zpt_storage`, and call `zpt_init`.
Initialization clears the managed arrays and writes the resource directory.
It returns `ZPT_INVALID` and leaves a cleared table for a null, zero or
overflowing configuration, or when the table, the arrays or `page_counts`
overlap one another; such a table rejects every call. Treat table fields as
read-only and serialize calls that share a table.

## Residency and tokens

A page is UNMAPPED, REQUESTED, RESIDENT or EVICTING. `zpt_fault` records a miss
as REQUESTED and appends it to the request queue, touches a resident page, and
reports an existing request as pending. `zpt_install` needs a free frame and
returns `ZPT_CAPACITY` otherwise. `zpt_demand` additionally replaces the least
recently used unpinned RESIDENT page, or returns `ZPT_ALL_PINNED` when none is
evictable. Both accept UNMAPPED or REQUESTED pages, drop a queued request for
the page, and issue a token carrying a fresh 64-bit generation.

`zpt_access`, `zpt_pin`, `zpt_unpin` and the eviction calls take a token. A
token is accepted only while its page is RESIDENT in the same frame with the
same generation, so a token kept across an eviction is rejected with
`ZPT_STALE` even when the page returns to the same frame. A rejected call
changes nothing and clears its outputs; the exceptions are a null output
pointer and one that overlaps the table's storage, which are refused unread.

## Frames, pins and eviction

Frames are allocated lowest index first. `zpt_access`, a resident fault and an
installation advance the table tick and stamp the frame. `zpt_evict_begin`
marks the RESIDENT page with the smallest stamp EVICTING, preferring the lower
frame on equal stamps, and returns its token; pinned and EVICTING pages are
never selected. The frame stays held until `zpt_evict_commit` releases it or
`zpt_evict_abort` restores the page exactly as it was. A pin count above zero
keeps a frame resident and `zpt_unmap` refuses a pinned page with `ZPT_PINNED`.
Pinning does not refresh recency. Selection scans the frame pool once per
eviction.

## Accounting

`resident_count + free_count == frame_count` and `active_bytes <= byte_budget`
hold after every call. EVICTING pages keep their frame and bytes until the
commit. An installation that would exceed the budget returns `ZPT_BUDGET` and
evicts nothing.

## Fault queue

The queue holds distinct REQUESTED pages in first-fault order. A fault on a
full queue returns `ZPT_CAPACITY` and leaves the page UNMAPPED.
`zpt_request_front` peeks and `zpt_request_pop` removes the head; the page
stays REQUESTED until it is installed or unmapped.

## Verification

Compile `src/*.c` with `-std=c23 -Iinclude` and either
`tests/test_zpagetab.c` or `app/main.c`. The test includes its two support
headers from `tests/`. Run the app with `selftest`; its table digest is
`422b42db7365deed`. The test prints one FNV-1a-64 digest over its scenario
digests; expected value is `e05b9afecca2e067`. `zpt_digest` is a regression
checksum with no authentication role.

Apache-2.0. See [LICENSE](LICENSE).
