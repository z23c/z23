# zstream

A caller-owned C23 frame scheduler with 64 revision slots, 256 page IDs and
512 simultaneous borrows. Build the files in src with include on the header
path. The app simulates completion of a predicted page upload. No worker,
allocator, device API or file system is required.

## Revision lifetime

Initialize a world once at a stable address. Use the API for concurrent access.
The frame owner serializes commits, rollback and ticks. A short atomic lock
protects metadata. Producers hash bytes outside the lock. Give each call
distinct output storage and keep input buffers stable throughout the call.
Never copy a live world or reuse its address with outstanding handles.

1. Stage immutable bytes with the trusted 32-byte SHA3-256 digest under
   HASH_PQ_ONLY. Supply revision 1 first, then the active number plus one.
   The producer is responsible for format and behavior checks. Use disjoint
   buffers and retain each successful stage until release or quiescent teardown.
2. Commit between frames. New borrows see the promoted data immediately.
   End each ticket once after the last reader or device fence completes.
   Copies share a ticket. The old revision can remain borrowed across ticks.
3. On a fault call zstr_rollback immediately or set bit i in the next
   zstr_tick fault mask for slot i. A replacement has one frame of probation.
   Rollback exchanges two descriptors without copying payloads, waiting on
   fences or reloading data. Lock contention can affect elapsed time.
4. A successful tick closes probation and returns each unborrowed retired
   pointer once in released[i]. A pending retirement blocks another commit.
   A first installation has no fallback. During probation staging is refused.

## Page lifetime

Register positive, finite spheres with their full storage charge, including
any simultaneous host and device copies. Each page must fit a single upload
frame. Page limits exclude the fixed world, frame and external revision
buffers. Pinning requests priority and forbids eviction. Borrow only resident
pages. Priority uses squared radius divided by one plus squared distance to
the predicted camera, then divided by one plus the LOD index. Lower IDs
win ties within each selection. Equal scores never trigger replacement.

Dispatch every frame command once. Report completion with the original
command after the transfer or release actually finishes. Uploads reserve
bytes on issue. Evictions stay charged until successful completion. A failed
upload must leave no allocation and a failed eviction must leave its page
usable. Failed operations count as hitches. Snapshots include cumulative
counters and the current frame upload total. The replay digest mixes explicit
fields including binary32 bounds and excludes addresses and padding.
It is a regression checksum. Use SHA3-256 for content identity.
