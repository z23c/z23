# ztelemetry

Supply an array of `ztlm_frame` to `ztlm_init`. Each call to `ztlm_record`
copies 1–16 ordered passes into one slot. A full ring replaces the oldest
frame. Failed writes leave the ring intact. Supply externally measured CPU
and GPU timings. Each timeline sums its passes. Frame time is the larger
sum, with equal times classified as balanced. Include streaming stalls in
CPU time when appropriate. The wait counter is reported separately.

`ztlm_summarize` selects nearest ranks over retained frames in constant
auxiliary space using 64 bit partitions per percentile. Only frames strictly
over the supplied budget count as hitches. The JSON report includes the
latest frame totals and window statistics. Measure with a null buffer and
zero size, then supply the measured length plus one. Failure returns zero
and clears a writable nonempty buffer. `ztlm_digest` is a noncryptographic
64-bit checksum of the JSON bytes for regression comparisons only.

Zero initialize a ledger and set pool and category budgets before recording.
Arithmetic errors leave both levels unchanged. A breach means current usage
exceeds the limit, including a zero limit. Releasing bytes can clear a
breach while retaining the peak.

Initialize a registry with caller-owned slots. Clips require a live skeleton
with matching joint count and finite positive duration. Material IDs are
caller-defined and bind to live morph sets. Remove dependents first.
Removal invalidates handles and retires a slot at generation exhaustion.
Lookup pointers expire on removal. Discard all handles on reinitialization.
Keep storage exclusive to each instance, synchronize access externally and
use separate output buffers. No heap allocation or background processing.

Compile `src/*.c` together with `tests/test_ztelemetry.c` or `app/main.c`
using C23 and `-Iinclude`.
