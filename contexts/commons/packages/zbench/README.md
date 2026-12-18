# zbench

A caller-owned C23 microbenchmark harness under Apache-2.0. The implementation
uses only the standard library and requires no dynamic storage.

## Build and run

From the package directory, build the example or the deterministic tests.

```sh
cc -std=c23 -O2 -Iinclude src/zbench.c app/main.c -lm -o demo
./demo
cc -std=c23 -Iinclude src/zbench.c tests/test_zbench.c -lm -o test_zbench
./test_zbench
```

## Measurements

Set **operation** and **context** to a callback and its state. Each warmup
and measured batch makes **operations** calls. Warmups consume no clock
readings. The default clock uses timespec_get with TIME_UTC. For reproducible
runs supply a clock returning true and writing a uint64_t nanosecond timestamp.
A failed read or a backward step within a batch aborts the run. Equal readings
are valid. Increase the batch size if clock resolution dominates the result.
Timing includes callback overhead.

zbench_run writes raw elapsed nanoseconds into a circular array. Once full,
it overwrites the oldest batch. The final summary covers only the retained
batches and leaves them sorted in ascending order. Both zbench_run and
zbench_summarize require positive sample and operation counts and valid,
nonoverlapping storage. Sorting uses iterative heapsort with constant scratch
space and O(n log n) worst-case time.

## Statistics and comparison

All duration fields are nanoseconds per operation. The median averages the
middle pair for even counts. p95 and p99 use one-based nearest ranks rounded
up. The trimmed mean drops floor(n/10) values at each end. Population standard
deviation includes all retained batches. Statistics use the full samples,
with floating results rounded to long double precision.

Throughput is the reciprocal of median time scaled to seconds. A zero median
yields zero for both throughput fields to indicate an unavailable rate.
The integer rate is floored directly from the batch durations.

Pass baseline and current durations such as two p50 values to zbench_compare.
The signed change is 10000 times the difference divided by the baseline,
rounded to the nearest basis point with ties away from zero. Negative values
mean a speedup. The regression flag uses the unrounded change and a strict
greater-than threshold. A zero baseline, invalid durations or an out-of-range
change fails the call.

zbench_report_json writes a terminated JSON object containing count,
ns_per_op, ops_sec and ops_sec_floor. Passing a comparison adds change_bp
and regression. Decimal metrics use a fixed decimal point and up to twelve
fractional places. A 512-byte array suffices for ordinary 64-bit platforms.
