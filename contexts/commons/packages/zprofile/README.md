# zprofile

Hierarchical CPU and GPU scope profiler for ISO C23. The caller owns every
byte. The library allocates nothing, reads no clock, and writes Chrome
Trace Event JSON with digit loops.

```sh
cc -std=c23 -O2 -Iinclude src/zprofile.c app/main.c -o zprofile
./zprofile
cc -std=c23 -O2 -Iinclude src/zprofile.c tests/test_zprofile.c -o test_zprofile
./test_zprofile
```

Pass integer nanosecond timestamps into `zprof_begin_scope` and
`zprof_end_scope`. The same scope name accumulates calls, nesting depth,
parent id, and min, max, average, and total time. `zprof_frame_push`
stores frame durations in a fixed ring. `zprof_frame_stats` sorts a
caller-provided scratch buffer and reports nearest-rank p50, p95, p99,
max, and the integer FPS of the mean of the slowest one percent of frames.

`zprof_mem_track` counts live bytes, the high-water mark, and alloc and
free calls for each named tag. A tag whose live bytes exceed its budget
latches a breach. `zprof_export_trace_json` emits complete events `ph: X`
with integer microsecond timestamps.
