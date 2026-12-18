# zgpu

`zgpu` is an isolated C23 compute package with a CPU reference backend,
a bounded arena allocator, a frame and power governor, and a numerical
qualification comparator. It uses the ISO C library and caller-owned memory.

## Device selection and adapters

`zgpu_select_best_device` filters available hardware by required features,
minimum dedicated VRAM, and optional hardware qualification. It ranks
matches by feature count, dedicated VRAM, maximum buffer size, workgroup
limits in x/y/z order, then qualification. Ties preserve enumeration order.
If no hardware matches, explicit CPU fallback permits the built-in CPU when
it meets the feature and VRAM requirements. CPU fallback has zero dedicated
VRAM and is exempt from the hardware qualification filter.

The Vulkan, Metal, D3D12, GL, CUDA, and ROCm identifiers share the same
backend vtable. This package ships one executable backend, CPU reference.
Hardware adapters supply their own discovery facts and set
`hardware_qualified` only after real device qualification. `available`
records discovery-time presence. The independently exported `state`
records runtime readiness. `zgpu_caps_json` emits both, plus the current
epoch and memory usage. JSON uses numeric enum values, preserves valid UTF-8,
and escapes controls and malformed UTF-8 bytes.

## Ownership and execution

Initialize a device with separate, live device storage and slot metadata.
For CPU reference, supply a disjoint byte arena of at least the budgeted size.
For hardware, the adapter owns a pre-reserved arena of that size, with a base
aligned to every alignment requested through the allocator. Adapter callbacks
run synchronously and must uphold finite-input and transactional dispatch
semantics. The job gives byte offsets into that arena. `n` counts f32 values
for vector and particle jobs, layernorm uses `m` rows and `n` columns,
and GEMM uses row-major `m × n × k` dimensions. For vec-add and GEMM,
`b` is the second input offset. SAXPY and particle step read and write
`dst`. The adapter reports failure via its return value. The caller marks
a device lost when its backend reports device loss.

Calls and access through mappings must be serialized by the caller. A handle
belongs to one device initialization. Discard handles on reinitialization,
and mapped pointers upon free or loss. Use `memcpy` for float access when
the mapped storage is a declared byte array. Allocate with a power-of-two
alignment of at least 16 bytes. Allocations reuse gaps between live ranges
and can span adjacent freed ranges. The pool checks both arena capacity
and the recorded per-buffer limit. Recovery starts with an empty pool
and advances the epoch. Slots retire at generation exhaustion until recovery.

All kernel dimensions must be positive. CPU kernels use ordered arithmetic,
double intermediates, and compiler vectorization where available. Results
are deterministic for a fixed build and floating-point environment. Use the
comparator for cross-backend qualification. Its bound is
`abs_tol + rel_tol * abs(reference)`. Relative error against zero is
infinite for a nonzero difference. A clean report uses `SIZE_MAX` as the
first mismatch index.

Initialize the governor to zero for Ultra. It immediately caps quality
at Low at 80°C or at 25% battery off AC, and Power Save at 90°C or 10%.
Three frames more than 10% over target lower quality by one step. Eight
frames faster than the recovery threshold, below 75°C and on AC or above
30% battery, raise quality by one step.

## Command graphs

Include `zgpu/zgpu.h`. Zero-initialize a graph and fill the counted
resource and pass arrays. Use one ID per logical resource version, with
one writer and any number of readers. Imported inputs can start in a
defined state without a writer. Writes to imports keep a pass live.
Mark a written imported image for presentation to request a frame-exit
transition. See `app/deferred.h` for a full deferred frame with shadow,
geometry, hierarchical depth, clustered lighting, fog and tone mapping.

`zgpu_graph_compile` rejects invalid uses, multiple writers, missing
producers and cycles before removing unreachable passes. Ready passes
run in ascending ID order. The caller owns the graph and plan and keeps
both immutable during playback. The SHA3-256 digest binds the resource
descriptors, offsets, scheduled uses and barriers in canonical field order.

The compiler calls `zgpu_graph_alias_memory` to place live transients in
first-use order, breaking ties by ID. The baseline appends each allocation
with alignment padding. The reusable heap takes the first aligned gap
clear throughout the inclusive lifetime. Both sizes exclude imports and
culled resources. Supply compatible heap requirements, including device
granularity and a suitably aligned base. Reject unsupported bindings in
`begin_frame`.

`zgpu_graph_exec_cpu_ref` checks the schedule and replays resource states.
It models commands without running shader code. `zgpu_graph_execute` checks
the plan before recording. The adapter maps IDs to commands and translates
stage and access masks, using layouts only for images. Fence prior owners
in `alias_mask` before initializing reused memory. Asynchronous transfer
queues must honor these dependencies with queue waits and ownership
transfers. Imported shader states cover both graphics and compute.
After a successful begin, end receives false on recording failure so the
adapter can discard the frame. The caller can use the optional timestamp
callback after completion.

## Isolated verification

From this directory, build the test and the CLI with the C library's math
linkage. The tests use ISO C process CPU time for per-dispatch benchmarks.

```sh
clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined \
  -Iinclude src/*.c tests/test_zgpu.c -lm -o test-zgpu
clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined \
  -Iinclude src/*.c app/main.c -lm -o zgpu
./test-zgpu
./zgpu selftest
```

Apache-2.0. See [LICENSE](LICENSE).
