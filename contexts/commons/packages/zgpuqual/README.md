# zgpuqual

This self-contained ISO C23 package uses the standard library only. Build
from this directory with zero external link flags. On a maintainer host
use `devbuild --wait` for builds and benchmarks.

```sh
cc -std=c23 -O2 -Iinclude src/zgpuqual.c app/main.c -o zgpuqual
./zgpuqual
cc -std=c23 -O2 -Iinclude src/zgpuqual.c tests/test_zgpuqual.c -o test_zgpuqual
./test_zgpuqual
```

The standalone app calls `zg_run` and prints a JSON report. Its
`cpu_scalar_simd` loop leaves vectorization to the compiler. The benchmark
times ten contiguous steps of 100,000 particles and counts updates per second.

## What a pass means

- The host bins unit masses on a periodic 32³ grid (32² for 2D). Each
  particle accelerates toward the denser adjacent cell on each axis.
  This is a short-range particle mesh approximation without a long-range
  inverse-square term. One tick adds the mass difference to velocity,
  clamps to ±512, and advances position modulo 65536. Keep the dimension
  fixed between seed and final step. Use static storage for `zg_sim`.
- A scalar particle loop and a contiguous, vectorizable axis-major loop
  implement the kick and drift. Each step compares the entire
  state against the scalar path with zero tolerance. FNV-1a-64 consumes
  each axis-major position then velocity as little-endian 32-bit words.
  Ten ticks yield `6daee8486d09db1a` in 3D and `baaefe9ee4d8b948` in 2D.
- The graph schedules grid, integration, reference and verification.
  Pass indices and resource indices are bit positions. The lowest ready
  pass wins. Barriers describe conflicting accesses since the preceding
  write. The reference advances after integration so that the last verified
  state remains available during dispatch.
- The governor smooths frame time and groups ten ticks into frames using
  the current substep count. The app supplies 25 °C and 100% battery.
  Tests inject heat and low charge. LOD and scale are recommendations.

## Connecting a host backend

Pass a `zgpuqual_backend_ops` to `zg_run_with_backend`. A host that supplies
the optional platform/ports/zgpu_port.h interface can bridge it here. That
header is absent from this checkout. Vulkan, Metal and D3D12 adapters belong
in the host, which owns the context, discovery, driver calls and synchronization.
The standalone package includes no platform headers or GPU SDK.

- Supply adapter metadata and a synchronous `dispatch_step`. Upload the
  current host state including grid acceleration, integrate once, and return
  `ZG_OK` only after reading back the result. Leave acceleration unchanged.
- Optional `init` receives the initial or restored snapshot. It must clean
  up on failure. Optional `shutdown` closes each successful session.
  Missing ops or dispatch, insufficient budget, or initial open failure
  selects CPU. The budget covers one state buffer. The host accounts for
  additional allocations. `zg_fit` tries full, half and quarter resolution.
- On `ZG_DEVICE_LOST` the runner closes the session, reconstructs the input
  from the last verified state, reopens and retries that step once. Failed
  recovery, `ZG_FAILED` or any parity mismatch fails qualification.
- JSON reports `injected` for ten completed dispatches and `incomplete`
  for interrupted execution. `hardware_verified` requires full dispatch,
  exact parity, the golden digest and a host-declared physical integrated
  or discrete adapter. The host declaration is trusted. CPU fallback always
  reports false. The test callbacks simulate hardware and device loss.
