# zsimd

C23 batch geometry and dynamics. Apache-2.0. HASH_PQ_ONLY.
All arrays and outputs belong to the caller. Use ZSIMD_AUTO for runtime
selection or ZSIMD_FORCE_SCALAR for the reference path. AVX2 requires FMA.
AVX-512F and SSE4.2 are reported only. ARM64 processes four lanes and
x86-64 processes eight. Remaining elements use the scalar path.

Supply n positive, finite samples per component and nonnegative half extents.
The caller guarantees sample validity and capacity. The library checks span
arithmetic, writable overlap, nulls, matrix and plane finiteness, step
parameters, weights and palette indices before writing. Matrices are row-major.
Transforms return xyz without perspective division. Skinning sums four
weighted transformed points without normalizing weights. Integration uses
v = (v + (a + gravity) dt) / (1 + drag dt), then p = p + v dt.
Fused operations can change rounding. The 1e-5 absolute tolerance applies
to the test data. Plane tests use separate multiplies and adds.

From the package directory, build without global ISA flags or fast math.

    cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zsimd.c -o test_zsimd
    cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -o zsimd

Run the app with or without --scalar. It averages processor microseconds per
65,536 items over 128 batches and compares checksums on a fixed binary-fraction
fixture. The stdout checksum is a regression signal with no cryptographic use.
