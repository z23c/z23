# zsurfel

A C23 reference for one diffuse bounce from moving lights and geometry.
All storage belongs to the caller. The flat surfel array and bucket heads
use 32-bit indices, with UINT32_MAX marking the end of each chain. A GPU
port can copy these buffers separately and dispatch one thread per receiver.
The host descriptor contains pointers. Match struct offsets and strides
explicitly when binding buffers. This package runs on the CPU.

## Frame loop

1. Call `zsr_init` once with disjoint, writable arrays of the declared lengths.
   Keep the descriptor and buffers alive and treat their fields as read-only.
2. Pass visible hits to `zsr_place`. The stored radius is the base radius
   times (1 + view distance / cell size), capped at half a cell. Reuse a
   disk above the coverage threshold or when a nearly aligned disk would
   overlap (normal dot product above 0.95). Reuse refreshes the timestamp
   only. The least recently placed disk is evicted when storage fills.
   Slot IDs remain valid only until eviction or invalidation.
3. Refresh incident light with `zsr_set_direct` for each active slot.
   Remove changed geometry with `zsr_invalidate_aabb` before replacing it.
   Bounds include both endpoints and select disk centers. Gather again
   to update receivers outside the box.
4. Call `zsr_gather` once per frame. A visibility callback returns true
   for a blocked segment. Use a disjoint context and keep the grid unchanged
   during callbacks. A null callback gives unoccluded lighting.
5. Call `zsr_query` at shading hits. Missing support returns black.
   Query and coverage outputs must be outside the grid and its buffers.

## Lighting and interpolation

Each source contributes linear direct RGB times diffuse albedo times
cos(receiver) cos(source) r² / (d² + r²). The input uses the diffuse
convention with the pi factors canceled. The axial disk result is exact.
For oblique disks the expression approximates the projected solid angle.
Back faces and distances at or below 1e-12 contribute zero. Gather reads
only direct light, so a second gather never adds another bounce.

History uses an exponential mean and variance per channel. A residual
beyond three standard deviations, with a 5% relative noise floor added
in quadrature, resets the RGB history together. A channel going dark
also clears history immediately. Alpha lies in (0, 1].

The irregular grid uses normalized weights from squared positive normal
alignment times max(0, 1 - d² / (4r²))². Coverage is the largest weight.
Each lookup visits at most 27 distinct buckets. Placement scans slots
to find space on a miss. Gather is quadratic in capacity in the dense
case. There is no allocation, ray tracer, or offline baking step.

## Limits and verification

Use finite coordinates within ±1e6, normals of squared length 1 within
1e-10, base radii in [1e-9, 1e6], cell sizes in [0.001, 1e6], view distances
in [0, 1e9], albedo in [0, 1], direct light in [0, 1e12] and coverage
thresholds in (0, 1]. Reinitialize before the placement clock wraps.
Invalid calls fail without changing storage.

The replay digest folds binary64 fields and indices in slot order,
excluding pointers and padding. Use identical floating-point settings
and input order for replay. This checksum carries no security authority.
HASH_PQ_ONLY. Licensed under Apache-2.0.

Compile all `src/*.c` with `-std=c23 -Iinclude` and either
`tests/test_zsurfel.c` for qualification or `app/main.c` for the divider demo.
