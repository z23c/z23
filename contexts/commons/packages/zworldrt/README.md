# zworldrt

A caller-owned C23 simulation and presentation kernel. Link the four source
files with the math library. No allocation, threads or external dependencies.

## Storage and edits

Pass three times ceil(cap / 64) contiguous blocks to zwrt_init. The world,
blocks, immutable edits and output array must remain distinct. Treat world
fields as read-only after initialization. A handle belongs to one initialized
world lifetime. Obtain it from a snapshot or zwrt_handle_at and resolve it
through zwrt_get. Generation zero marks a free slot. Exhaustion fails closed.

Supply a batch in zwrt_frame and call zwrt_run, with zero elapsed nanoseconds
for an edit-only frame. Clear edit_count before advancing again. SPAWN uses
the entire entity, including a unit quaternion. MOVE replaces position only.
SET_ASSET_REV replaces the revision. DESTROY frees the slot. Operations see
earlier changes in the batch. Storage rotates among live, scratch and prior
snapshots. A failed operation leaves live and prior intact. Undo swaps back
to the pre-edit snapshot once, rewinding any intervening ticks and fractional
time. Generation numbers exposed to drivers remain reserved across failures
and undo. Re-extract after undo.

## Frame contract

Input and transaction phases precede zero or more physics and animation
pairs at 120 Hz. Each driver updates its entity before constant-velocity
integration in metres per second. Lights and portals skip integration.
Visibility, render extraction, audio mix and telemetry follow. The phase
observer supplies integration points for external audio and telemetry.
Use deterministic tick-local callbacks. They may change only the supplied
entity (excluding kind) and their own context. External effects cannot be
rolled back. Calls on a world are single-threaded and non-reentrant.

Use differences of integer nanosecond timestamps to avoid rounding drift.
Excess whole steps above max_substeps are discarded, preserving fractional
time. Equal simulated ticks with equal inputs give equal simulation checksums.
The checksum excludes display timing, scratch, undo and generation
high-water mark. It has no cryptographic or authentication role (HASH_PQ_ONLY).

## View and profile measurement

Supply output capacity for every live entity. The camera looks along +Z
with symmetric half-angle tangents. Near and far map to 1 and 0. Subtraction
precedes float conversion. Precision depends on relative distance. Sphere
tests retain intersecting bounds. The sorted light range and lights count
are available for lighting. Distance buckets are whole metres, saturated
at the largest unsigned 32-bit value. Flags are application metadata.

| Profile | ms | draws | MiB |
| --- | ---: | ---: | ---: |
| LOW_60FPS | 16.67 | 512 | 2048 |
| MID_60FPS | 16.67 | 2048 | 4096 |
| HIGH_120FPS | 8.33 | 4096 | 8192 |

The app measures worst CPU frame time over 120 frames with 10,000 instances.
Draws and memory are illustrative estimates using batches of 32 and 256 KiB
per asset. For device qualification pass actual frame, draw and residency
measurements to zwrt_qualifies.

## Local checks

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zworldrt.c -lm -o test_zworldrt
./test_zworldrt
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o bench
./bench
```
