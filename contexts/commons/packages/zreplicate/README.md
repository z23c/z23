# zreplicate

Caller-owned ISO C23 replication. The snapshot API uses double precision and
ordered entity slots. The original per-entity record API remains available
with its own wire format. Both use only the standard C and math libraries.

## Snapshot rotation format

`zrep_pack_quat` normalizes a finite nonzero rotation and makes its largest
absolute component positive. Bits 30–31 select that component. Each of the
three 10-bit fields, in cyclic order after the omitted component, has a sign
bit and nine magnitude bits. Concatenate the magnitude chunks, low first,
to obtain a joint quantization index. **Independent scalar rounding would
exceed the angular tolerance.** The three reconstructed signed components
remain in the interval ±1/√2.

For largest magnitude w and remaining magnitudes v use u = v/(1+w).
The inverse is (w,v) = (1−|u|², 2u)/(1+|u|²). Each coordinate satisfies
|u|² + 2uᵢ ≤ 1, hence uᵢ ≤ √2−1. Partition the positive octant into
6³ blocks of side 0.07. For lower corner l truncate each axis to its
maximum possible extent with the other two coordinates fixed at their
lower bounds. Divide each edge into equal intervals of length at most
h = (1+|l|²)/1125. Enumerate each block's corners first, then its cell
centers, with the first axis varying fastest. The 212 nonempty blocks
use 130255649 of 2²⁷ ranks. Unused ranks fail decoding.

To see the error bound, scale a cell to the unit cube. Reflect the input
toward its nearest corner so each coordinate x lies in [0,½]. If Σx ≤ ¾,
Σx² ≤ 5/16 by concentrating the sum at (½,¼,0). Otherwise apply the
same bound to ½−x for the center. Scaling back gives distance ≤ h√5/4.
For original and quantized points u and s, inverse projection gives
quaternion chord length 2|u−s|/√((1+|u|²)(1+|s|²)). Both norms are at
least |l|. Swapping an overshooting magnitude with w preserves norm
and can only reduce distance to the ordered source. Thus the full rotation
error is at most 4 asin(√5/4500) < 0.001988 radians in exact arithmetic.

## Snapshot packets

Both endpoints agree on slot order (up to 65535), baseline contents,
and symmetric vector limits. Use 1–30 bits per axis. Maximum axis error is
limit/(2^bits−1). Out-of-range inputs fail. For an initial full packet set
base to null and base_tick to zero. For deltas retain the acknowledged
snapshot and use its tick. Tick ordering uses 32-bit half-range arithmetic.

The 16-byte little-endian header carries the format and bit widths, base
tick, current tick, slot count and record count. Each changed slot costs
16 index bits plus four mask bits, then only changed fields in position,
rotation, velocity, flags order. Zero pad to a byte and append the four-byte
`zrep_digest` CRC-32. This detects accidental corruption and provides no
authentication. Discard failed encodes. Keep packet storage disjoint from
state arrays and tick output. Decode checks the entire packet before writing.

## Prediction and scheduling

Initialize `zrep_history` with a finite state and unit rotation. Supply the
same deterministic fixed-step callback for prediction and replay. The
128 frames include the current state. Acknowledging a frame retires older
frames. Position, velocity and angular errors each use the supplied epsilon.
For remote playback buffer snapshots by timestamp and pass the bracketing
interval in seconds and normalized playback fraction to `zrep_interpolate`.
The caller chooses the jitter delay. Cubic position uses endpoint velocities,
rotation takes the shortest arc and flags change at the second endpoint.

Initialize each budget credit to zero. Reserve 20 bytes per snapshot and
charge each changed record its rounded-up byte cost. Positive priority,
speed and proximity increase credit each tick. Selection resets credit and
breaks ties by slot order. Set bytes to zero for unchanged slots. Apply
selected changes to a copy of the baseline and encode against that baseline.

## Per-entity compatibility API

## Quantization and bit streams

`zrep_quantize_f32` clamps a finite value to a shared range and rounds it to an
unsigned integer of 1 through 32 bits. `zrep_dequantize_f32` reverses the
mapping. `zrep_quantize_angle` wraps radians onto `[0, 2*pi)` before applying
the same quantization.

`struct zrep_bitbuf` selects input or output mode through its initializer.
Values are packed least-significant-bit first and may cross byte boundaries.
Every write checks capacity before changing the stream; every read checks the
remaining input and leaves the output value unchanged on failure.

Quaternions use the largest component's two-bit index plus three quantized
components. Encoding normalizes the input and makes the largest component
non-negative. Decoding reconstructs that component, so q and -q represent the
same rotation without another sign bit. Low bit widths and arbitrary wire
values still produce a unit quaternion.

## Snapshot and delta codec

`struct zrep_entity_state` contains an id, position, rotation, scale, velocity,
flags, animation, and health. `struct zrep_codec` fixes the range and bit width
of each floating-point field. A full state needs at most
`ZREP_MAX_STATE_BYTES`; any delta fits in `ZREP_MAX_DELTA_BYTES` with the same
codec limits.

A state record contains:

1. entity id as 32 bits and a 32-bit field mask;
2. position, rotation, scale, and velocity when their mask bits are set;
3. flags as 32 bits, animation as 16 bits, and health as 16 bits when set.

A delta prefixes two 64-bit values: authoritative tick and acknowledged
baseline tick. Each is encoded as low then high 32-bit word. Unused high bits
in the final byte are zero. Decoders report consumed bytes so another record
may follow, reject reserved mask bits and nonzero padding, and commit the
target only after the complete record validates. Every truncated prefix is
rejected.

`zrep_ring_init` binds `frames[frame_cap]` and
`states[frame_cap * states_per_frame]`. Pushes copy one authoritative snapshot,
require unique entity ids and strictly increasing ticks, and overwrite the
oldest frame after wrap. `zrep_encode_delta` emits only fields changed from the
acknowledged baseline. A missing baseline frame or entity produces a full-state
record; `UINT64_MAX` explicitly selects no baseline. Unchanged entities use 24
bytes. The decode target starts as the acknowledged state with the same id.

## Spatial interest

`zrep_interest_filter` rejects non-finite input and entities outside the
observer radius. Its score is `priority / (1 + distance_squared)`, with ties
broken by distance, entity id, and input index. This keeps nearby gameplay
updates ahead of low-priority distant traffic. Selection uses the actual
per-entity encoded byte counts. An oversized or distant update is skipped when
it cannot fit the remaining packet budget, allowing smaller nearby updates to
use that budget instead of being blocked behind it.

The result array is also the sorting workspace, so its capacity must cover all
in-radius entities. Sizing it for `item_count` is always sufficient. A zero
byte budget selects no entities.

## Qualification

The snapshot tests measure 1000 rotations, 39 moving slots out of 256,
all truncated prefixes, single-bit corruption in every byte, 12 ticks
of replay across tick wrap and ten interest packets under a 256-byte cap.


`tests/test_zreplicate.c` covers scalar and angle boundaries, 500 deterministic
quaternion cases, cross-byte reads and writes, full and partial state records,
all truncated packet prefixes, ring wrap and baseline eviction, dirty masks,
transactional failures, interest ordering, and a 1,000-entity benchmark.

Build the test and CLI with the package `include` directory on the include path,
link all `src/*.c` files, and link the system math library. Run the CLI as
`zreplicate selftest`; success prints `zreplicate selftest ok`.

## License

Apache-2.0. See `LICENSE`.
