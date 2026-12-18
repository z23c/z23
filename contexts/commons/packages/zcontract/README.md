# zcontract

An Apache-2.0, dependency-free ISO C23 foundation for engine packages.
Include `zcontract/zcontract.h` and compile `src/*.c` with `-Iinclude`.
The example prints the provider's capability manifest.

## ABI and errors

ABI 1.1 serves 1.0 and 1.1 callers. It accepts requests for the same major and a minor no greater than
the provider's. Error values 0 through 10 have stable uppercase names.
Unknown values map to UNKNOWN. The returned strings have static lifetime.

## Object identity and lifetime

Store a live handle per slot. Start at generation 1 with a nonzero type tag.
Bits 0–31 hold the index (including zero), 32–55 the generation and 56–63
the tag. Invalid inputs pack to zero. Structural validity alone cannot
detect a stale copy. Check the index against your table, then compare the
entire handle with the live slot and verify its type before use.

On release call `zcontract_handle_advance` on the slot. Generation 0xffffff
is usable once. On its release the function clears the handle and returns
OVERFLOW. Permanently exclude that slot from reuse, even across table
rebuilds while old handles can survive. Synchronize concurrent access.

The only permitted steps are UNINITIALIZED → LOADING → READY → DEGRADED
→ RELEASING → DESTROYED. A rejected step preserves the current state.

## Memory

Initialize a view with a writable byte span of its actual length and
`used = 0`. Keep the view alive while using its allocator vtable. Keep
metadata and output spans separate from the backing bytes. Allocations
borrow uninitialized bytes. Size must be positive and alignment a power
of two. Alignment uses the actual address on targets with flat uintptr_t
byte addresses. Failed requests preserve the view and output.

Save a mark before a batch. Reset only to a still-live mark from the same
view. Reset discards later spans and marks without wiping the bytes.
The caller retains ownership of all memory throughout.

## Reproducibility

Feed canonical bytes to the FNV-1a-64 digest in a fixed field order.
Choose explicit byte order and length prefixes for variable data. Omit
addresses and structure padding. Finish reads the running value without
consuming it. This checksum provides no authentication.

The JSON description reports ABI, handle widths, ownership, allocator,
lifecycle and digest. Reserve `zcontract_description_size()` bytes including
the final NUL. A short destination receives no partial JSON.

## Coordinates and time

Use metres, radians and right-handed axes with +Y up and -Z forward.
East, north and up map to +X, -Z and +Y. Table and lane coordinates
use the same mapping with +X across and +Y along the surface.
The quaternion basis change keeps the scalar and rotates the vector
part by the same signed permutation. Mass and time steps must be
positive and finite. A unit quaternion has squared norm within 1e-12 of 1.

Subtract the camera origin in double precision before converting to
binary32. Reconstruct with the same double origin. Precision depends
on the offset. At origins of ±10⁷ m the tests cover offsets under 100 m
with less than 10⁻⁵ m error per component. Rebase for distant objects.
Non-finite and out-of-range coordinates leave the output untouched.

Initialize the clock with a positive nanosecond step and positive
substep limit. Advance once per frame and simulate the returned number
of steps. Excess whole steps are discarded. The remainder determines
render alpha in [0, 1). Tick overflow leaves the clock and output intact.

## Assets, schemas and migration

Supply a SHA3-256 digest of canonical content from the caller. The
32-byte identifier accepts exactly 64 hex digits of either case and
writes lowercase hex plus NUL. The zero identifier is detectable.
The legacy reproducibility checksum is separate from asset identity.

Wire headers occupy 16 bytes, little endian, in declaration order.
The schema ID and major version must be nonzero. Alignment must be
a nonzero power of two. Empty payloads are allowed. Decode validates
only the header. Check payload length separately before using it.

A migration requires an exact source header match. Provide disjoint
state and scratch buffers, each aligned for both schemas and large
enough for the larger payload. Keep metadata separate. The callback
receives a staged copy with zero-filled growth and may modify only
those staged bytes. Success copies the target payload and replaces
the header. Failure preserves all live bytes and the original header.
Serialize access during migration. External effects cannot be rolled back.

## Frame budgets

Record elapsed frame time independently of CPU and GPU durations.
All seven limits are inclusive, including zero. A summary covers
the latest 128 samples or fewer while filling. Each percentile uses
the one-based rank ceil(percent × count / 100) in ascending frame
times. Violation bits combine all overages in that window and expire
with their samples. An empty tracker returns NOT_FOUND.

## Local test

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zcontract.c -o test_zcontract
./test_zcontract
```
