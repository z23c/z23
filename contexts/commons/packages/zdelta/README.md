# zdelta

A standalone ISO C23 binary diff and patch library. Include
`zdelta/zdelta.h` and compile `src/zdelta.c`. All storage belongs to the caller.

## Encoding

Call `zdelta_measure` for the exact capacity, then `zdelta_compute` to write
the patch. Both scan the target at matching base offsets. Each maximal
unchanged run becomes one COPY. Each maximal changed run becomes one LIT,
including any adjacent growth beyond the base. Shrinking ends the scan early.
An empty target costs 36 bytes. An unchanged nonempty target costs 45 bytes.
Alternating edits can make the patch larger than the target.

The 36-byte header contains ASCII ZDLT, version 1 and flags 0 (16 bits each),
base and target lengths (32 bits each), base and target FNV-1a digests
(64 bits each), and a 32-bit operation count. Integers are little-endian.
Tag byte 1 precedes a 32-bit base offset and 32-bit length. Tag byte 2
precedes a 32-bit length and that many literal bytes. Lengths are positive.

## Applying and composing

`zdelta_validate` checks framing, bounds and output size, accepting any in-range
COPY offset. `zdelta_apply` also checks the base length and digest before
writing. A target digest mismatch clears the target-length prefix of the
output. Other rejected inputs leave the output untouched. FNV-1a detects
accidental corruption and provides no authentication.

For `zdelta_compose`, supply scratch for the sum of the two target lengths.
The first patch produces the intermediate bytes and the second produces
the final bytes beside them. Encoding the final bytes against the original
base yields the same patch as a direct diff. Scratch may change on error.

Pass valid byte spans with 32-bit lengths and capacities. Empty spans can
use null pointers. Supply distinct writable length variables. Writable
spans, including unused capacity, cannot overlap each other or any input.
Overlap checks assume a flat byte address space with ordered uintptr_t values.
Size results are written on success. Unrepresentable patch sizes are rejected.

Run `make pkg-verify PKG=zdelta` from the repository root. The demo transforms
`abc` into `aXc!` with a 66-byte patch whose FNV-1a-64 is `6eb3640affd39a78`.
