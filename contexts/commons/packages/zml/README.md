# zml

Standalone ISO C23 reference kernels for single-head local inference.
The library uses caller-owned storage and the C math library. It assumes
IEEE binary32 floats and binary64 doubles. Build from this directory.

```sh
cc -std=c23 -O2 -Iinclude src/zml.c tests/test_zml.c -lm -o test_zml
./test_zml
cc -std=c23 -O2 -Iinclude src/zml.c app/main.c -lm -o zml
./zml
```

The demo packs a quantized key matrix, checks its manifest, then compares
four incremental decoding steps with causal batch attention. The scale is
held separately by the caller. The test digest includes native floating
point representations, so compare compilers on the same host.

## Buffer contract

Pass disjoint buffers with the declared element counts. Checked operations
return false for invalid inputs and clear valid result spans. A missing or
unrepresentable span has no writable result. Scratch is temporary. A failed
append preserves the cache and its length. Initialize a cache with two
capacity × width arrays and used set to zero. Each query sees all appended
rows. Batch row i sees rows 0 through i. Both paths divide dot products by
the square root of the width before max-shifted softmax.

LayerNorm and RMSNorm omit affine parameters and add epsilon inside the
square root. Zero divisors fail. RoPE rotates adjacent pairs with base 10000.
GELU uses the tanh approximation. Half conversion rounds to nearest, ties
to even, preserving signed zero, infinities and representable NaN payloads.
INT8 uses codes from −127 to 127, nearest rounding with ties away from
zero, and peak magnitude divided by 127 per tensor or per 32 elements.
The final block may be short. All-zero blocks have zero scale and codes.
Error metrics cover all reconstructed float elements.

## Model format v1

All integers are unsigned little-endian. The prefix contains the four bytes
`5a 4d 4c 00`, then three 32-bit fields for version 1, count (1–64) and
header length (16 + 72 × count). Each 72-byte record contains

- 32 bytes for a unique, nonempty printable ASCII name without spaces,
  NUL-terminated and zero-padded
- 32-bit dtype (1 binary32, 2 binary16, 3 signed INT8), rank (1–4) and
  four dimensions with positive active entries and zero unused entries
- 64-bit offset from the end of the header and 64-bit byte length

Pass the actual size of the entire model to both functions. Encoding
preserves payload bytes on success and clears the whole span on failure.
Tensor ranges must fit the payload, match their shape and type exactly,
and be disjoint. Gaps are allowed. Parsing reads only metadata. Payloads
are inert bytes and may be unaligned. Copy or decode them into typed buffers
before use. The format provides no integrity checksum or authentication.

Apache-2.0. See LICENSE.
