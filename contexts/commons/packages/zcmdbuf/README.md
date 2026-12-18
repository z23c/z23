# zcmdbuf

Bounded GPU command-buffer stream encoder, draw sorting, redundant state
filtering, validation, savings telemetry, and deterministic digests.
The caller owns all storage. There is no allocator, global mutable state,
graphics API dependency, or platform dependency.

## Sort keys

A key uses all 64 bits: an 8-bit pass layer, one transparency bit, two
16-bit pipeline/material identifiers, and a 23-bit quantized depth.
`zcmdbuf_depth_quantize` maps a finite unit distance to that depth field.

Opaque keys order pass, pipeline, material, then increasing depth.
Translucent keys order pass, increasing inverted depth, pipeline, then
material. Thus unsigned key order is front-to-back within each opaque
pipeline/material group and strictly back-to-front within each translucent
pass. Opaque draws precede translucent draws at the same pass layer.
`zcmdbuf_key_encode` and `zcmdbuf_key_decode` preserve every field.

`zcmdbuf_sort_draws` is a stable eight-pass byte radix sort. Each record
carries a caller-defined `draw_id`, and equal keys keep input order. Scratch
storage must hold the same record count and must not overlap the input.

## Stream format

Every packet is 32 bytes: opcode at byte 0, three zero bytes, then seven
little-endian 32-bit words. Unused words are zero. This fixed size lets the
encoder reject a full output buffer without changing any byte in it.

| Opcode | Words |
| --- | --- |
| BEGIN_PASS | pass id |
| BIND_PIPELINE | pipeline id |
| BIND_DESC_SET | set index 0..3, descriptor id |
| BIND_VB | buffer size, byte offset, stride |
| BIND_IB | buffer size, byte offset, index width 2 or 4 |
| SET_SCISSOR | x, y, width, height |
| DRAW_INDEXED | index count, first index, instance count |
| DRAW_INDIRECT | buffer size, byte offset, draw count, stride |
| DISPATCH | x, y, z group counts |
| BARRIER | three caller-defined words |
| END_PASS | no words |
| DRAW_INDEXED_INDIRECT | buffer size, byte offset, draw count, stride |

DRAW_INDIRECT uses 16-byte records and a stride of at least 16 bytes.
DRAW_INDEXED_INDIRECT uses 20-byte records and a stride of at least 20 bytes,
with zero selecting a packed 20-byte stride. Both indirect commands check
the complete record span. DRAW_INDEXED_INDIRECT also requires a bound index
buffer. DRAW_INDEXED checks the referenced index range directly. Binding
offsets, scissor addition, and range arithmetic reject invalid bounds and
overflow.

`zcmdbuf_encoder_emit` filters a repeated pipeline bind, a repeated
descriptor bind in the same set, and an identical scissor. BEGIN_PASS and
END_PASS clear all tracked bindings and scissor state, so the next pass must
establish them again. Encoder errors are sticky; initialize again to reuse an
encoder after an error. `zcmdbuf_encoder_finish` reports an unclosed pass.

`zcmdbuf_validate` independently walks caller bytes. It rejects bad opcodes,
nonzero padding, wrong state order, nested or unclosed passes, draws outside a
pass, dispatch inside a pass, missing pipeline or index bindings, bad buffer
ranges, arithmetic overflow, and trailing partial packets. An optional report
identifies the packet index, byte offset, and opcode.

`zcmdbuf_stats` counts accepted requests, emitted packets, each kind of
elision, and bytes saved. `zcmdbuf_digest` computes 64-bit FNV-1a over the
exact stream bytes; it is a change detector, not an authentication primitive.

## Build and test

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/encode.c src/packet.c src/zcmdbuf.c tests/test_zcmdbuf.c \
  -o zcmdbuf-test
./zcmdbuf-test
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/encode.c src/packet.c src/zcmdbuf.c app/main.c -o zcmdbuf-demo
./zcmdbuf-demo
```

## License

Apache-2.0. See `LICENSE`.
