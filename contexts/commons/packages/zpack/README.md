# zpack

A standalone Apache-2.0 C23 codec for versioned records. All storage belongs
to the caller. See `app/main.c` for a reader that understands one field.

## Wire format

A message is a sequence of fields in caller order. A tag is a little-endian
16-bit ID followed by a one-byte type. All IDs are usable. The schema decides
ordering, repetition and required fields. For identical serialized bytes,
emit the same sequence and floating-point bit patterns.

| Type | Value |
| --- | --- |
| 1 U64 | Minimal unsigned LEB128, at most ten bytes |
| 2 I64 | Zigzag then U64 (0, -1, 1 map to 0, 1, 2) |
| 3 F64 | Eight little-endian IEEE-754 binary64 bytes |
| 4 BYTES | U64 byte count and that many bytes |
| 5 STR | Same as BYTES, no implicit terminator or text validation |
| 6 NESTED | U64 byte count and a complete message |

The root has depth zero. At most 16 nested levels are allowed. Strict mode
rejects NaNs throughout a message, including skipped fields. Signed zero and
infinities are preserved. The host must use binary64 with the same byte order
as its 64-bit integers.

A frame starts with bytes 5a 50, a 16-bit schema version, a 32-bit payload
byte count and a 64-bit FNV-1a digest, all integers little-endian. Hash
bytes 0 through 7 followed by the exact payload starting at offset 16.
FNV detects accidental corruption and provides no authentication. Opening
requires exactly one frame and validates the entire payload before returning
its version and a borrowed decoder. The application decides version policy.

## Usage

Initialize a zeroed encoder with `.data`, `.cap` and optional `.strict`.
Append fields, passing a child encoder's data and length for nested messages.
Seal into a buffer with 16 bytes of extra room. In-place sealing is supported
and replaces the raw message. For unframed input set a zeroed decoder's
`.data`, `.len` and `.strict`. Keep input alive and unchanged for all views.

While `d.len` is nonzero, peek at the tag, then call `zpack_dec_next` or
`zpack_dec_skip`. Unknown IDs with known wire types can be skipped. Unknown
types fail because their extent is undefined. Read the union member matching
the type, using `value.bytes` for both strings and bytes. Failed operations
return false without advancing the encoder or decoder.

```sh
cc -std=c23 -Iinclude src/zpack.c tests/test_zpack.c -o test_zpack
./test_zpack
```
