# zglbpack

Caller-owned GLB 2.0 container validator, chunk walker, and accessor copier.

The walker checks the 12-byte header (magic 0x46546C67, version 2, total
length equal to the buffer, 4-byte chunk alignment), then reads chunks in
order. The JSON chunk is required and first. The BIN chunk is optional and,
when present, second. A later chunk of another type is skipped, or rejected
when the caller sets that flag. JSON alignment bytes are 0x20. BIN alignment
bytes are 0x00. The JSON root must be an object. When it declares
`buffers[0].byteLength`, the BIN chunk must contain that many payload bytes
followed by at most three zero bytes. Without that length, the parser
returns the entire BIN chunk, including any alignment bytes.

Accessor reads copy SCALAR, VEC2, VEC3, VEC4, and MAT4 elements of s8, u8,
s16, u16, u32, and f32. They reject a null buffer, a destination that
overlaps the source, an offset that is not a multiple of the component
width, a stride shorter than the element, a span that leaves the view, a
64-bit size wrap of byte_offset + stride * count, and a non-finite float
when that check is requested.

The packer writes one canonical container from caller JSON and optional BIN
bytes. Packing the same inputs twice yields the same bytes.
