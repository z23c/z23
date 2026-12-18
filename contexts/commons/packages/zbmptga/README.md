# zbmptga

Caller-owned BMP and TGA true-color codec. No library buffer is retained.

BMP reads and writes a 14-byte file header plus a 40-byte info header.
24-bit rows are BGR with a stride rounded up to a multiple of 4.
32-bit rows are BGRA. A positive height is bottom-up. A negative height
is top-down. The height bit pattern 0x80000000 is rejected. Uncompressed
data, a plane count of 1, and dimensions whose byte count fits in 32 bits
are required. A short offset or a short row is rejected.

TGA reads and writes an 18-byte header and skips the id field. Image type
2 is raw true color. Image type 10 is run-length true color. Samples are
24-bit BGR or 32-bit BGRA. Descriptor bit 5 selects a top origin. A packet
whose count passes the pixel total, or a stream that ends inside a packet,
is rejected.

Canonical pixels are packed RGB or RGBA with the top row first. Encode and
decode exchange BGR and RGB. A null pointer is rejected. An overlapping
span is rejected before that span is copied.

## License

Apache-2.0. See LICENSE.
