# zbcdecode

Caller-owned BC1, BC3, BC4, and BC5 block texture codec.
Every buffer belongs to the caller. The package does not request heap memory.

BC1 is an 8-byte 4x4 tile. Endpoints are RGB565. A 5-bit channel expands
with `(v << 3) | (v >> 2)` and the 6-bit channel expands with
`(v << 2) | (v >> 4)`. When the first endpoint is greater than the second,
four opaque colors are produced. Otherwise three colors and one
transparent black sample are produced.

BC3 is a 16-byte tile: an 8-byte alpha block followed by an 8-byte color
block. The color block always uses the four-color expansion. Alpha uses
eight levels when the first endpoint is greater, and six levels plus the
constants 0 and 255 otherwise.

BC4 is an 8-byte single-channel tile, in UNORM or SNORM. The SNORM
endpoint byte 0x80 is clamped to -127 before interpolation. Its low mode
ends at -127 and 127. Integer division truncates toward zero.

BC5 is two BC4 UNORM channels. Each sample is mapped with
`n = c / 255 * 2 - 1`. The third component is
`sqrt(max(0, 1 - nx * nx - ny * ny))`.

BC1 and BC4 encoders fit a 4x4 bounding box and choose the nearest
palette index. Image entry points accept any positive width and height.
Edges that are not multiples of 4 are clipped to the image. A zero
dimension, a product that does not fit in `size_t`, a short buffer, or
an overlapping source and destination fails and leaves the destination
unchanged.

`zbcdecode_digest` is a deterministic 64-bit mix of caller bytes.
