# zexr

Caller-owned IEEE-754 binary16 codec and uncompressed scanline HDR container.

Conversion between binary16 and binary32 uses round to nearest even. Normals, subnormals, signed zero, overflow to signed infinity, and quiet NaN are handled with integer arithmetic.

The container is a single-part scanline file:

- magic `0x01312f76`, version `2`
- `channels` chlist in alphabetical order `B`, `G`, `R`, and `A` when a fourth channel is present
- each channel uses pixel type HALF (`1`) or FLOAT (`2`), with one sample along x and y
- `compression` value `0`
- `dataWindow` and `displayWindow` as inclusive `box2i` boxes
- `lineOrder` value `0` (increasing y)
- `pixelAspectRatio`, `screenWindowCenter`, and `screenWindowWidth`
- a trailing zero byte ends the attribute list

An offset table follows the header. Each scanline chunk stores its y coordinate, byte size, and planar samples in channel-list order. Memory pixels are interleaved R, G, B, and A when a fourth channel is present. The caller supplies every buffer.

License: Apache-2.0.
