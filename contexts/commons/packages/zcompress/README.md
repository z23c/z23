# zcompress

Fast lossless block compression and checksummed framing in freestanding
ISO C23. The codecs allocate nothing: the caller owns every buffer, and
the LZ77 hash table is either caller-owned or a 4096-entry stack table.

## Block codecs

LZ77 (`zcomp_lz_compress` / `zcomp_lz_decompress`) emits literal runs and
match offset/length pairs. Matches are 4..131 bytes and may overlap
(`offset < length`), so a run of identical bytes is a one-byte copy.
The window is 65535 bytes. A 4096-slot chain records the latest position
of each 4-byte hash.

RLE (`zcomp_rle_compress` / `zcomp_rle_decompress`) emits raw runs and
byte repeats. Both decoders refuse truncated, oversize, or out-of-window
commands and never read or write past the caller spans.

## Frame

`zcomp_frame_encode` / `zcomp_frame_decode` wrap one block in a 20-byte
little-endian header:

| offset | width | field |
| --- | --- | --- |
| 0 | u16 | magic `0x315A` |
| 2 | u16 | flags (`1` store, `2` RLE, `0` LZ77) |
| 4 | u32 | raw size |
| 8 | u32 | compressed payload size |
| 12 | u64 | FNV-1a-64 of the raw bytes |

A block of at most 16,384 bytes is tried with both LZ77 and RLE. The
smaller payload is held in a 16,384-byte scratch buffer, then copied
into the frame. A larger block tries LZ77 only and does not compare
RLE. When the chosen codec is not strictly smaller than the raw
payload, the frame stores the bytes uncompressed. Decode checks the
magic, flag bits, exact payload length, and checksum.

## Asset codecs

`zcompress.h` also declares three caller-owned codecs. None of them allocate.

The container parser reads the 80-byte little-endian KTX 2.0 prologue (the
12-byte identifier, nine `u32` image fields, `u32` DFD and KVD ranges, and a
`u64` supercompression global data range) and the level index that follows.
A truncated buffer, a bad identifier, or a level or descriptor range that
overflows the input is rejected.

Index streams use a high-water-mark predictor. Each residual is ZigZag
encoded and stored as a LEB128 varint. Decode is bit-identical, and a
truncated or overflowing varint is rejected.

Mipmaps halve a 2D image down to 1x1. `uint8` texels are sRGB: they are
decoded to linear light, area-weighted, and encoded again, so a
black/white checker stays at code 188, the encoding of linear 0.5, instead
of the byte average 127.
Float texels are averaged in linear light. Alpha stays linear. Each output
texel weights the source texels by the exact area it covers, so odd sizes
keep the average radiance too.

## Build

```
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  src/*.c tests/test_zcompress.c -lm -o test_zcompress
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  src/zcompress.c app/main.c -o zcompress
```

Apache-2.0 licensed.
