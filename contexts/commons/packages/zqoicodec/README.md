# zqoicodec

Spec-exact lossless RGB and RGBA codec for the 14-byte `qoif` layout.
Caller-owned buffers only. No private storage.

## Layout

A file is a 14-byte big-endian header, chunk bytes, and an 8-byte end
marker (`00 00 00 00 00 00 00 01`). The header is the magic `qoif`, width,
height, channel count, and colorspace. Width and height are greater than
zero. Channel count is 3 (RGB) or 4 (RGBA). Colorspace is 0 (sRGB, alpha
linear) or 1 (all channels linear). Colorspace does not change chunk bytes.

Chunks, in tag order:

- `QOI_OP_RGB` `0xFE` plus r, g, b
- `QOI_OP_RGBA` `0xFF` plus r, g, b, a
- `QOI_OP_INDEX` tag `00` plus a 6-bit slot
- `QOI_OP_DIFF` tag `01` plus three 2-bit deltas in -2..1
- `QOI_OP_LUMA` tag `10` plus a 6-bit green delta in -32..31 and two 4-bit
  red/blue deltas relative to green in -8..7
- `QOI_OP_RUN` tag `11` plus a 6-bit repeat count in 1..62

The 8-bit tags are recognized before the 2-bit tag. The index slot is
`(r * 3 + g * 5 + b * 7 + a * 11) % 64`. A run longer than 62 is split.
The previous pixel starts at `(0, 0, 0, 255)`. Channel deltas wrap as
8-bit two's-complement values.

## Sizes

`zqoicodec_pixel_count`, `zqoicodec_raw_size`, and `zqoicodec_max_encoded`
return 0 when a dimension is 0, the channel count is unusable, or the
product does not fit in `size_t`. The encoded ceiling is the 22-byte
framing plus `channels + 1` bytes per pixel (the longest chunk).

## Decode

`zqoicodec_decode` accepts only a complete buffer: exact magic, a legal
header, no truncated opcode, an exact pixel count, and the end marker as
the final 8 bytes. Bytes after that marker are rejected. `out_channels`
0 keeps the file stride. 3 or 4 converts; an added alpha byte is 255.
`zqoicodec_validate` applies the same rules and writes no pixels.

Overlapping input and output ranges are rejected. On failure `*out_len`
is left unchanged and no pixel byte is stored.
