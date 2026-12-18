# zimage

Zero-dependency lossless image codecs and pixel checks for C23.

- QOI encode and decode for RGB8 and RGBA8, with a 64-slot running index,
  run, index, difference, luma, and full-channel chunks, plus the 8-byte end
  marker. Dimensions that overflow, truncated streams, a bad magic, and a
  damaged end marker fail closed.
- TGA type 2 (uncompressed) and type 10 (RLE) at 24 and 32 bits, top-down
  and bottom-up, stored BGR/BGRA and returned as RGBA8.
- BMP 24-bit and 32-bit with a 14-byte file header, a 40-byte info header,
  and 4-byte row padding.
- Straight and premultiplied alpha, RGBA8 and linear float sRGB, mean
  squared error, PSNR, and an FNV-1a image digest.

Every buffer is caller-owned. The library does not allocate.

## License

Apache-2.0. See LICENSE.
