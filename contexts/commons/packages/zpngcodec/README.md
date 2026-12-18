# zpngcodec

Caller-owned 8-bit RGB and RGBA PNG codec in ISO C23. No heap allocation.

The reader checks the 8-byte signature, big-endian chunk framing, and reflected CRC-32 (polynomial `0xEDB88320`, init and xorout `0xFFFFFFFF`). IHDR must be first, IDAT payloads are concatenated, and IEND must be last. Ancillary chunks are skipped after their checksum is checked. Unknown critical chunks are rejected.

Scanlines are wrapped in an RFC 1950 header and an Adler-32 trailer. The inflater accepts stored, fixed Huffman, and dynamic Huffman blocks (RFC 1951). The encoder writes a stored block or a fixed Huffman block. Each scanline uses None, Sub, Up, Average, or Paeth, or the encoder picks the lowest absolute residual.

Dimensions are limited to 2048 on a side. Overlapping buffers, null buffers, a bad checksum, a bad filter byte, a short stream, and an oversized dimension are rejected.

```c
size_t n = 0;
zpng_encode(pixels, w, h, channels, ZPNG_FILT_OPT, ZPNG_FIXED, out, cap, &n);
zpng_decode(out, n, pixels, pix_cap, &info);
```
