# zbcdec

Caller-owned decoder and reference encoder for 4×4 block textures.
The package allocates nothing. Every buffer belongs to the caller.

* **BC1** — 8 bytes. `c0 > c1` expands four opaque colors. `c0 <= c1`
  expands three colors and one transparent black texel. RGB565 channels
  use bit replication `(v << 3) | (v >> 2)` and `(v << 2) | (v >> 4)`.
* **BC3** — 16 bytes. A BC4 alpha tile followed by four-color BC1
  endpoints. The alpha tile replaces the color-block alpha.
* **BC4** — 8 bytes, one channel. `a0 > a1` interpolates eight levels.
  `a0 <= a1` interpolates six levels plus the endpoints 0 and 255.
* **BC5** — 16 bytes, two BC4 channels. The third component of each
  tangent-space normal is `sqrt(max(0, 1 - x*x - y*y))`.

`zbcdec_decode` accepts any positive width and height, including edges
that are not multiples of 4. A zero dimension, a product that does not
fit in `size_t`, a short source, a short destination, or an overlapping
source and destination fails closed and leaves the destination unchanged.

`zbcd_digest` is a deterministic 64-bit mix of caller bytes.
