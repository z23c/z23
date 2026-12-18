# zatlas

Pack nonempty charts with unique 32-bit IDs into fixed power-of-two pages.
The library uses caller storage and has no dependencies beyond ISO C23.
It handles geometry only. Pixel formats and gutter dilation belong to the caller.

Pass one output slot per chart and a separate array of free rectangles to
`zatl_pack`. Start with eight scratch entries per chart and retry with more
on `ZATL_SCRATCH_FULL`. This is a sizing suggestion, not a bound. All buffers
must be disjoint. On failure, discard output and scratch. Statistics are
written only on success. The maximum total page area must fit in 64 bits.

Charts are returned in descending order of longest side, area and ID. Each
page scans that order, deferring misses to the next page. MaxRects minimizes
short then long leftover side, then y, x and rotation flag. Each chart owns
a gutter on **each** edge, including at page boundaries. A two-pixel gutter
therefore leaves at least four pixels between chart interiors.

Occupancy divides interior area by all pixels on used pages. Waste includes
both gutters and unused pixels. Free area excludes gutters. Overlapping
MaxRects free boxes must never be summed. The placement checksum folds each
32-bit field in declaration order, low byte first, with 64-bit FNV-1a.
It is for reproducibility only. HASH_PQ_ONLY remains the cryptographic policy.

Coordinates increase right and down. With clockwise rotation replace
(u,v) by (1-v,u) before componentwise scaling and translation. For each
placed axis the scale is (length - 2d) / page size and the bias is
(origin + d) / page size. Set d to 0 for edges or 0.5 for texel centers.
A one-texel inset span collapses and is rejected. Use the placement's
page index to select the texture separately. See app/main.c for usage.
