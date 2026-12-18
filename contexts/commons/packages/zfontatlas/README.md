# zfontatlas

Caller-owned glyph fields, atlas packing, and text layout.

Coverage bitmaps become a signed distance sampled at pixel centers. The
transform is the separable linear-time exact Euclidean distance on the
integer grid. A spread radius quantizes each sample into a byte from 0 to
255, with the contour near the middle of that range. Inside coverage is
the high end of the range.

The skyline packer places rectangles in input order at the bottom-left
fit. Gutter padding keeps neighboring contents apart. Occupancy is the
content area divided by the atlas area.

The shaper decodes UTF-8, looks up kerning pairs by binary search, and
wraps lines on spaces and explicit line breaks. Alignment is left, center,
or right. Invalid sequences use the replacement code point. Callers own
every buffer. The library does not allocate.
