# zmeshpack

Caller-owned codec for mesh positions, unit normals, and triangle indices.

Positions are normalized to an axis-aligned box and stored as 16-bit
codes on each axis. The longest side is the extent. A reconstructed
point stays within half a code of the source, so the Euclidean error is
at most extent/65534.

Unit normals use a 16-bit octahedral square. The hemisphere where z is
less than or equal to zero folds into that square, including the
equator. Decoding restores a vector whose length differs from 1 by less
than one part in a million. Angular error on the sphere, at the poles
and on the equator, stays under 0.05 degrees.

Triangle indices are residuals from a rising high-water mark. Each
residual is mapped so that small signed values become small unsigned
values, then stored as 7-bit groups with a continuation bit. Decoding
is bounded by the buffer. A short buffer, a non-canonical group, a
residual that does not fit, or an index outside the vertex span is
rejected. Trailing bytes are rejected too.

The caller owns every array. The codec does not request memory of its
own. Overlapping input and output ranges are refused.
