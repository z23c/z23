# zanimpack

Quantized skeletal animation clip compressor and streaming decoder.

Unit quaternions are packed into 48 bits. Two bits name the largest
component. The other three are 15-bit signed values on the closed range
[-1/sqrt(2), +1/sqrt(2)]. The dropped component is sign-flipped so it is
non-negative, then rebuilt with a square root. The reconstructed rotation
stays within 0.01 degrees of the source and has unit length.

Translation and scale tracks store each component in 16 bits against a
double-precision axis-aligned box, so a large offset does not swallow the
span. A track whose component variance is below the caller epsilon is
stored as one key.

Evaluation reads packed keys in place. Translation and scale use linear
interpolation. Rotation uses spherical linear interpolation.

The byte stream is little-endian and bounded. A leading `ZAN1` mark is
followed by a version byte, a zero flag byte, the track count, and the
duration. Each track stores a bone id, a channel, flags, a key count, an
optional box, and fixed-size keys. Truncated, corrupt, and aliased
buffers are rejected. Storage stays with the caller.
