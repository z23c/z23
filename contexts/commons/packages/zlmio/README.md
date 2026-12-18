# zlmio

C23 HDR tile storage and deterministic debris placement. Compile src/*.c
with -Iinclude and link with -lm. Use disjoint caller-owned buffers.
All float inputs use binary32 with normal IEEE arithmetic.

## ZLM1

All integers are little endian. The 108-byte header begins with ZLM1,
u16 version 1 and u16 format (1 RGB9E5, 2 binary16, 3 binary32).
Seven u32 fields give atlas width and height, tile x and y, tile width
and height and positive sample count. A 32-byte world root, u64 payload
length and 32-byte SHA3-256 follow. Hash bytes [0,76) followed directly
by the payload. The checksum detects damage. Authenticate the world
root and content separately when provenance matters.

Pixels run left to right in consecutive rows without padding. RGB9E5
stores R in the low nine bits, then G, B and five exponent bits.
The other formats store R, G, B in order. Pass exactly three floats per
pixel to encode. Decode requires the exact wire length and leaves output
unchanged on failure. Both reject nonfinite and negative light. Encoding
also rejects values above the format maximum.

RGB9E5 uses four bytes versus twelve for RGB32 or sixteen for RGBA32.
For neutral RGB the suite checks relative error below 0.5% from 0.0000065 to 65000.
Each channel has absolute error at most half a step of 2^(exponent-24).
Across 0.001 to 1000 the relative error stays below 0.5% for channels
at least half the peak. Much dimmer channels can round to zero. Standalone
packing clamps to [0,65408] and maps NaN to zero. Binary16 rounds ties to
even with less than 0.1% error over this interval and overflows to infinity.
Binary32 preserves every accepted bit including signed zero.

## Scatter

Coordinates are metres with Y up. Place the impact inside the box or on
its wall. Its XZ projection attracts debris on the floor. Scales are full
box dimensions, rotations are XYZW yaw quaternions and spacing is the
minimum gap between circumscribed horizontal discs. After 256 consecutive
misses the generator returns the populated prefix. Hash each instance in
order as little-endian position, quaternion and scale floats followed by
u32 kind and weathering seed, without padding, using SHA3-256.
