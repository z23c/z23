# ztaa

Reconstruct a stable image from jittered frames. Each row runs left to right,
with increasing y down the image. Sample at the pixel center plus
`ztaa_jitter(frame)` starting at frame zero. Supply nonnegative linear RGB,
depth in [0, 1] and motion from the current center to the previous center
in input pixels, excluding jitter. Set `reversed_z` when larger depths are nearer.

Set `scale_half` to 2, 3 or 4 for native, 1.5× or 2× output. Both input
dimensions must be even for 1.5×. Each dimension is limited to 100 million.
Use `ztaa_count` for the pixel count of each of two disjoint history arrays.
Zero indicates invalid dimensions, scale or size overflow. Pass the smaller
array capacity as `history_count`. All counts are in pixels.

Start with a null previous frame and alternate the arrays after successful
calls. Reset on a camera cut or grid change. The input must be separate from
both arrays. Invalid values, overlapping spans and short buffers cause
`ztaa_resolve` to return false before writing any output.

The closest depth in a 3×3 window selects the motion vector. The center
retains its own depth and velocity for surface matching. Set `depth_limit`
in normalized depth and `velocity_limit` in input pixels per frame.
History uses five bilinear samples with cubic weights and a soft lower knee.
A luminance-weighted neighborhood bounds history in YCoCg within
`gamma` standard deviations. A bright center is limited to eight times
the local weighted mean plus one before blending. Try a gamma of 1.6 and
a history weight of 0.94. The demo reconstructs a diagonal at twice the input size.
