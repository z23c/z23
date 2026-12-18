# zdenoise

A caller-owned C23 image reconstruction pipeline. Link the standard math
library. All arrays are tightly packed in row-major order with interleaved
RGB, XYZ normals and XY motion. Use finite linear colors, nonnegative depth
and variance, and nonzero normals. Prefer colors in [0,1] for sharpening.

## Temporal reconstruction

Supply equal-sized frames. Current motion is the offset **to the previous
frame** in pixels. Previous motion is optional. To start, supply valid
previous planes and zero history. Swap separate input and output buffers
between frames.

Each bilinear tap needs positive history, a depth difference no greater
than depth_rel_thresh times current depth and a normal cosine at least
normal_cos_thresh. Surviving weights are normalized. Off-image coordinates
or no survivors yield the current color and history one. Otherwise round
the interpolated history, increment and cap at positive max_history.
Clip history to the current 3×3 channel ranges and mean ± variance_gamma
standard deviations. The current sample weight is reciprocal history
bounded by 0 ≤ alpha_min ≤ alpha_max ≤ 1. Use nonnegative depth threshold
and gamma and cosine in [-1,1]. Output variance estimates local luminance
variance divided by history length, saturated at the largest finite float.

## Spatial filtering and scaling

Run one à-trous pass per call, alternating buffers at steps 1, 2, 4, 8 or
16. A separable [1,2,1] kernel uses exponential weights for absolute depth
difference, one minus normal cosine and noise-normalized luminance distance.
All sigmas must be positive. Spatial motion may be null.

Scaling maps pixel centers with border replication. Supply at least three
scratch floats per output pixel. Sharpness zero gives plain bilinear output.
At one, RCAS uses its full contrast-limited negative lobe. Each channel stays
within the center and four axial neighbors' extrema.

## Storage and failures

Provide one float per depth or variance, three per RGB or normal, two per
motion and one uint16_t per history pixel. Dimensions must be positive and
RGB byte lengths must fit ptrdiff_t. All supplied planes must have their
declared lengths and correct types and alignment. Read-only inputs may
share storage. Outputs and scratch must be disjoint from each other and
all inputs, including descriptors. Invalid legacy calls return false and clear
each non-null, addressable result when its size can be computed, even if
that overwrites aliased input. Scratch contents are unspecified on failure.

## Run

```sh
cc -std=c23 -Iinclude src/*.c tests/test_zdenoise.c -lm -o test_zdenoise
./test_zdenoise
cc -std=c23 -Iinclude src/*.c app/main.c -lm -o demo
./demo
```

The FNV-1a-64 digests cover native output bytes for comparisons on the
same platform. The demo reconstructs two frames and doubles each dimension.

## Temporal upscaling and variance-guided denoising

Use separate previous and next arrays at a fixed resolution. Pass null for
previous on the first frame, after a cut or after resizing. Both filters
require current motion. A depth change above 3% of current linear depth or
normal cosine below 0.9 invalidates history. Supply finite inputs and only
reuse state produced by a successful call. Discard outputs on failure.

For TAA, sample the scene at pixel centers plus the returned jitter in
input pixels. Use zero jitter for an unshifted frame. Motion excludes jitter.
The resolver maps target centers back to that grid, applies five bilinear
taps for cubic reconstruction and clips history in a 3×3 YCoCg variance
box. Each target pixel stores RGB, geometry and accumulated confidence.
Colors remain linear and may overshoot at high contrast.

For SVGF, supply a stable mesh ID per pixel. Start with phi_L = 4,
phi_N = 32 and phi_Z = 1. Larger L and Z allow more smoothing, larger N
preserves normal changes. The temporal state tracks up to 32 samples.
Four wavelet passes propagate variance at strides 1, 2, 4 and 8. Scratch
stores one RGB plane and two variance planes.

Metrics compare packed linear RGB at unit peak. SSIM averages a 7×7
replicated-border box at every pixel and channel with population statistics
and stabilizers 0.0001 and 0.0009. PSNR reports positive infinity at zero
RMSE. The tests compare against analytic images using all pixels.
