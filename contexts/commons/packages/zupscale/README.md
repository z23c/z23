# zupscale

ISO C23 temporal super-resolution for linear RGB images. The portable
implementation is a CPU reference with caller-owned storage. It accepts
independent horizontal and vertical upscale factors from 1× through 4× and
has no runtime device or graphics API dependency.

## Frame contract

1. Initialize `struct zup_config` with `zup_default_config`. Allocate two
   distinct histories using `zup_history_required_floats` and an RGB output
   with `3 * dst_w * dst_h` floats. The size helper returns zero on invalid
   dimensions or overflow. Set `reset_history` on the first frame.
2. Call `zup_jitter_sample` with the render width, output width and frame
   index. Render with those offsets in render texels and pass the same signed
   offsets to the resolve. A render sample at index `x` represents
   `x + 0.5 + jitter_x`, with the same convention on Y. The phase cycle is
   `clamp(ceil(8 * (dst_w / src_w)^2), 8, 64)`. Each phase count uses
   consecutive, unmodified Halton samples with a balanced starting index.
3. Pass tightly packed, row-major input spans to `zup_resolve`. RGB is
   interleaved, finite and in `[0, 65504]`. Depth is in `[0, 1]`. Motion is
   interleaved XY, measured in render texels from the current position to
   the previous position, with both frames' jitter removed. The optional
   reactive mask has one value in `[0, 1]` per render texel. One fully replaces
   the local history contribution. All span capacities count floats.
4. Present the output and swap the history descriptors after success.
   Keep the history contents opaque. Reset on a camera cut or on changes
   to resolution, projection depth mapping, or depth convention. A reset
   permits a null previous history. Supplied history buffers must be
   distinct, including during a reset. Writes and reported statistics
   are unchanged on error.

By default, lower depth is closer, `depth_threshold` is 0.015 in normalized
depth units, `variance_gamma` is 2.5, and `sharpness` is 0.25. Set
`reverse_z` for higher-is-closer depth. Current and reprojected depths should
be comparable in the supplied depth mapping. Tune the threshold for scene
depth precision and camera motion. A sharpness of zero disables the post-pass.

## Reconstruction

The current frame uses a separable Lanczos-2 gather at unjittered output
centers. Close samples supply confidence through the central lobe in output
texels. A wider footprint fills gaps. The gather excludes samples across a
depth discontinuity and computes 3×3 YCoCg moments for variance clipping.
Reversible luminance compression weights bright samples down during blending.

Reprojection uses closest-depth 3×3 motion dilation and retains the center's
motion when the selected foreground belongs to a different surface. History
is resampled with a normalized five-tap approximation to separable
Catmull–Rom. Depth-inconsistent taps use the valid nearest history sample.
A depth mismatch or off-screen reprojected center zeroes confidence. A ray
from the neighborhood mean clips the history to the variance box before
accumulation. The contrast-adaptive cross filter limits sharpening to local
color extrema and leaves the temporal feedback at its pre-sharpened value.

## Verification

Run `z23-capsule check zupscale --root=.` from the repository root. The demo
compares 16 jittered frames against a supersampled checkerboard and diagonal
edge reference. The bilinear baseline uses an unjittered render of the same
scene. The tests also check a moving foreground's wake and silhouette on
every frame after the first.

`zup_metrics` uses RGB sample RMSE and an explicit PSNR peak. A perfect match
reports infinite PSNR. The two ratios use destination pixels as the
denominator. `zup_frame_digest` hashes rounded UNORM16 RGB in little-endian
channel order with FNV-1a-64. HDR values above one saturate in the digest.
