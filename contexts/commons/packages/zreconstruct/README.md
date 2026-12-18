# zreconstruct

Allocation-free C23 temporal reconstruction and spatial denoising. Compile
src/zreconstruct.c with -Iinclude and link the standard math library (-lm).
The demo in app/main.c prints a deterministic FNV-1a-64 fingerprint. Compile
tests/test_zreconstruct.c in its place for the acceptance measurements.

Use finite linear RGB, comparable linear depths in the same units across
frames, and tightly packed arrays of width × height elements. Each pointer
must cover its declared extent. Supply a separate writable output span.
Failures return false and clear all pixels in a valid output span, including
spare capacity. Null or unrepresentable output spans cannot be cleared.

- Add the base-2 and base-3 jitter to sample positions. Include any jitter
  difference in the current-to-previous motion vectors.
- Seed history with the first frame. Ping-pong color buffers, retaining the
  previous raw depth. Sampling uses integer pixel centers and bilinear color
  and depth. Outside the frame or above the nonnegative depth tolerance,
  copy current RGB. Otherwise intersect each channel's local 3×3 range with
  mean ± two population standard deviations. Alpha in [0,1] is the current
  frame weight. Use 1 for a camera cut that leaves depth unchanged.
- For each à-trous pass, use unit normals (squared length within 0.001 of
  unity). The separable B3 spline taps [1,4,6,4,1] are multiplied by Gaussian
  weights on Rec.709 luminance difference, 1 minus the normal dot product,
  and depth difference. Each sigma is positive in its respective units.
  Repeat with strides 1, 2 and 4, swapping buffers between passes.
  Neighborhoods replicate border pixels. All passes take constant scratch
  space and linear time in the number of pixels.
