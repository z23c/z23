# zvisualregress

Compare rendered screenshots and detect abrupt changes in camera or gameplay
sequences. The caller supplies packed, row-major RGBA8 frames and the storage
for reports and optional heatmaps.

## Frame comparison

`zvr_compare_frame` averages squared channel differences over the included
pixels and all four channels. PSNR uses a channel peak of 255 and reports
positive infinity when MSE is zero. SSIM uses 8×8 nonoverlapping blocks of
encoded RGB luma. Partial edge blocks and masked blocks are weighted by the
number of included pixels. SSIM ranges from −1 to 1. Mean and maximum Delta E
use CIE76 distance in CIELAB with a D65 white point. RGB bytes are interpreted
as standard nonlinear RGB, and alpha contributes only to the channel metrics.

The optional mask uses one byte per pixel. A value of 0 includes the pixel and
a value of 1 ignores it throughout the comparison. A fully masked frame
reports zero error and SSIM of 1. The optional RGBA8 heatmap shows changed,
included pixels in opaque colors from blue at small channel differences to
red at the maximum. Other pixels are transparent black.

A pixel fails when any channel difference exceeds `per_pixel_tol`. The frame
passes when PSNR and SSIM meet their minima and the failed pixel fraction and
maximum channel difference meet their maxima. All four limits are inclusive.

## Sequence analysis

`zvr_analyze_sequence` takes three or more consecutive frames of the same
dimensions. It computes the mean absolute error (MAE) across all RGBA channels
for each adjacent frame pair and reports the mean and maximum of those MAEs.
`peak_flicker_index` is the largest mean absolute second difference, in channel
units from 0 to 510. `worst_frame_index` is the zero-based center of the earliest
three-frame window reaching that value. The sequence is stable when both the
maximum adjacent jump and the peak flicker are at or below their limits.

## Input rules

Provide byte capacities for the frame, mask, and heatmap buffers. Use a null
pointer and zero capacity to omit the mask or heatmap. Thresholds must be
finite. PSNR minima are nonnegative, SSIM minima range from −1 to 1, and failed
fraction limits range from 0 to 1. Pixel tolerances, channel difference limits,
and adjacent-jump limits range from 0 to 255. Flicker limits range from 0 to 510.

Output storage must be disjoint from other outputs, input buffers, and
descriptor and threshold objects. Overlap checks cover the complete advertised
byte capacities. Invalid inputs return an error before writing any output.
The example program compares a two-pixel lighting change and checks its effect
on a three-frame sequence.
