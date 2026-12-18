# zimgqual

Caller-owned qualification of packed sRGB RGBA8 frames and linear HDR
RGB32F frames. The library allocates nothing: every pixel buffer, heatmap,
and report belongs to the caller.

`ziq_error_measure` reports RMSE, PSNR (positive infinity when RMSE is
zero), MAE, peak absolute error, and the symmetric relative error
`|a-b| / (|a|+|b|)` (zero when both samples are zero). A null region
covers the whole frame. A region is `(x, y, w, h)` in pixels.

`ziq_ssim_measure` slides a square window (default side 8, any positive
side that fits) and returns the mean structural similarity, the minimum
window score, and the mean luminance, contrast, and structure terms.
Stability constants are `C1 = (0.01 * L)^2` and `C2 = (0.03 * L)^2`, with
`L = 255` for RGBA8 and `L = 1` for RGB32F unless the caller sets
`dynamic_range`. Luminance is `0.2126 R + 0.7152 G + 0.0722 B`.

`ziq_heatmap` writes a packed RGB8 image the size of the frame. A zero
error is black, a small error is blue, a mid-scale error is yellow, and an
error at or above `amplification` is red. Pixels outside the region stay
black.

`ziq_qualify` measures both scores, optionally paints the heatmap, applies
the gate `(min_ssim, min_psnr_db, max_rmse, max_peak_err)`, and writes a
SHA3-256 digest of the metric record into `report.digest`. Identical
metric records produce identical digests. NaN, infinity, a zero dimension,
an out-of-range region, and overlapping caller buffers are rejected.

### Temporal stability

`ziq_temporal_eval` takes at least three frames with matching dimensions and
format. The optional region selects the same pixels in each frame. Exposure
uses the spatial mean of `log1p` of linear luminance in each frame.
`mean_luma` averages those frame means and `max_exposure_step` is the largest
absolute difference between adjacent means.

Flicker is the mean absolute second difference across the region's pixels
and their three linear RGB channels. RGBA8 is decoded from sRGB and alpha
is ignored. RGB32F uses the supplied linear units, including values above
one. A steady linear fade has zero second difference. `peak_flicker` is
the largest score, and `worst_flicker_frame` is the zero-based center of
the earliest triple that reaches it. Adjacent SSIM uses the same metric
and range as the single-pair function, with a window side of eight or
the shorter region side when smaller. The report records the lowest
adjacent score. Gate limits are inclusive. Exposure and flicker limits
must be finite and non-negative, and the SSIM floor must be in [-1, 1].

### Lighting continuity

`ziq_lighting_continuity` measures each supplied doorway crossing in its
travel order. Each seam is the absolute difference of the two frame mean
log-luminances. The report also gives mean absolute linear RGB error for
each crossing and the absolute difference between the two seam magnitudes
as hysteresis. Both seams must be at or below the finite, non-negative
`max_seam_delta` for the report to pass.

Both calls validate whole HDR frames for non-finite or negative samples.
A status error leaves the output bytes unchanged. Read-only inputs may share
storage, while the output must be disjoint from all inputs.

The new reports use FNV-1a-64 over canonical little-endian words. The
temporal digest hashes the temporal tag, frame count, and ordered frame
mean log-luminances, followed by the report metrics, worst frame index,
and failure mask. The continuity digest hashes the continuity tag, report
metrics, and pass flag. Floating metrics use a signed rounded count of
units of size 2^-30, scaled by a power of two for larger magnitudes.
