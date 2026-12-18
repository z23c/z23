# zautoexpose

Log-luminance histogram auto-exposure, temporal eye adaptation, and physical
lens-flare ghosts. Storage is caller-owned. A rejected call leaves every
output byte unchanged.

Rec.709 luminance is `0.2126 R + 0.7152 G + 0.0722 B`. Each pixel is weighted
by `0.5 + 0.5 * exp(-2 r^2)`, with `r` measured from the image center in
normalized coordinates. Sixty-four log2 bins hold the weighted counts. The
reported luminance is the percentile-trimmed weighted geometric mean, and the
target exposure value is `log2(avg_lum / key_value)` clamped to the configured
range. Doubling every linear sample raises that exposure value by one stop.

Adaptation is exponential. Brightening follows `adapt_up_rate` and darkening
follows `adapt_down_rate`. A camera cut copies the target exposure immediately.
The linear multiplier is `exp2(-adapted_ev + ev_compensation)`.

Highlights above `flare_threshold` deposit `ghost_count` samples along the
reflection through the image center. Red and blue are dispersed by a small
radial offset, and a short halo ring is added around the highlight. Both are
scaled by `flare_intensity` and by the exposure multiplier into a destination
that does not overlap the source. Samples at or below the threshold add no
flare.

`zae_image_digest` is FNV-1a-64 over little-endian int32 units of 1/4096.
Positive and negative zero quantize to the same word.

From the checkout root:

```
./build/bin/z23-capsule check zautoexpose --root=.
```
