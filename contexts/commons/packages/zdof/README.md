# zdof

Thin-lens circle of confusion and bokeh depth of field. The caller owns every
buffer. The package does not request heap memory.

`focal_length_mm`, `aperture_fstop`, and `sensor_height_mm` describe the lens.
`focus_distance_m` is the focused subject distance and must sit strictly beyond
the focal length. `max_coc_px` clamps the signed circle of confusion. `blades`
is 0 for a circular aperture or 5..9 for a regular polygon.

For focal length `f`, f-stop `N`, focus distance `S1`, and subject distance
`S2`, all in millimetres:

```
d_mm = (f * f) / (N * (S1 - f)) * (S2 - S1) / S2
coc_px = d_mm * image_height / sensor_height_mm
```

The sign is negative in front of the focus plane, zero on it, and positive
behind it. The pixel value is then clamped to `[-max_coc_px, +max_coc_px]`.

`zdof_build_coc_map` writes one signed radius per depth sample. Pixels with
`coc <= -0.5` are near, pixels with `coc >= 0.5` are far, and the rest are in
focus.

`zdof_apply` rebuilds that map and gathers a bokeh disc. Each ring is sampled
on a golden-angle turn, duplicates inside the aperture count once, and a
polygonal blade mask drops taps outside the opening. A closer sample is kept
only when its own circle of confusion reaches the pixel being shaded, so a
sharp foreground does not colour an out-of-focus background. An in-focus pixel
(`|coc| < 0.5`) is copied unchanged, so background blur does not cross a sharp
foreground edge.

A constant-colour image stays within `1e-5` of itself at any depth field. A
bright out-of-focus point spreads into a flat disc whose integrated energy
stays within 5 percent when the disc fits inside the frame. `zdof_image_digest`
is a 64-bit FNV-1a digest of the picture quantized to 1/4096 HDR units, with
signed zero folded to zero.

Rejected calls leave every output byte unchanged. Overlapping pointer ranges
are rejected the same way. Dimensions are 1..256 on each axis.

The dependency is `zcontract/zcontract` 1.1.0. Its digest primitive is the
hash used above.

From the repository root:

```sh
./build/bin/z23-capsule check zdof --root=.
```

Apache-2.0. See [LICENSE](LICENSE).
