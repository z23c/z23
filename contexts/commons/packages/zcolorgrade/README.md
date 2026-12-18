# zcolorgrade

Pure ISO C23 cinematic color grade. The caller owns every buffer. The package
does not allocate.

`zcg_params_neutral` is an identity grade. `zcg_lut_bake` samples that grade
on a lattice of size `dim` (2 through 33) in this order: exposure, Bradford
LMS white balance (temperature and tint), lift-gamma-gain, log-pivot contrast,
Rec.709 luminance saturation, split-tone, then a filmic shoulder into `[0, 1]`.
Lower temperature than 6500 K warms the picture. Positive tint moves it toward
green.

`zcg_eval_tetrahedral` splits each lattice cell into the six tetrahedra around
the main diagonal. `zcg_eval_trilinear` is the matching trilinear sample.
`zcg_apply_image` grades an RGB picture with the tetrahedral sample and an
original-to-graded blend. `zcg_image_digest` is FNV-1a-64 over samples
quantized to 1/4096, and it treats `-0` and `+0` as the same code.

Rejected arguments leave every output byte unchanged. Picture pointers must
not alias each other or the lattice.

From the checkout root:

```
./build/bin/z23-capsule check zcolorgrade --root=.
```
