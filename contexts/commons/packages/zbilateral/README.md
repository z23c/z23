# zbilateral

A double precision C23 reference for variance-guided filtering of noisy
linear HDR frames. The demo processes eight frames with one sample per pixel.
Link with the standard math library.

Call `zb_defaults(width, height)` and supply row-major arrays of at least
`width * height` elements. Pass the smallest array capacity in pixels.
Use two disjoint `zb_pixel` arrays and swap them after each successful
`zb_filter`. Start with a null previous frame and reset on resize or camera
cuts. Read the filtered RGB and variance from `band[levels % 2]`.
The temporal mean and moments remain separate from the spatial passes.

Motion is measured in pixels from current to previous. Sample the nearest
pixel at (x + dx, y + dy). Supply positive linear depth in the same units
across frames and unit world normals. By default, an off-screen location,
a depth change above 1% of current depth or a normal dot product below 0.9
starts a new history with count one. Accepted samples have weight 1/count.
The count saturates at the largest unsigned 32-bit value.

For counts one through three, blend the population variance of compatible
3 by 3 neighborhood means with the temporal moment variance. Temporal weight
rises from zero to one in thirds. Each of up to five passes doubles the
spacing of the separable spline taps [1, 4, 6, 4, 1]. For pixel offset d,
depth weight is exp(-abs(depth difference) / (phi_z abs(gradient dot d) + epsilon)).
The gradient uses the smaller absolute one-sided difference on each axis.
Normal weight raises the clamped dot product to phi_n. Luminance weight is
exp(-abs(luma difference) / (phi_l sqrt(center variance) + epsilon)).
Defaults are 1, 128 and 12 respectively with epsilon 1e-8. Each pass sums
neighbor variances with squared normalized weights.

`zb_measure` reports RGB RMSE against a reference, population luminance
variance before and after filtering, and a 64-bit digest of row-major RGB
binary64 bytes in low-to-high order. Divide input variance by nonzero output
variance to obtain the reduction factor. Array storage must be disjoint.
Color magnitudes and depth are bounded by 1e100 to leave arithmetic headroom.
