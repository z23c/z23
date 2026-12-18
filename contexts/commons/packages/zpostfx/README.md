# zpostfx

Allocation-free C23 post-processing with caller-owned buffers. Link all
`src/*.c` with the math library. See `app/main.c` for a complete example and
`tests/test_zpostfx.c` for numerical reference cases. Apache-2.0. HASH_PQ_ONLY.
The digest is a bitwise regression checksum and carries no security authority.

## Visibility

Use tightly packed row-major orthographic depth in positive view-space units,
with square pixels of side `pitch`. Normal X and Y follow column and row
indices. Positive normal Z points toward the viewer. Normal length cancels.
Each pixel query reads the center normal and center and sampled depths only.
Use 1 to 4096 azimuthal slices and 1 to 65536 radial steps per side.
Outside the frame, rays stop. An entirely unsampled side is open to grazing.

For each half-slice, let t be the polar angle from the eye axis and q the
normal component along the screen ray. The cosine-weighted solid angle
integrand is (nz cos t + q sin t) sin t. Its integral from zero to h is

    (nz sin² h + q (h - sin h cos h)) / 2

Clip h to the projected hemisphere, sum both sides, and divide by the
unoccluded sum for the same directions. The polar integration is analytic.
Azimuth, nearest-pixel horizons and finite extent introduce sampling error.
No off-screen or hidden geometry can be recovered. Multi-bounce uses a scalar
albedo per channel and returns zero at zero visibility, including unit albedo.

## Color and sharpening

Apply visibility to indirect linear radiance before tone mapping. Exposure is
a nonnegative multiplier. All curves map the largest exposed component and
preserve RGB ratios. Filmic is a 16.5-stop log contrast fit with smooth exponential tails.
Neutral is linear through 0.76. Extended Reinhard uses a positive scene white
reference. A smooth knee above 0.9 retains separation beyond reference white.
The filmic operator is an analytic look, without a reference transform LUT.

Sharpen each normalized linear plane with strength in [0,1]. Borders replicate
the center. The five-sample cross bounds are inside the 3 by 3 extrema.
Output accepts normalized linear sRGB primaries and a peak in (0,10000] nits.
SDR uses the sRGB transfer independently of peak. HDR10 converts to linear
Rec. 2020, scales by peak and applies ST 2084. Returned channels are normalized
floating-point codes before quantization, packing or metadata generation.
The digest consumes binary64 RGB channel bits in little-endian order.

Use disjoint input and output arrays sized for the declared dimensions.
Invalid calls return false before modifying output.
