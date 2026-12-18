# zfft2d

Use the public header in include/zfft2d and link src/zfft2d.c with the math
library. The demo in app/main.c evaluates a seeded sea at 1.25 seconds.

The in-place forward transform uses a negative exponential and unit weight.
Each inverse axis divides by n. Parseval energy therefore divides spectral
energy by n for a vector or n² for a square. Circular convolution consumes
both grids and returns the unscaled periodic sum in the first grid.

Choose a power of two from 1 through 4096. Supply n elements for a vector or
n² for each row-major grid, with x varying fastest. Pass the smallest available
element count as cap. Buffers must be disjoint. Calls return false on invalid
input. Complex inputs are bounded to 1e110 in each component for arithmetic
headroom. Round trips are subject to double precision rounding.

## Ocean

1. Generate h0 once with zfft2d_phillips. For wind speed U and gravity g,
   L = U²/g. Each nonzero mode gets independent Gaussian components with
   variance P/2, scaled by n² for the inverse transform. Here
   P = amplitude exp(-1/(kL)²) cos²(angle to wind) / k⁴ and k is the
   wave number magnitude. The mean is zero.
2. Call zfft2d_evolve for each time. Frequencies wrap around the grid with
   spacing 2π/patch. Each pair uses the sum of the positive phase mode and
   the conjugate of its opposite at the same phase. A single initial mode
   gives cos(k·x + sqrt(g|k|)t) for a real coefficient of n²/2.
3. Call zfft2d_surface with that Hermitian spectrum and one complex scratch
   grid. The output contains real heights, horizontal displacement D,
   slopes, and the upward unit normal of the height graph. Odd derivatives
   vanish along their Nyquist axis. Apply chop times D to horizontal
   coordinates. The entries dxx, dxz, dzz give the symmetric derivative
   of D. The Jacobian is det(I + chop grad D) and foam is clamp(-J,0,1).
4. zfft2d_digest hashes all sample fields in declaration order as low-byte
   first binary64 values, treating both zeros alike. Identical samples give
   identical digests. Math library rounding can affect the last bits.

Use consistent length and time units. Patch size, gravity, wind speed and
amplitude range from 1e-12 through 1e12. Absolute time is bounded by 1e12
and absolute chop by 1e6.
