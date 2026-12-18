# zvelvet

Evaluate a fabric BRDF in inverse steradians with double precision. Build the
example from this directory with
`cc -std=c23 -Iinclude src/zvelvet.c app/main.c -lm -o demo`.

Prepare a caller-owned layer once per lobe and roughness. Keep its fields
unchanged while sharing it among evaluations. Directions point away from
the surface in the warp, weft, normal frame. Supply unit vectors with
positive normal component. Evaluation and the energy query use a common
grazing limit of 1e-12 for smaller cosines. Roughness and both yarn widths range
from 0.01 to 1. Linear RGB and mixture fractions range from zero to one.
Evaluation accepts an output overlapping either input vector and leaves
the output unchanged on failure. Scalar queries return zero for invalid inputs.

Charlie uses the Estevez–Kulla sine power distribution and correlated
masking. The lambda query returns the original rational fit. Below cosine
0.01 the BRDF holds cosine times lambda at its 0.01 value to avoid a dip
in the grazing halo. The velvet option pairs the Ashikhmin offset inverted
Gaussian with Neubelt–Pettineo visibility.
Both distribution queries take the sine of the half angle. For velvet,
substituting `u = 1/s² - 1` in the projected integral with measure
`2πs ds` gives `π ∫ exp(-u/r²) du = πr²` over zero to infinity for the
inverted Gaussian. The constant term adds π, so divide the sum of the
constant and four times the Gaussian by `π(1 + 4r²)`.

The weave mixes two colored anisotropic GGX responses with correlated
Smith visibility. Warp uses the supplied widths in order and weft swaps
them. The warp fraction sets their relative coverage. The yarn fraction
blends the result with Lambertian diffuse.

## Energy budget

For view cosine `x` and light cosine `y`, preparation computes upper sums
over outgoing cosine and relative azimuth. Each table entry covers both
adjacent view intervals, so their linear interpolation B is also an upper
bound. The integrands include the outgoing cosine from the furnace integral.

- Charlie tabulates `D/4`. The projected BRDF divides this by
  `x(1 + lambda(x) + lambda(y))`. Dropping the nonnegative light term
  and setting `P = min(1, x(1 + lambda(x)))` gives a conservative lower
  bound on that divisor even when projected masking exceeds one.
- Velvet tabulates `D y / (4(x + y - xy))` and uses `P = 1`.

Each direction sets `N = max(P, B)`, scale `P/N` and reservation `E = B/N`.
Evaluation uses the smaller of the two scales, so the integrated unit
sheen is at most `(P/N)(B/P) = E <= 1` in either direction. The substrate
weight is `1 - max_rgb(sheen) * max(E_in, E_out)`. This reserves enough
energy for every channel and can darken the substrate.
