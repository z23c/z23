# zlightprobe

Real orthonormal harmonics in the order 1, y, z, x, xy, yz, 3z²−1, xz, x²−y².
Each row stores red, green and blue. Directions are normalized internally.
Functions return false without changing the destination on invalid input or
a nonfinite result. Coefficient transforms support in-place use.

Start with a zeroed sum. For N random samples use weight 1/(N p) for
direction density p per steradian. Cube faces run +X, −X, +Y, −Y, +Z, −Z
with zero-based columns and rows. For coordinates u,v increasing from −1
to 1, face directions are (1,−v,−u), (−1,−v,u), (u,1,v), (u,−1,−v),
(u,−v,1), (−u,−v,−1). Each center sample uses its integrated solid angle.

Irradiance scales bands by π, 2π/3 and π/4. Optional deringing preserves
nonnegative DC and applies Hann gains 1, 3/4, 1/4. The addition theorem
gives the eight directional basis values a combined norm of √8 times
the constant basis value. Limiting the directional coefficient norm
accordingly guarantees nonnegative output at the cost of contrast.

Rotation takes an active row-major matrix acting on column vectors.
The real degree-one and degree-two blocks factor into Z, Y, Z turns.

For a regular grid, pass the enclosing cell in x + 2y + 4z corner order.
Use local position measured from its minimum corner and positive side
lengths. Supply mean depth and variance along each probe-to-point ray in
matching units. Trilinear weights include the positive surface cosine
and a one-sided variance bound. A coincident probe gets full visibility.
If no weight survives, blending returns false.
