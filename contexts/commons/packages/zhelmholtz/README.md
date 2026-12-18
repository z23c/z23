# zhelmholtz

Sample a continuous 3D velocity or project a sampled field on a periodic grid.
The caller supplies all storage. Include `zhelmholtz/zhelmholtz.h` and link
`src/zhelmholtz.c` with the math library. See `app/main.c` for both operations.

## Continuous field

`zh_noise` returns the potential and its analytic curl. Each lattice corner
contributes a constant vector times a gradient dot product blended with
quintic weights. Differentiating both factors gives the velocity in world
units. Mixed derivatives cancel in the divergence. The wavelength must be
positive and scaled coordinates must have magnitude below 2^52.

Pass a null wall for open space. Otherwise initialize all members to zero
and set the shape, center and positive transition width. The fluid lies on
the positive side of the signed distance d. The potential becomes R(d) Ψ
and its curl becomes R curl Ψ + R' n × Ψ. At d = 0 the first term vanishes
and the second is tangent. At d ≥ width the original field is unchanged.

- A plane uses a nonzero outward normal in `normal_or_halfsize`.
- A sphere uses a radius at least as large as the width.
- An axis-aligned box uses three positive half sizes in `normal_or_halfsize`.
  The exterior distance is the length of the displacement to the closest
  point on the box. The quintic ramp has zero slope at contact, giving
  zero wall speed even at edges where there is no unique normal. Inside
  the box the potential is zero.

For planes and spheres the ramp is an odd quintic with nonzero wall slope.
It extends smoothly into the solid and reaches −1 at d ≤ −width. Sample
particles on the fluid side. Tangency is exact on the surface in real
arithmetic. At a small offset the normal component generally grows linearly.

## Grid projection

Use positive dimensions and distinct arrays of nx × ny × nz entries,
indexed by x + nx (y + ny z). Unit spacing and periodic wrapping apply to
all axes. `zh_project` starts phi at zero and uses Gauss–Seidel sweeps to
solve the seven-point Poisson equation. The backward divergence is the
negative adjoint of the forward gradient, so the residual field is
orthogonal to gradients at convergence. Only differences of phi matter.
The periodic projection does not impose the continuous obstacle geometry.

Success requires maximum absolute residual divergence at most the supplied
positive tolerance. On failure discard the work arrays. `zh_measure`
returns half the sum of squared speeds, maximum absolute divergence and a
64-bit digest of the dimensions and ordered binary64 component bits.
Floating-point rounding can affect the digest of computed samples.
