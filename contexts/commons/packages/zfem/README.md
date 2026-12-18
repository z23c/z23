# zfem

A caller-owned C23 tetrahedral soft-body solver. Link all files in
`src/*.c` with the math library and add `include` to the include path.
Run `make pkg-verify PKG=zfem` at the repository root. The example repairs
a mirrored element and prints its final volume ratio and state fingerprint.

## Using a mesh

1. Call `zfem_prepare` once per element with four global indices. The
   three edge columns start at vertex zero. Supply positive orientation.
   Degenerate and numerically singular rest shapes fail preparation.
2. Keep the prepared records unchanged. Supply one node and one work
   record per vertex, plus one multiplier pair per element. Use consistent
   units, positive finite masses and time step, and at least one iteration.
3. Call `zfem_step` in fixed element order. A failed step leaves the nodes
   untouched. Retry with smaller substeps for unresolved contacts or
   inversions. Scratch contents are overwritten on each call.
4. Gather four positions in element order for `zfem_evaluate`. Matrices
   are stored by column. Forces include rest volume. Energy is a density.

## Constitutive model

For shear modulus μ = E / (2(1+ν)) and 0 ≤ ν < 0.499, the determinant
coefficient λ = μ / (1−2ν) equals the first Lamé parameter plus μ.
This shift gives the specified small-strain moduli since the linearized
trace coefficient in the stress is λ−μ.

    F = Ds inverse(Dm)                 J = det(F)
    Ψ = μ/2 (F:F − 3) − μ(J−1) + λ/2 (J−1)²
    P = μF + (λ(J−1) − μ) cof(F)
    CD = sqrt(F:F)                    CH = J − (1 + μ/λ)

The cofactor polynomial remains defined at zero volume. Each XPBD update
solves both rows together with diagonal compliances 1/(μ V₀ dt²) and
1/(λ V₀ dt²). The solve shifts the multipliers by
the balanced pair (−μ V₀ dt² CD, μ V₀ dt²) before forming nodal corrections.
Each element tracks its accumulated mass times displacement so changes in
gradient direction are included in the next residual. A bound on the
rest shear tangent adds inertia to each increment, limiting overshoot
without changing the equilibrium equations. This can slow convergence
for stiff elements. The pair’s repairs field counts recovery sweeps per step.

Velocity prediction uses gravity and implicit mass-proportional damping.
The horizontal floor limits tangential displacement to remove at most
the friction coefficient times the normal correction. Elastic deformation
provides rebound. At nonpositive J the remaining sweeps share an oriented
rest-shape correction. Each sweep
preserves the mass center except for floor clearance and shifts the velocity
reference with the correction. With few sweeps this repair can change shape
abruptly. It cannot guarantee convergence for arbitrary meshes and steps.

`zfem_digest` consumes binary64 node fields in order, low byte first,
excluding padding. Identical bits reproduce the fingerprint. Floating-point
contraction and rounding can change trajectories across builds. The digest
is for regression testing only. HASH_PQ_ONLY introduces no signing or
verification dependency here.
