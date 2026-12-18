# zneohook

This C23 solver works on one tetrahedron at a time. All values use double
precision. The caller supplies positions, material parameters and result
storage. Link the math library when building the example.

    cc -std=c23 -Iinclude src/zneohook.c app/main.c -lm -o demo

## Geometry and forces

Matrices store columns. Subtract node zero from nodes one through three
to form the rest and current edge matrices Dm and Ds. The deformation
gradient is F = Ds Dm⁻¹ and the reference volume is |det Dm| / 6.

The one-sided Jacobi decomposition returns F = U diag(σ) Vᵀ with proper
rotations U and V. The singular values descend in magnitude. The third
carries the orientation sign. The polar factors are R = U Vᵀ and
S = V diag(σ) Vᵀ, so S can be indefinite.

With J = det F, I = F:F and α = 1, the passive density and stress are

    Ψ = μ (I − 3) / 2 − μ (J − 1) + λ (J − 1)² / 2
    P = μ F + (λ (J − 1) − μ) cof F

The cofactor uses column cross products even at zero volume. The three
columns of −V₀ P Dm⁻ᵀ give forces on nodes one through three. Node zero
balances their sum.

## Projection and activation

Pass positive μ and λ. A positive fiber modulus k enables a normalized
rest direction a. Activation u ranges from zero to one and adds density
k (|F a| − (1 − u))² / 2. At zero fiber length the solver uses a zero
direction for the fiber contribution.

Call zn_project on predicted positions with a positive time step and
iteration count. A zero inverse mass fixes a node. Each sweep updates
the Frobenius norm, J − (1 + μ / λ), and optional fiber stretch error
in sequence. The respective scaled compliances are 1 / (V₀ dt² modulus)
using μ, λ and k. Multipliers accumulate within a call. Each correction
limits the Frobenius norm of the change in F to 0.5.

Finite iterations give approximate positions. Recovery depends on mobility
and nonzero gradients. A fully collapsed tetrahedron can remain stationary.
A failed call leaves the destination unchanged.
