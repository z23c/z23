# zelastic

A double precision material point update for sand, cohesive soil and
isotropically hardening solids. Each point owns its history. The routines use
fixed size local storage. Compile both source files with the include directory
on the search path and link the C math library.

## Taking a step

Matrices store three columns. Start with `ze_state old = {ZE_IDENTITY, 0};`.
Form the trial elastic gradient from the incremental deformation times the
previous elastic gradient. Call `ze_step(&material, &trial, &old, &result, 1)`
with separate objects. On success, carry forward both `result.fe` and
`result.state`. The returned spatial Kirchhoff stress is `result.tau`.
The example in `app/main.c` compares two materials under the same loading.

Supply positive Young's modulus, Poisson ratio in (-1, 0.5), friction in
radians in [0, π/2), and nonnegative cohesion, initial yield stress and
hardening modulus. Use consistent stress units and zero unused parameters.
Invalid inputs, insufficient capacity and numerical failure leave output
unchanged. The digest covers the returned binary64 fields in a fixed order,
with signed zeros treated alike. Different math libraries can round differently.

## Constitutive equations

The signed decomposition uses proper rotations U and V with the sign on
the smallest stretch. Principal trial strains are log(max(σ, 1e-12)).
Stretches within eight machine epsilons of unity give zero strain.
When `clamped` is set, the update describes the regularized gradient.
Stress has principal values 2μ dev(ε) + K tr(ε). The output strain array
holds corrected principal values. Plastic increments act on the left of
the old plastic gradient in the V basis, with stretches exp(ε_trial − ε).

For sand, α = 2 sqrt(2/3) sin(φ)/(3 − sin(φ)) and
k = 6 sqrt(2/3) c cos(φ)/(3 − sin(φ)). The residual is
‖dev(τ)‖ + α tr(τ) − k. Beyond the apex all principal stresses become
k/(3α). Inside the cone strain stays elastic. Shear return preserves mean
strain and reduces the deviator radially. Zero friction gives a cylinder.
Accumulation sums norms of plastic strain increments. Strength reports k.

For J2, strength is Y = Y₀ + H q and the residual is ‖dev(τ)‖ − sqrt(2/3) Y.
A positive trial residual divided by 2μ + 2H/3 gives the radial correction.
Equivalent plastic strain q grows by sqrt(2/3) times that correction.
The correction is traceless, preserving plastic volume to roundoff.
Both residuals are evaluated from the returned tensor with a scale-dependent
roundoff tolerance.
