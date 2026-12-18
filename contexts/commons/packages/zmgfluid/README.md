# zmgfluid

Solve −Δp = b or project face velocities on a square or cube. Use binary64
arithmetic and link the math library. Each V-cycle takes linear work in the
number of samples. The caller supplies all array storage.

## Grid and buffers

Set n to 2^k + 1 with k at least one, dim to 2 or 3, and dx to the uniform
spacing. A grid with no interior is rejected. The domain is a single box
with one boundary type and no embedded obstacles. Index scalar arrays by
x + n*y + n*n*z, omitting z in two dimensions.

Use zmg_workspace and zmg_faces to size buffers in doubles. Zero indicates
an invalid grid. Pass disjoint buffers. The workspace holds five doubles
per scalar sample, including the coarse levels. The first n^dim doubles
contain pressure on success or at the iteration limit. Each solve starts
at zero. The right hand side has n^dim entries and remains unchanged.

* ZMG_DIRICHLET fixes the outermost samples at zero pressure. They represent
  the surface. Only interior samples carry equations. Surface entries of
  the right hand side are ignored and divergence there is reported as zero.
* ZMG_NEUMANN treats all samples as cells between solid walls. Missing
  neighbors contribute zero flux. The solver rejects incompatible forcing
  beyond roundoff and subtracts the pressure mean after smoothing.

## Projection

Pack the x, y and optional z components consecutively in the same axis
order as pressure. Extend only the component axis by one sample. Face j
separates cells j−1 and j. zmg_divergence uses supplied faces, including
wall fluxes. zmg_project closes normal wall faces for Neumann data,
solves with the negative divergence, then subtracts the pressure gradient.
Velocity changes only on success. The divergence constraint holds to
solver tolerance and floating point rounding. See app/main.c for a source
flow in a closed box.

## Convergence

Three red-black Gauss-Seidel sweeps precede and follow coarse correction.
Restriction uses the scaled transpose of bilinear or trilinear interpolation,
giving 9 or 27 weights in the interior. The smallest grid has one interior
Dirichlet unknown or takes 32 Neumann sweeps. The stopping tolerance is
absolute Linf. Results also include the Euclidean residual norm, completed
cycles and a 64-bit FNV-1a digest of pressure bits in low-byte-first order.

The sine test gives plain Gauss-Seidel 32 fine sweeps per cycle to cover
smoothing, residuals, transfers and monitoring across the hierarchy.
It then checks that even six times this budget misses the target.
This compares stencil work. Elapsed time depends on the machine.
