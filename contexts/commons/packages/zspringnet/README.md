# zspringnet

A double precision 3D spring network with a linearly implicit backward Euler
step and modified preconditioned conjugate gradients. Compile the demo from
this directory with the standard math library.

    cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/zspringnet.c app/main.c -lm -o demo
    ./demo

## State and constraints

Supply separate storage for a zero-initialized `zsn_net`, a reusable
`zsn_work` and a `zsn_report`. Fill the first `count` nodes and `edges`
links using zero-based indices. The limits are 128 nodes and 512 links.
Use metres, kilograms and seconds. Moving nodes require positive mass.
Pins hold their current positions and can have zero mass. A plane passes
through the starting position and uses a normal whose length is finite and at least DBL_MIN. The solver applies
the tangent projector to the residual, diagonal preconditioner output,
search direction, matrix product and velocity.

Call `zsn_step` with a positive time interval. Invalid inputs, degenerate
links, numerical breakdown and failure to converge return false with the
network unchanged. Scratch contents are temporary.

## Spring response

For separation d, length L and unit direction u, the force on the first
endpoint is −k(L−rest)u. Its position derivative has axial eigenvalue −k
and two transverse eigenvalues −k(L−rest)/L. The opposite endpoint
contributes the reversed sign. `zsn_spring` returns this exact derivative
in `dx`. Compression can make the transverse eigenvalues positive.
`projected_dx` caps them at zero. Each link contributes stiffness
K = −projected_dx and a velocity derivative `dv` = −beta K.
The mass damping coefficient alpha has units of inverse seconds and
each stiffness damping coefficient beta has units of seconds.

For step h, assemble C = alpha M + sum(beta K) with each link acting
on relative velocities. Solve (M + h C + h² K) v' = M v + h f for the
next admissible velocity, using elastic and gravity forces at the current
positions. Advance by h v'. Positive moving masses and positive semidefinite
link contributions make the restricted system positive definite for any
positive h. Backward Euler is unconditionally stable for the linear modes.
The tangent is frozen during a step, so arbitrary nonlinear rotations and
buckling can still require smaller steps for accuracy and energy control.

## Measurements

`zsn_measure` returns kinetic, elastic and gravitational energy summed in
joules, and the Euclidean norm of the projected static forces in newtons.
Support reactions and velocity damping are excluded from the residual.
The 64-bit digest uses FNV-1a over energy followed by each position in
x, y, z order, with binary64 bytes least significant first and signed
zeros combined. It fingerprints deformation and energy only.
