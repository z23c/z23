# zclothfem

Double precision triangular cloth with independent warp, weft and shear
stiffnesses, signed dihedral bending, gravity and normal drag.

```sh
cc -std=c23 -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -Iinclude src/*.c tests/test_zclothfem.c -lm -o test
./demo
./test
```

## Mesh

Supply distinct arrays with n nodes, n scratch records, nf faces and nh
hinges. Empty element arrays may be omitted. Use positive masses, finite
coordinates and velocities, and nonnegative stiffnesses. All indices start
at zero. The caller owns the storage throughout each call.

Each face carries its own material coordinates in metres. With edge matrices
X and U formed by subtracting corner zero from corners one and two, let
[u v] = X inverse(U) and A = |det U| / 2. The face energy is

    A² / 2 (k_u (|u| - 1)² + k_v (|v| - 1)² + k_uv (u · v)²).

Supply one hinge per interior edge, ordered so the incident triangles are
(0,1,2) and (1,0,3). Measure the signed rotation from the first normal to
the second around the directed edge from 0 to 1. Angles are in radians.
For rest edge length L, combined rest area B and wrapped difference q
from the rest angle, the energy is 3 stiffness L² q² / (2 B).
The weight stays fixed under deformation. The angle has a branch cut at
a half turn from rest. Avoid collapsed triangles and singular material maps.

Use zclothfem_energy with a separate scalar output to obtain the total
elastic energy and its analytical negative gradient in work[i].force.

## Time integration

Set S to a symmetric orthogonal projector acting on velocity increments.
Use ZCF_IDENTITY for unrestricted motion. Zero S holds the supplied velocity,
so set that velocity to zero for a fixed pin. For a sliding plane with unit
normal d use I − d dᵀ and initialize the desired normal velocity.

One zclothfem_step takes one linearly implicit backward Euler step of dt
seconds. With face area a, normal n and relative normal speed s of wind
minus mean vertex velocity, each corner receives `step.drag * a * |s| * s * n / 3`.
The normal and area are frozen during the velocity solve.

For each scalar strain with gradient g and weight k, the Gauss–Newton
force tangent is −k g gᵀ. This drops the indefinite strain-curvature term
while retaining the exact forces. The projected conjugate gradient solve
applies mass, elastic and drag terms element by element with a scalar
diagonal preconditioner per node. The relative preconditioned residual
tolerance is 1e-10. A failed call leaves node state unchanged and may
modify scratch. Increase iterations if the solve does not converge.

Unconditional linear stability applies to the frozen elastic modes.
A single linearization cannot guarantee bounded strain for arbitrary
nonlinear motion or loads. The test follows a 30-node hanging sheet under
gravity and wind at 30 Hz for six seconds with both axial stiffnesses at
10000. It checks every edge and pin each step and hashes positions rounded
to micrometres.
