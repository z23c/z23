# zsmoke

A double precision smoke and fire solver for a closed box of unit cubes.
Build the rising plume example from this directory with
`cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o plume`.
Use `tests/test_zsmoke.c` in place of the example to run the physics checks.

## Storage

Call `zsmoke_size(nx,ny,nz)` for the number of doubles. Zero indicates an
invalid size. Each axis needs at least two cells. Pass a separate array of
that length to `zsmoke_init`, which clears it. Keep the array and descriptor
alive and leave the descriptor unchanged. Six fields and seven temporary
arrays share the same padded shape. Use `zsmoke_field` to obtain a field.

Index each field by `x + (nx+1)*(y + (ny+1)*z)`. Density, temperature and
fuel occupy cell centers from zero through dimension minus one. Each
velocity component starts at the lower face and has one extra face on its
own axis. The remaining padding stays unused. Wall normal speeds are zero.
For a nonzero ambient temperature, fill the initial temperature accordingly.

## Evolution

A step transports all six fields with a frozen staggered velocity and midpoint
traces. MacCormack correction uses a reverse trace and clamps to the eight
original donor values' minimum and maximum. Use `zsmoke_advect` with the last
argument false for first order transport. Large displacements remain bounded
but lose detail. Transport does not guarantee exact mass conservation.

At or above ignition, each cell consumes up to `dt * burn_rate` fuel and
adds heat and smoke in proportion to the amount burned. The vertical
acceleration is `beta*(temperature-ambient) - alpha*density`. Confinement
adds the normalized gradient of curl magnitude crossed with curl, scaled by
the confinement coefficient. Both forces are averaged onto faces.

The final projection solves for a pressure impulse using diagonal
preconditioning and conjugate gradients with mean residual removal.
Success requires maximum absolute face divergence below 1e-8 in every cell.

Use a positive time step and nonnegative confinement and burn rate.
Field values and parameters must be finite with magnitude at most 1e40.
Invalid inputs or numerical failure return false. Operations run in place.
Restore a saved state or initialize again after a numerical failure.
