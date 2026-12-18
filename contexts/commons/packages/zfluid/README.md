# zfluid

Fixed-grid, caller-owned Eulerian smoke, fire, explosion plume, jet wake, and
volumetric cloud simulation in pure C23. The solver provides semi-Lagrangian
advection, vorticity confinement, thermal buoyancy, pressure projection, solid
cell masks, interpolated rendering samples, and deterministic state digests.

The 2D grid supports at most 64 by 64 cells and the 3D grid supports at most 24
by 24 by 24 cells. Coordinates are cell-centered and positive y points upward.
All scratch storage belongs to the grid; stepping performs no dynamic memory
allocation. Initialize a grid, adjust its public parameters, set solid cells,
and inject density, temperature, fuel, and velocity directly into its arrays.

Build and run the checks from this directory:

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zfluid.c src/zfluid2d.c src/zfluid3d.c tests/test_zfluid.c -lm -o test_zfluid
./test_zfluid
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zfluid.c src/zfluid2d.c src/zfluid3d.c apps/zfluid_demo.c -lm -o zfluid_demo
./zfluid_demo
```
