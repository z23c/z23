# zarchmod

Caller-owned meshes for a tiled swimming pool, an arched colonnade, a
mullioned window bay, and a parametric stair flight. Positions are meters.
The caller supplies every vertex, index, and collider buffer. The generators
allocate nothing.

`include/zarchmod/zarchmod.h` is the only public header. `zam_mesh_validate`
checks index range, non-zero triangle area, unit normals, and an exact AABB.
`zam_digest` is a little-endian FNV-1a of the live vertices and indices.

## Build

From this directory:

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include -I src \
  src/zarchmod.c src/am_pool.c src/am_facade.c src/am_stairs.c \
  tests/test_zarchmod.c -lm -o test_zarchmod
./test_zarchmod

cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include -I src \
  src/zarchmod.c src/am_pool.c src/am_facade.c src/am_stairs.c \
  app/main.c -lm -o zarchmod
./zarchmod
```
