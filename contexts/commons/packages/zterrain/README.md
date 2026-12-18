# zterrain

A caller-owned C23 terrain grid with ridged noise, hydraulic erosion, continuous
distance-dependent level of detail and first-contact bilinear ray queries.

Build from the package directory with a C23 compiler and the math library.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zterrain.c -lm -o test
```

## Storage and coordinates

Use separate buffers for heights, bounds and patches. Heights are row-major
binary64 metres at index `z*n+x`. The domain includes both endpoints from zero
through `(n-1)*cell` on each horizontal axis. Use 2^k+1 samples per side
(3 to 4097), cell sizes from 1e-6 to 1e6 metres and absolute heights up to
1e12 metres. Generation accepts 1 to 16 octaves and positive relief up to 1e8.
Erosion changes the grid in place. Each drop steps one cell, exchanges
sediment with four vertices and deposits any remaining load at termination.
The digest is a regression checksum for a fixed floating-point environment.
It is unsuitable for authentication.

Call `ztr_build` with `ztr_node_count(n)` bounds after the last mutation.
Keep the grid and bounds unchanged until all queries finish. Selection needs
at most `(n-1)*(n-1)/4` patches. Discard partial output on failure.
Use up to six inward-facing planes with nonnegative signed distance inside.
Range tests use the full 3D box. Detail (2 to 1e6) scales horizontal split
distance in multiples of patch width.

## Rendering and contact

Render each patch as two cells per axis with step `span/2` and diagonals
from minimum to maximum x and z. At each vertex use its global sample
indices with `ztr_morph_factor` and `ztr_cdlod_morph_vertex`. A fine edge
reaches its coarse midpoint at the parent split distance D. The adjacent
coarse edge is at most D plus one parent diagonal from the eye, less than
1.75 D for detail at least 2. Coarse morph starts at 1.75 D. This keeps
shared endpoints fixed and limits adjacent patches to a single level change.

Ray queries use the full-resolution bilinear field. Direction need not be
unit length. The limit and returned t are distances only with unit direction.
The hierarchical traversal skips disjoint height intervals and solves each
remaining segment analytically. A false result indicates invalid input or
no contact. Surface normals use centred differences clipped at the perimeter.
Slope is in radians. Cliffs above 0.85 radians take precedence over sand
below 2 metres, snow at or above 80 metres and grass elsewhere.
