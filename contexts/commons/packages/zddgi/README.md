<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->
# zddgi

This C23 library integrates traced radiance into diffuse probes. It samples
one eight-corner cell on the CPU or with GLSL 330 and 450 fragment shaders.
The caller owns the grid, ray tracing, scheduling and GPU uploads.

## Build and run

```sh
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zddgi.c -lm -o test_zddgi
./test_zddgi
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o probes
./probes
```

The demo integrates a directional sky with 128 spherical Fibonacci rays
per probe. It reports CPU time for 800 updates and 100,000 cell samples.
The tests cover signed octahedral seams, occlusion, hysteresis, relocation
and smooth backface weighting.

## Integration

1. Zero initialize each probe. Use fixed cubic spacing from 1e-8 to 1e12.
   Trace uniformly distributed unit directions from the grid point plus
   the current offset. Supply finite distances up to 1e12, a finite miss
   distance, nonnegative linear radiance with RGB sum at most 1e20, and
   backface flags. Cover the whole sphere each update.
2. Call `zddgi_update` with history fraction in [0,1). Invalid input returns
   false. Over 25% backfaces classifies a probe as inside geometry. It moves
   toward the nearest exit. Otherwise the probe seeks 10% spacing clearance
   from the closest front face. Motion stays within 45% of spacing. Retrace
   inactive probes from their new offsets. The next active update resets
   history. Persistently trapped probes stay excluded.
3. Each 8 by 8 octahedral map stores cosine-weighted irradiance scaled by
   pi and first and second distance moments weighted by cosine to power 16.
   Uncovered directions integrate to zero. Each later update interpolates
   irradiance and both raw moments independently.
4. Order corners by x, y, z bits from least to most significant and pass
   position relative to the cell minimum in world units and a unit normal
   to `zddgi_sample`. Apply surface bias before picking the cell. Lookup
   mirrors octahedral edges, cubes the one-sided Chebyshev bound and blends
   with trilinear and squared wrapped normal weights. No usable support
   returns black. Multiply irradiance by diffuse albedo / pi for shading.

Compile `zddgi_glsl330` or `zddgi_glsl450` as a fragment shader. Provide
interpolated `cellPosition` and `surfaceNormal` in the same coordinates.
Upload `irradianceMap` (RGB32F) and `momentMap` (RG32F) as 8 by 8 texture
arrays with one layer per corner, row-major from signed UV (-1,-1).
Set `spacing` and `offsets[8]` with XYZ relocation and W active (0 or 1).
Draw within a single cell per binding. The output is linear irradiance.
