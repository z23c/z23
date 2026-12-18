<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# zgi

A caller-owned ISO C23 sky and global illumination light-probe library.
Rayleigh and Henyey-Greenstein Mie single scattering light the sky.
Nine-term spherical harmonic probes carry that light into a scene. Storage
is fixed size, nothing allocates, and there are no external dependencies.

## Use

```c
struct zgi_sky sky;
struct zgi_sh9 dome = {0}, here;
static struct zgi_probe_grid grid;

if (zgi_sky_init(&sky, 0.07f, 0) && zgi_sh9_project_sky(&dome, &sky) &&
    zgi_grid_init(&grid, 4, 2, 4, zgi_v3(0, 0, 0), zgi_v3(1, 1, 1)) &&
    zgi_grid_add_sh(&grid, &dome) && zgi_grid_sample(&grid, zgi_v3(1, 1, 1), &here)) {
    struct zgi_vec3 e = zgi_sh9_eval_irradiance(&here, zgi_v3(0, 1, 0));
}
```

A diffuse surface shows `albedo * e / pi`. Apply exposure, then
`zgi_tonemap_aces`. Its output is linear and below one in every channel, so
encode it for the display afterwards.

## Conventions

- Metres and radians. Y is up. Sun azimuth 0 faces +Z and grows toward +X.
- Colors are linear RGB in units of `sun_irradiance` (20 by default). Lamp
  intensity divided by squared distance gives irradiance.
- A grid holds at most 8 by 4 by 8 probes, stored with x fastest, then y.
- Adders accumulate. Call `zgi_grid_init` again before rebaking.
- For more bounces, sample the grid at each patch, pass that irradiance to
  `zgi_grid_add_patch` on the next pass, and count each source once.

## Limits

- Scattering is single bounce with no ozone. Twilight and night are darker
  and less colorful than a real sky. A faint constant glow stands in for
  night light.
- SH probes have no visibility test, so light passes through walls.
- Nine terms blur sharp light. A unit directional light reads 1.0625 facing
  it and 0.0625 facing away.
- Sky evaluation marches the atmosphere twice per step. Bake it into a
  table or probes; do not call it for every pixel.
- `zgi_digest` hashes values rounded to ten-thousandths. Compare builds on
  the same platform with the same math library.

## Local qualification

Run from this directory with either compiler.

```sh
flags="-std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude"
cc $flags src/*.c tests/test_zgi.c -lm -o test_zgi
./test_zgi
cc $flags src/*.c app/main.c -lm -o demo
./demo
```

## Nearby diffuse transport

For a cubic voxel grid, allocate one zeroed `struct zgi_cell` per voxel.
Use `zgi_inject` for occupied surfaces, with a finite nonzero normal,
linear emission per channel in [0, 2^64] and diffuse albedo in [0, 1].
For a lit reflector include its reflected direct light in emission.
Use the same occupancy to build `uint32_t links[count][6]` via
`zl_visibility` in zlightfield or supply equivalent first hits. Include
black blockers. Rebuild links only when occupancy changes.

`zgi_near` starts at emission E and iterates L' = E + albedo × T(L).
Each pass adds one more path length. Subtract E for reflected light alone.
Each signed axis takes its positive share of the L1-normalized normal.
T multiplies the two facing shares and divides by squared cell distance.
Outgoing shares sum to at most one, and each hits at most one receiver,
so total energy per channel cannot increase from one order to the next
(allowing float roundoff). Accumulated orders can exceed E.
The six sectors approximate nearby transport, missing off-axis paths.
This adapts the first-hit and bounce logic of nim442/cdmx-eagle to
prevoxelized surfaces, without screen-space sweeps or camera inputs.

### OpenGL passes

The exported C strings contain complete shader stages. Use distinct
sampler units and buffer textures with these names and formats.

| Uniform | Contents |
| --- | --- |
| hits | R32UI links at 6*i+d, UINT32_MAX for a miss |
| axis, emission, albedo | Three RGB32F buffers deinterleaved from injected cells |
| stride | ivec3(1, nx, nx*ny) |
| count | nx*ny*nz, at most min(INT_MAX, GL_MAX_TEXTURE_BUFFER_SIZE)/6 |
| width | Positive output texture width |
| previous | RGBA32F 2D texture, height ceil(count/width) |

Run once with `seed=true`, then once per bounce with `seed=false`.
Swap previous and destination after each pass. Bind a separate valid
previous texture even for seed. Cell i maps to (i % width, i / width).

- `zgi_near_frag330` draws a fullscreen triangle to location 0 with
  viewport origin (0,0), no depth test or blending.
- `zgi_near_comp450` writes RGBA32F image unit 0. Dispatch
  (ceil(count/64), 1, 1) within device limits. Issue a texture fetch and
  shader image access memory barrier between passes.

### Integrated Cedar Street qualification

From zgi, use the sibling package to include visibility construction
in the benchmark. The standalone test supplies the same links directly.

```sh
clang -std=c23 -O3 -Wall -Wextra -Werror -pedantic -DZGI_WITH_LIGHTFIELD \
  -Iinclude -I../zlightfield/include src/*.c ../zlightfield/src/*.c \
  tests/test_zgi.c -lm -o test_cedar
./test_cedar
```
