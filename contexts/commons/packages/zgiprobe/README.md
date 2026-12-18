# zgiprobe

Supply a grid and a separate array of bricks to `zgi_init`. Depth 1 through
15 gives a cube with 2^depth cells per side, starting at the origin. The
voxel size and trace range use world units. A full tree needs
(8^depth − 1) / 7 bricks. The first brick holds the root. Each new path
uses at most depth − 1 further bricks. A write that runs out of space
leaves the tree unchanged. Reinitialize to reclaim all paths.

Write straight linear RGB and opacity in [0,1] with `zgi_set`.
RGB may exceed one. Run `zgi_build` after edits and before queries.
Each leaf stores two cells along each axis. Each parent composites four
parallel pairs in both orders for each axis, then averages the four
results. Empty cells contribute transparent black.

`zgi_sample` clamps positions to texel centers and levels to [0, depth].
It blends the three signed faces by squared direction components and
interpolates in space and between levels. Results contain premultiplied
RGB, opacity, occlusion and a validity flag. A single sample has zero
occlusion. Invalid queries return a cleared result.

`zgi_trace` starts inside the half-open cube. The full aperture in radians
is in [0, π). Steps span half the footprint diameter, with a minimum
diameter of one voxel. The level is the base-two logarithm of that
diameter in voxels. A center ray locates the first opaque cell. Near
that cell the filter narrows to keep coarse samples from reaching behind
the surface, and the hit absorbs any remaining weight. Occlusion weights
each opacity contribution by one minus the fraction of range traveled.

`zgi_diffuse` gives the normal one quarter of the weight and divides the
rest among five cones inclined by 60 degrees. `zgi_specular` reflects
the incoming ray using a view vector directed toward the observer.
Place the origin just outside the emitting or reflecting surface.

Build the demo from this directory with
`cc -std=c23 -Iinclude src/zgiprobe.c app/main.c -lm`.
