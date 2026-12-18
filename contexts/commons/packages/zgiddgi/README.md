# zgiddgi

A diffuse probe volume for dynamic scenes. The caller supplies an array of
probes, traces rays and decides which probes to refresh each frame.

## Frame loop

1. Call `zgi_init` once with a capacity in probes. The origin is the first
   probe center. The x coordinate changes fastest, followed by y and z.
2. Read the current center with `zgi_position`. For ray index i from 0
   through 63, decode the octahedral coordinates ((i % 8 + 0.5) / 8,
   (i / 8 + 0.5) / 8). Trace that unit direction. Supply linear RGB radiance,
   nonnegative distance and the hit's back-face flag. For a miss use the
   environment radiance, a finite far distance and a clear flag.
3. At diffuse hits, `zgi_feedback` adds albedo times incident irradiance
   divided by π to the direct outgoing radiance. Gather rays before updating
   the grid for frame-consistent feedback. Repeating this step accumulates
   successive bounces. Use albedo in [0, 1).
4. Call `zgi_update` with all 64 rays. Hysteresis in [0, 1) is the fraction
   of history retained after the first observation. Each 6 by 6 irradiance
   map uses cosine and solid-angle weights normalized to π. A mirrored rim
   surrounds it. The 8 by 8 depth map stores distance and squared distance
   averaged over time.
5. Call `zgi_sample` with a world position and surface normal. The eight
   neighboring probes contribute by trilinear weight, wrapped cosine squared
   and one-sided variance visibility. Grid coordinates clamp at the ends.
   A sample with no contributing probes returns black.

## Probe states

At least 16 back-face hits trigger an escape attempt through the nearest exit
plus two percent of the spacing. A move beyond 45 percent of the spacing
from the original center leaves the probe inside geometry and excluded
until relocation succeeds, a trace has zero back-face hits, or the grid
is reinitialized.
A moved probe is active but contributes only after a new trace. Probes with
no front hit within two spacings sleep and retain usable lighting. Refresh
them when the scene changes.

Keep the grid, storage, ray array and output objects disjoint. Treat probe
fields as read-only. Use finite coordinates, radiance and distances with
magnitudes up to 1e30 and spacing from 1e-12 through 1e30. Choose a local
origin so adjacent centers remain distinguishable in double precision.
