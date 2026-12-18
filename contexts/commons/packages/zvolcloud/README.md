# zvolcloud

A cloud layer spans heights 0 to 1 along the y axis. Stratus forms a thin
low sheet, cumulus tapers at mid height, and cumulonimbus rises to the
layer ceiling. Four octaves combine gradient noise with inverted nearest
feature distance. A finer cellular octave erodes the edges.

Use zvc_density to sample the field and zvc_march to integrate a ray.
Positions and lengths use the layer thickness as one unit. Supply unit
directions from the observer into the scene and from the sample to the sun.
The cosine of their angle is the argument to zvc_phase. Its two lobes
have asymmetries 0.65 and −0.35 and weights 0.8 and 0.2. The phase
integrates to one over the sphere and has units of inverse steradians.

Each midpoint represents a homogeneous segment. The segment contributes
its incident transmittance times one minus its Beer transmittance times
the local source. Four directions sample a sun cone with slope 0.05.
Three scattering orders progressively halve anisotropy and effective
optical depth, with relative weights 4, 2 and 1. A powder factor uses a
fixed depth of 0.1 layer units to darken wispy edges independently of
step count. The result contains cloud transmittance, cloud radiance
and a separate RGB blend with a homogeneous Rayleigh and Mie air column.
ZVC_UNIFORM extends constant density throughout space for slab calculations.

Use finite coordinates of magnitude at most 1e6, density from 0 to 1,
extinction from 0 to 1e6 per unit, lengths from 0 to 1e4, solar flux
from 0 to 1e12 and 1 to 512 steps per march. Invalid inputs yield NaN
for scalar queries or false with the result unchanged for zvc_march.
The demo samples all three profiles along the same ray.
