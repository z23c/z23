# zocean

A heap-free C23 ocean and cloud library. Link the four source files with
the system math library. The demo prints wave heights, folded cell counts,
a floating sample, surface checksums and a sunward cloud observation.

```sh
cc -std=c23 -O2 -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -O2 -Iinclude src/*.c tests/test_zocean.c -lm -o qualify
./demo
./qualify
```

## Ocean

Use metres, seconds and a horizontal wind vector in m/s. Allocate n² surface
cells and 2n² complex scratch elements separately. Choose a power of two
from 4 through 16384 that fits in memory. Grid index z*n+x corresponds to
(x,z) times length/n. The inverse FFT divides by n on each axis.

The seeded complex spectrum uses a frequency spacing of 2π/length and
wind scale speed²/9.81. Zero frequency and the two self-aliased frequency
axes are omitted. Negative lambda sharpens crests. Derivatives are spectral.
Foam is the negated horizontal determinant clamped to [0,1]. A fold can
point the normal downward. Sample in periodic, undisplaced coordinates.
The sampler interpolates offsets and height and renormalizes the normal.
It does not invert the horizontal offsets at a world position.

Check boolean returns before using outputs. Scalar queries return NaN for
invalid inputs. The regression digest covers native double bytes in field
order and is repeatable within the same floating-point environment. It
has no security role.

## Clouds

Use y for altitude. The periodic 3D noise is shaped by a finite layer from
base to top. Coverage and cumulus fraction range from 0 to 1. Extinction
and haze are inverse metres. Supply a nonzero direction toward the sun.
The marcher normalizes both directions, samples uniform segment midpoints
and returns scalar radiance for unit sunlight and remaining transmittance.
Choose steps fine enough to resolve the layer. Shadow rays stop at the
layer boundary or eight layer thicknesses. Three attenuated scattering
orders approximate indirect illumination. Haze contributes extinction only.
