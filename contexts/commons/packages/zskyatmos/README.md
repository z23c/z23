# zskyatmos

A spherical atmosphere with a 6,360 km ground radius and a 100 km upper
boundary. The model uses straight rays, a black surface and unit incident
solar irradiance in each linear RGB channel.

## Sampling

Build a caller-owned `zsky_tables` once with `zsky_build(&tables, sizeof tables)`.
Keep it unchanged while sampling. Output storage must be separate from the
tables. A false return leaves the output unchanged.

Use metres for altitude (0 through 100,000,000) and maximum ray distance
(0 through 200,000,000). Local up is +Z. Supply finite directions with
representable lengths of at least 1e-150. Cosines are measured from up.

* `zsky_sun` gives direct solar transmission. A planet crossing blocks
  sunlight. The visible domain starts at the geometric tangent.
* `zsky_segment` integrates optical depth along a finite ray. Vacuum adds
  no depth. Integration stops at the surface.
* `zsky_view` takes directions toward the target and the sun. For each
  dome pixel use a distance beyond the atmosphere, such as 3,000,000 m
  from ground or low orbit. For aerial perspective use the target distance.
  Composite each channel as `light + transmission * target`. If `ground`
  is true, use the surface as the target. The returned path length counts
  only the interval inside the atmosphere. The solar disk is separate.

## Model

Rayleigh scattering uses inverse fourth power wavelength dependence and
an 8 km scale height. Aerosols use a 1.2 km scale height and the
Henyey–Greenstein phase function with asymmetry 0.8. Ozone absorption
rises linearly from 10 km to 25 km and falls to zero at 40 km.

The 65 by 129 transmission grid concentrates samples near ground and the
local horizon. Each 25 by 41 multiple scattering grid entry averages
32 directions over the sphere. The Hillaire approximation sums isotropic
orders as `Psi_ms = L_2nd / (1 - f_ms)`, where the feedback is the mean
response to unit isotropic radiance. The view integral uses 256 midpoint
samples with exponential attenuation within each interval.

## Example

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/zskyatmos.c app/main.c -lm -o sky
./sky
```

Replace `app/main.c` with `tests/test_zskyatmos.c` to run the checks and
print a digest of rounded RGB samples.
