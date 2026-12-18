# zdiffract

Use double precision fields to model a straight edge, a wedge or coherent
slits. All results live in caller storage. Include `zdiffract/zdiffract.h`
and link the source with the math library.

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
./demo
```

## Fields

- `zd_fresnel` integrates exp(i π t²/2) from zero to x. The real and
  imaginary parts are C and S. Below |x| = 1.5 the series integrates each
  term directly. Above it a backward continued fraction supplies the two
  tail functions. A fused product recovers low bits before phase reduction.
  At x = 100, S is about 0.4968169011. The leading tail is 1/(π x).
- `zd_knife` returns the complex tail divided by (1+i)/2 and its squared
  magnitude. Positive v points into shadow. At v = 0 the amplitude is
  0.5 and the intensity is 0.25 relative to unobstructed illumination.
- `zd_transition` evaluates the uniform transition for X ≥ 0 using the
  exp(i ω t) convention. Its endpoints are zero and unity.
- `zd_wedge` returns the four-term coefficient for propagation perpendicular to
  the edge axis. Measure both ray angles from
  the same face within the exterior angle [π, 2π] in radians. Supply
  k = 2π/λ and reduced distance rs rr/(rs + rr) for source and receiver
  ranges rs and rr. Rigid faces add image terms and soft faces subtract
  them. At an exact ray boundary the jumping term takes its mean.
  Apply spreading, propagation phase and geometric rays separately.

## Acoustic bands

Pass successive incremental excess lengths in metres along one diffracted
path, speed in m/s and positive band frequencies in Hz to `zd_barrier`.
The equivalent screen uses N = 2 f Σδ / speed. This approximation omits
interactions between edges. An empty path gives 0 dB for clear sight.
A grazing screen has at least one edge and zero excess length.

- Maekawa loss is 10 log10(3 + 20 N) dB.
- Kurze–Anderson loss is 5 + 20 log10(x / tanh x) dB for x = √(2π N),
  with a grazing limit of 5 dB.

## Apertures

Use consistent length units. Zero spacing selects one slit. For two slits
supply centre spacing at least equal to the width. `zd_slits` adds Fresnel
fields for plane illumination at a transverse offset from the axis and
positive propagation distance. Intensity is relative to the incident wave.
`zd_far_slits` takes the sine of the viewing angle and returns the squared
sinc envelope times the squared interference cosine, scaled to unity on axis.

Each call returns false for invalid inputs. Keep outputs distinct from
each other and from input arrays. Supply one output per frequency band.
