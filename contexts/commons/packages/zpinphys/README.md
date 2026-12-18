# zpinphys

A double precision tenpin deck with caller-owned state. Include
`zpinphys/zpinphys.h` and link the four C sources with the math library.

## Geometry

`zp_integrate` accepts 2 to 64 height and radius pairs in metres, starting
at zero height and increasing strictly. Density is uniform in kg/m³.
The result must occupy separate storage. The integrator sums polynomial
disk moments for each linear segment, then evaluates the transverse moment
about the mass centre. The two transverse moments are equal by symmetry.

`zp_tenpin` uses the nominal diameter stations through 13.5 inches, a
piecewise linear rounded crown and a flat base. It scales density to
1.587573295 kg. This solid omits internal cavities and coating layers.

## Deck

Pass ZP_SPACING, ball mass in kg, lateral offset in metres and velocity
in m/s to `zp_setup`. The head pin is at the horizontal origin. Positive
x points right, y down the lane and z up. The ball starts at y = −0.6 m.
Pin indices 0 through 9 follow rack numbering. Index 10 is the ball.
`zp_impulse` takes a world-space arm from the mass centre and impulse in N s.
Call `zp_step` with 1e−8 to 0.1 seconds. A rejected step leaves state intact.

The planar rim solver uses the parallel-axis moment at a fixed edge.
A potential difference determines the angular step. Return to the flat
base absorbs the remaining rocking motion. Crossing atan2(base, cm)
latches a fall. Skew sliding and ground bounces use approximate support.

Each pin has seven overlapping collision spheres. Sweeps use linear
centre paths over short intervals, with rotational travel bounded to
0.025 radians per search. Contacts are checked again after rotation.
The impulse model uses restitution 0.67 for body pairs, 0.55 for side
walls and tangential friction 0.18. The deck continues beyond the rear
row. There is no pit or gutter model.

`zp_account` sums kinetic energy and world linear and angular momentum.
The audit tracks maximum pair momentum residuals and maximum kinetic
gain per impact. Wall hits contribute to energy accounting only.
Gravity and floor reactions are external to that audit.

`zp_standing` returns one bit per pin with the head pin in bit zero.
Pass this mask and delivery 1 or 2 to `zp_classify` for a standard frame.
Use `zp_digest` to compare replays with identical binary64 arithmetic.
It includes pose, motion, time, standing state and impact statistics.

## Example

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
./demo
```
