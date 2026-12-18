# zbowling

A caller-owned tenpin simulation and separate ten-frame scorer in ISO C23.
The library uses standard math functions and no heap allocation.

```sh
cc -std=c23 -O2 -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -O2 -Iinclude src/*.c tests/test_zbowling.c -lm -o test
./demo
./test
```

## A shot

```c
zbwl_lane lane;
zbwl_game game = {0};
if (zbwl_init(&lane, ZBWL_OIL_HOUSE, ZBWL_DEFAULT_BALL) &&
    zbwl_launch_ball(&lane, .12, .042, 8, 290, -30, 5) &&
    zbwl_step(&lane, 5))
    zbwl_score_roll(&game, 10 - zbwl_pins_standing(&lane));
```

The origin is at foul-line center. X points toward pin 10, Y up, Z downlane.
The 39 boards span 1.054 m. The headpin is 18.288 m away. A ball whose
center crosses a side edge leaves play. Pins can rebound at X = ±0.68 m
from Z = 18 m. Bodies exit at 19.2 m. Count standing pins after settling.

Initialize once. Launch sets X (±0.527 m), aim (±1.57 rad toward +X),
speed (0.01–30 m/s), spin (±1500 rpm), axis rotation (±180 degrees,
positive hooks toward +X at positive rpm) and tilt (±90 degrees).
Steps accept 0–10 seconds, accumulating fractional 1/480 s ticks.
Invalid arguments return false without changing state. Keep the initialized
state intact. The digest compares replays on the same floating-point ABI.
Contact counts include repeated solver impulses.

Use zbwl_rack for a fresh rack while retaining oil changes. Score only newly
felled pins on each delivery. The scorer rejects impossible rolls and stops
after the last bonus. The score includes resolved frames and pins already
earned in the tenth. The caller controls rack changes and shot timing.

## Constructing a ball

```c
zbwl_construction d = zbwl_design(ZBWL_MAT_URETHANE, ZBWL_CORE_MASS_BIAS);
d.core_density = 3250;
d.hole_count = 1;
d.holes[0] = (zbwl_hole){{0, 1, 0}, .025, .055};
zbwl_lane lane;
if (zbwl_init_physical(&lane, ZBWL_OIL_HOUSE, &d))
    zbwl_launch_ball(&lane, -.25, 0, 9, 400, 25, 8);
```

Use `zbwl_build_ball_physics` separately to compare designs without a lane.
Lengths use metres, densities kg/m³, mass kg and moments kg m². The 109 mm
sphere contains a shell, filler and a dense sphere, two tangent spheres
(lightbulb), or a triaxial ellipsoid. The mass-bias preset adds an offset
sphere inside the ellipsoid. Set slug radius to zero to omit it.
Density contrasts replace displaced material. Radial holes use full cylinders
with flat ends and a planar shell boundary at the specified thickness.
Clearance checks conservatively reject possible overlaps and core cuts.

`r_cm` and the centered inertia tensor use construction coordinates. Columns
of `R_p` are principal axes in those coordinates, ordered by increasing
moment. RG is the minimum radius of gyration in inches. Total and intermediate
differentials subtract the minimum and middle radii from the maximum.
The launch aligns principal axes with world axes. The ball quaternion maps
principal coordinates to world coordinates. Pass principal-frame directions
to `zbwl_ball_oil_at` for the normalized film on the 16 by 8 equal-area grid.
Film survives relaunch. Pickup is the sum of surface cells and absorbed oil
uses the same units. Absorption rates are per second of active motion.

## Physical assumptions

* The legacy spec retains the middle radius at 35% of the differential
  and uses the hybrid cover. Free rotation factors out the exact spherical
  flow and symmetrically splits the residual principal-axis rotations.
  Momentum magnitude is invariant up to roundoff. Energy error depends on
  step size. Gravity acting at the offset center and friction at the bottom
  apply half impulses around each drift during lane contact.
* Material presets are illustrative. Friction interpolates between dry
  and wet values using lane and local surface film, with grit scaling and
  increased traction near zero slip. Film transfers in either direction
  at contact and decays exponentially into the cover across all cells.
* Oil profiles are synthetic. House and short favor the middle boards,
  long adds outside coverage, and sport starts laterally uniform. The
  last 0.65 m tapers to zero at 12.2, 10.7, 13.7 and 12.2 m respectively.
  Pickup and redeposition modify a bilinearly sampled 13 by 20 grid.
* Eight overlapping spheres approximate each pin, with a 28.6 mm support
  ring for rocking. Dimensions alone do not fix mass distribution.
  The diagonal moments in kg m² approximate four coaxial thin discs with
  mass fractions (0.35, 0.35, 0.10, 0.20), radii (45, 60.5, 27, 32) mm
  and heights (-100, -27.143, 65, 190) mm relative to the center of mass.
  Axial inertia sums half each mass times radius squared. Transverse
  inertia adds the mass-weighted squared heights to half the axial value.
* Contacts use the deepest overlap per pair, normal restitution and
  friction impulses. Ball–pin, pin–pin and side restitution are 0.65,
  0.52 and 0.58. This is a numerical model without equipment certification
  or calibration against measured trajectories.
