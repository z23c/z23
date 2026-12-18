# zclouds

A scalar volumetric cloud renderer in C23. The caller supplies the scene,
rays and result array. Sampling uses double precision and local state.

## Run

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
./demo
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zclouds.c -lm -o test
./test
```

## Render a view

Start with `zclouds_default()`. Positions are relative to the planet center.
Ground, cloud base and cloud top are radii in metres. Directions point from
the eye toward the scene and from a sample toward the sun. Their lengths
need not be one. The demo eye is on the positive Y axis.

Call `zclouds_render` with a nonempty array and space for one result per ray.
Composite each result as `radiance + transmission * background`. The renderer
stops at the ground. Supply terrain or sky as appropriate for the background.
A false return leaves the output untouched. The written region must be
disjoint from both inputs. Scalar queries return NaN on invalid input.
The slab returns two NaNs on error. Intersection reports a negative count
on error, zero on a miss and up to two ordered spans in metres.

The default budget is 24 view samples per span and six light samples per
occupied view sample. For a quick preview try 8 and 2. For a reference
image try 256 and 64, then double both to check convergence. The respective
limits are 65536 and 1024. The cone slope controls the growing radius of
the spiral around the central light ray. Zero gives a straight light ray.

## Field and light

The density query takes coordinates in tiles and a separate fractional
height through the layer. The field repeats every unit along each axis
at fixed height. The renderer divides position by the period in metres
and derives height from radius. Coverage and erosion range from zero to
one. The seed controls the lattice. Stratus concentrates near the base,
cumulus tapers above the middle and anvil broadens near the top.

Extinction is per metre at unit density. Albedo and powder strength are
fractions. Sunlight scales the incoming radiance. The phase takes a cosine
in [-1, 1] and returns density per steradian. Both asymmetries have magnitude
below one. Weight is the fraction of the first lobe. Alignment with the sun
has cosine one.

Octaves start at zero. Each successive term scales intensity by a, light
optical depth by b and both asymmetries by c. Each scale lies in [0, 1].
Choose one to 32 terms. The light source blends a factor of one with
`2 * (1 - exp(-2 * tau))` according to powder strength and viewing angle.
Set powder to zero and octaves to one for single scattering. The slab
query uses uniform incident light and the same exact segment integral
as the curved view march.
