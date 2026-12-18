# zacoustics

A caller-owned C23 model of rectangular rooms and one thin partition. Link
the four source files with the math library. No background work or heap is
required. The package follows HASH_PQ_ONLY. The digest is a regression
fingerprint and provides no authentication.

## Room and timing

Use metres, seconds and radians. Band order is 125, 500, 2000 and 8000 Hz.
Faces run from the low to the high plane of each axis in x, y, z order.
Room dimensions range from 1e-6 to 1e6 m. Points must lie strictly inside
the room and be separated by at least 1e-9 m. Unresolvable ties with the
direct arrival are rejected.

The decay estimate uses area-weighted absorption and the natural logarithm
of the surviving fraction. Supply nonnegative air attenuation per metre.
A band with no losses has no finite decay time and fails the calculation.
The presets model padded carpet, wood panelling, drywall and hard pool
finishes. Carpet and wood use the heavy carpet and 16–22 mm wood facing
rows of [Appendix A](https://phaidra.kug.ac.at/api/object/o%3A2315/download#page=84).
The other presets are engineering estimates with extrapolated 8 kHz values.
Use measured coefficients for a specific room.

Order 0 includes direct sound. Orders 1 and 2 add six and eighteen images.
Gains are the product of surviving surface fractions divided by distance.
Directions point from listener to image, with azimuth from +x towards +y
and elevation above the xy plane. Equal delays preserve enumeration order.

## Doorway

Transform the partition to x = 0 with endpoints on opposite sides, at
least 1e-9 m from the plane. Coordinate magnitudes are limited to 1e6 m.
The shortest route crosses the rectangle or touches a finite edge.
The single knife-edge approximation from Recommendation P.526 uses
v = 2 sqrt(path excess / wavelength). Normalizing at grazing gives unity
through the opening. This is a broadband approximation that omits phase,
interference and wall thickness. Aperture blends the closed wall and open
path gains with a cubic smoothstep. The reported geometry always describes
the opening, even when closed. Gains exclude geometric spreading.

## Qualification

From this package directory, compile and run the reference suite with

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zacoustics.c -lm -o test_zacoustics
./test_zacoustics
```

The demo uses the same command with app/main.c as the entry point.
All outputs must be separate from inputs. Errors leave output unchanged.
For bitwise checks, pass finite binary64 values in a fixed order to
zaco_digest. It applies FNV-1a to least-significant bytes first, preserving
signed zero. Floating-point library results may vary by platform.
