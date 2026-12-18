# zweather

Caller-owned C23 simulation of sky, weather, wind and ground conditions.
Link the four source files with the standard math library. No allocation,
global mutable state, wall clock or external data is required.

## Example

From the package directory, build and run the example or qualification suite.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
./demo
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zweather.c -lm -o qualify
./qualify
```

## Sky model

Directions point toward the bodies in a right-handed east (+X), up (+Y),
south (+Z) frame. Azimuth runs clockwise from north and is arbitrary at
the zenith and nadir. Latitude spans ±90 degrees and longitude ±180.
Use day 1 through 366 and UTC seconds in [0, 86400).

The reference year has a circular solar orbit and a March equinox at noon
on day 80. Local solar time equals UTC plus longitude divided by 15 in hours.
The lunar orbit starts at conjunction on its ascending node at the equinox.
Its inclined orbital plane regresses over 6798.4 days. These are idealized
geocentric directions for a repeating simulation. Calendar-year phase,
orbital eccentricity, the equation of time, parallax and refraction are
omitted. Resetting the day counter also resets lunar phase. Luminance is
relative, with twilight between −18 and 0 degrees. Color temperature
interpolates from 2000 to 6500 K with positive vertical solar projection.

## Simulation

Initialize weather with zwx_init and advance it with zwx_step. Treat the
state as read-only between calls. Choose a target with zwx_transition once
the previous blend finishes. A cubic smoothstep gives zero endpoint slopes.
Duration is in [0, 1e9] seconds. Zero switches immediately. Steps span 0 to
86400 seconds and the simulation clock is bounded at 1e12 seconds.

The first flash follows full storm onset by one second, waiting for any
previous thunder to arrive first. A seeded sequence schedules flashes
30 to 60 seconds apart at 300 to 9000 m. Leaving a storm preserves sound
already in flight. Counts cover the last step. Distance belongs to the
latest flash, which may still be awaiting thunder. Use small steps for
individual events. The digest fingerprints weather fields on binary64
systems for replay checks. It provides no authentication.

Wind uses a neutral logarithmic profile for horizontal mean velocity with
three oscillatory gust components. Coordinates are metres within ±1e9,
time within ±1e12 seconds, mean components within ±1000 m/s and gust
amplitude 0 to 1000 m/s. Below ground the horizontal mean is zero.

Start with a zeroed surface. Call zwx_integrate with zero duration to
compute initial grip and roughness. Positive steps update two normalized
reservoirs for wetness and puddles. Rain and melted snow feed both. A
10:1 snow-to-water depth ratio and 0.3 mm/h melt per positive degree
govern snow. Melt is averaged over the step. Use short steps during
weather changes. Temperature spans ±150 °C, sunlight 0 to 1, wind speed
0 to 1000 m/s, precipitation 0 to 1000 mm/h and pressure 0 to 1200 hPa.
Invalid inputs return false without writing the destination. The package
follows HASH_PQ_ONLY and uses no cryptography.

## License

Apache-2.0. See LICENSE.
