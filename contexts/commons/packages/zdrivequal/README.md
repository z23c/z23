# zdrivequal

This C23 package qualifies a ground vehicle at 60 Hz. The car starts at rest,
facing +X, with +Y up and +Z lateral. All state lives in caller or automatic
storage. Link zvehicle, zcollision, zcamera and the standard math library.

Call `zdq_qualify_all(&report)` or pass a nonempty combination of the flags
below to `zdq_run_suite(mask, &report)`. On success, `passed` contains the
requested bits. On failure the supplied report is cleared. Run individual
flags to isolate a failure.

| Flag | Acceptance |
| --- | --- |
| ZDQ_BRAKING | Speed rises to 20 m/s, then never increases or reverses under full braking. Final speed is below 0.01 m/s after 18–22 m. |
| ZDQ_SLALOM | Follow a sinusoid through four alternating gates within 0.5 m of each center. Peak lateral error stays below 0.75 m. |
| ZDQ_OBSTACLE | Drive into a round barrier at 45 m, then steer around it from the same start and return to the lane by 75 m. AABB overlap triggers sphere contact testing. Each pass ends at first contact or the finish. |
| ZDQ_CHASE | Follow a winding course for ten seconds and advance more than 110 m. |

Every tick advances a damped camera toward a point 6 m aft and 3 m up.
The car must project to the center of the image within the depth range.
The camera must stay more than 4 m behind, with lag below 1.5 m and a
change in frame displacement below 0.025 m per tick.

The FNV-1a-64 digest covers the mask, peak speed, stopping distance, slalom
error, camera lag, camera jitter, direct hits and avoidance hits in order.
Each field occupies eight little-endian bytes. Floating metrics use their
binary64 bits. The regression value is for the tested host math library.

## Terrain traversal

Initialize a caller-owned `struct zdq_terrain_cfg` with
`zdq_default_terrain_cfg`, then pass it and a caller-owned report to
`zdq_run_terrain_traversal`. A completed simulation returns true and sets
`passed` and `fault_flags` to the qualification verdict. Invalid inputs
return false and clear every byte of a supplied report. The step size must
be between 0.001 and 1/30 seconds, inclusive.

| Default distance | Surface and course |
| --- | --- |
| 0–250 m | Asphalt with 0.95 friction and a 10% ascent |
| 250–500 m | Gravel with 0.62 friction, washboard undulations, and a lateral crown |
| 500–750 m | Wet pavement with 0.48 friction and a chicane approached at reduced speed |
| 750–1000 m | Pavement with 0.90 friction, a rounded crest that unloads all four wheels, and a braking approach |

Changing the course length scales the longitudinal layout. Each wheel samples
its own road height. Spring and damper forces govern heave, pitch, and roll.
The available tire force responds to surface friction and suspension load.
The report counts ticks without wheel support and records peak suspension
load in multiples of static weight. Distance is the accumulated horizontal
path length, and elevation gain sums positive road-height changes along it.

A pass requires a crest touchdown after flight, all three surface transitions,
and a stop below 0.25 m/s with the vehicle center between the finish and 2 m
beyond it and within 0.5 m of the centerline. The chassis underside must clear
the road. Absolute pitch and roll must remain below 0.45 and 0.65 radians,
respectively. Peak vertical load is capped at 3.5 g and cross-track error at
0.75 m. Camera lag and frame-displacement jitter are measured in three
dimensions and capped at 2 m and 0.09 m per tick, respectively.

The terrain digest uses FNV-1a-64 over the report fields in declaration order,
through `passed`. Each field is encoded as a little-endian binary64 value,
including the integer counters, fault flags, and verdict. The regression value
applies to the tested floating-point environment.

From this package directory, build and run the tests with

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Iinclude -I../zcamera/include -I../zcollision/include -I../zvehicle/include \
  src/zdrivequal.c src/zdq_terrain.c ../zcamera/src/zcamera.c \
  ../zcollision/src/zcollision.c ../zvehicle/src/zvehicle.c \
  tests/test_zdrivequal.c -lm -o drive-test
./drive-test
```

Use `app/main.c` in place of the test source to print all metrics.
