# zbilliards

A fixed-capacity C23 simulation for two-player snooker, 9-ball and 8-ball.
It exposes the table, ball poses, score and shot report for a renderer or
replay client. The command-line program runs reproducible examples.

## Build and run

From this directory, with the standard math library available, run

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c apps/zbilliards_demo.c -lm -o demo
./demo
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zbilliards.c -lm -o test
./test
```

The native capsule entry is `app/main.c`. Both package descriptors list
the same files. The replay checksum is non-cryptographic and provides no
authentication. The package adds no cryptographic dependencies (HASH_PQ_ONLY).

## Play a frame

1. Call `zbil_init(&world, mode, seed)`. Use `zbil_rack` for a fresh frame
   with the same table settings. The seed determines the 9-ball shuffle.
2. Set up a shot as in `apps/shots.h`. Speeds are incoming cue speeds
   in m/s, angles are radians and masses are kg. Positive vertical tip
   offset gives follow. Use -1 for an unspecified ball or pocket.
3. Check the return from `zbil_strike`. A miscue counts as an attempted
   shot. Advance with `zbil_step(&world, 1.0 / 120)` until it returns false.
   Each call accepts up to 60 seconds and subdivides into at most 1 ms
   intervals. It resolves the shot automatically at rest.
4. Read `world.report` and `world.active_player`. After ball in hand, call
   `zbil_place_cue_ball` before striking. The cue starts in the D or behind
   the head string and can be repositioned before the break.

Coordinates are metres from the lower left with the long axis pointing
toward the black or foot cushion. Height is clearance above the cloth.
Quaternions are scalar first. Pockets 0 through 2 lie along the low-y
rail in increasing x order, and 3 through 5 along the opposite rail.
Ball zero is the cue. Pool IDs match numbers. Snooker IDs 1 through 15
are reds and 16 through 21 are colours in ascending value. The first
contact sentinel is zero and the undecided winner is 255. Bit i of
`off_table_mask` flags ball i clearing a rail, separate from pots.

## Model and scope

The cue uses an eccentric rigid-body impulse with an estimated effective
end mass correction. The cloth integrates sliding to zero slip and then
rolling drag. Airborne balls follow gravity. Sphere impacts transfer spin
through friction limited by normal impulse. Jaw contacts use circles for
snooker and straight cuts for pool. Constants are adjustable estimates.
The solver samples contacts at substeps and resolves simultaneous contacts
in ID order. Replay comparisons require the same build, math environment,
initial state and time steps.

Snooker accepts colour nominations by ID and otherwise infers the colour
from first contact. A pot or foul on the final black ends the frame unless
the resulting scores tie. On a tie, the black is respotted and the incoming
player takes the cue ball in hand in the D.

8-ball calls require a ball and pocket after the break. The table stays
open on the break and a break eight is spotted. This engine uses a strict
turn rule after the break. A legal called pot assigns groups on an open
table, and the shooter continues only if every potted ball belongs to
their group. A mixed pot leaves both groups' balls down and passes play
without a foul or ball in hand if the shot was otherwise legal.
An illegal 8-ball break passes play with placement behind the head string.
9-ball uses the one at the apex and applies the third consecutive foul automatically.

These defaults cover ordinary play. Referee decisions such as free balls,
foul-and-miss replacement, warnings, push-outs and optional re-racks are
outside the automated rules. Tests combine simulated strokes with explicit
event fixtures for scoring sequences.
