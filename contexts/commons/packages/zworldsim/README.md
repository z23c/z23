# zworldsim

A fixed 60 Hz sandbox for a player, vehicle and two falling crates in
separate lanes between two buildings. The zscene root owns seven children.
zphysics integrates frictionless boxes with gravity and damping. The
difference between free and resolved normal velocities gives each impulse.
A 0.5 m/s threshold suppresses resting chatter. Each moving body travels
less than a barrier thickness per tick. Inner face and floor bounds are
checked before and after integration.

Call zws_world_init once and zws_world_step for each tick. Keep the world
at a stable address. Read the resulting contacts and 800 stereo frames at
48 kHz from zws_frame. The player listens to the vehicle and decaying
impact noise through zaudio. Each block spans two full engine cycles and
all voices finish within it.

Use zws_snapshot_save and zws_snapshot_restore to rewind or relocate.
The snapshot stores tick, cumulative audio hash, hit counters and binary64
positions and velocities in entity order. Scene handles and fixed body
parameters are reconstructed. The last word hashes the preceding words
with FNV-1a-64 in little-endian byte order. The audio hash uses the same
algorithm over interleaved binary32 samples. Use matching floating-point
and math library behavior for exact replay. The checksum detects accidental
damage and provides no authentication.

zws_qualify_60hz runs 300 unpaced steps. Each step must fit 1/60 second
of TIME_UTC wall time, including mixing and hashing. Scheduling delays or
clock adjustments can fail a run. Timing stays outside the digest. The
test rewinds tick 80 to tick 20 and compares every replayed sample and
all final state words.

The fixed digest assertions qualify the x86-64 Linux reference profile
with glibc 2.39, Clang 23 ASan/UBSan and GCC 14 -O2. A different libm
or floating-point contraction policy can change those hashes even when
the within-build replay comparison passes.

Build from contexts/commons/packages with

```sh
cc -std=c23 -Izworldsim/include -Izscene/include -Izphysics/include -Izaudio/include \
  zworldsim/src/zworldsim.c zscene/src/zscene.c zphysics/src/zphysics.c \
  zaudio/src/*.c zworldsim/tests/test_zworldsim.c -lm -o test_zworldsim
```

Replace the test source with zworldsim/app/main.c for the timing report.
Licensed under Apache-2.0.
