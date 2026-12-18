# zrts — Real Qualification Application 1

This C23 Creator SDK package runs an integer RTS simulation with no dependencies.
Build from this directory with a C23 compiler.

```sh
clang -std=c23 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined -Iinclude src/zrts.c tests/test_zrts.c -o /tmp/zrts-test
/tmp/zrts-test
gcc -std=c23 -O2 -Wall -Wextra -Werror -Iinclude src/zrts.c app/main.c -o /tmp/zrts-app
/tmp/zrts-app
```

The app runs seed 23 with 5,000 heavy units per team in 2,500 contested cells.
The test times only the 20 simulation steps using TIME_UTC. It divides elapsed
nanoseconds by 200,000 and checks that every unit survives. Expected output
from the app is

```json
{"tick":20,"alive":10000,"gold":[120,120],"state_digest":"2228271346467366139"}
```

## Driving a world

Keep each caller-owned world in static storage. Call `zrts_init`, then set any
blocked cells before spawning. The map is immutable during play. Cell indices
are row-major on a 64 × 64 map with 256 position units per cell. Teams and
unit types are 0 or 1. A spawn returns zero on failure. The low 14 handle bits
select a slot. Its generation increases on reuse and exhausted slots retire.

Apply commands for the current tick in stream order before `zrts_step`.
Scenario setup uses `zrts_spawn` directly. A spawn command costs 10 gold,
each team earns one per tick and a kill pays three. Moves follow cell centers
with four-way Manhattan A* replanned at each waypoint. Equal scores favor
the lower cell index. Use moves to close distance before ordering an attack.
Idle units acquire the nearest enemy within one cell. An explicit attack
holds its target until death. Units steer apart while fighting. All fire
uses pre-movement positions, slot-order PRNG draws and simultaneous damage.

Call `zrts_index` after mutations before querying `zrts_nearest`. The spatial
hash maps each cell directly to a 16-slot bucket. Overflow scans all slots
for that cell. Radius is inclusive in position units and ties favor the
lower slot. A zero result means no match.

## Replication

Keep an acknowledged baseline at the sender and the same state at the
receiver. Encode into ZRTS_PACKET_MAX bytes. Zero length indicates failure.
Decode using a separate scratch world. Only a verified result replaces the
client. The 55-tick test compares every update through movement, attack,
death and respawn, then independently replays the command stream.

ZRT1 starts with four ASCII magic bytes and two little-endian 64-bit
FNV-1a digests for baseline and result. Next come six little-endian 32-bit
words (tick, PRNG, both balances, used, alive), then ascending changed
slot records (index followed by generation, x, y, vx + 64, vy + 64, target,
team, hp, cooldown, type, state, goal, waypoint), also 32-bit words.
A final 64-bit FNV-1a checksum covers all preceding bytes. Length must be
52 + 56 times the number of changed slots. FNV detects accidental corruption
and provides no authentication.

The state digest hashes the map bytes, six global words and every used slot
in order without indices, including dead slots. Derived buckets, damage and
padding are excluded. Inspection returns the digest as a decimal string
to preserve all 64 bits in JSON clients. The return value is the byte count
excluding the terminator, or zero for insufficient capacity.
