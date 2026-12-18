# zmatch

A caller-owned, integer matchmaking queue for two to four teams of up to
eight players. Each ticket represents one to four players at a shared MMR.
The library uses ISO C23 and reads no clock.

```sh
cc -std=c23 -O2 -Iinclude src/zmatch.c app/main.c -o zmatch
./zmatch
cc -std=c23 -O2 -Iinclude src/zmatch.c tests/test_zmatch.c -o test_zmatch
./test_zmatch
```

The demo fills two three-player teams after six seconds. It prints
FNV-1a-64 digest `ad43a9e3d7cce7ac`. The tests expect `17816d9ea32e3440`.
Both hash the five numeric match fields followed by each active ticket ID
and team index, each encoded as four little-endian bytes.

## Queue lifecycle

Pass a positive capacity and an array of that many tickets to
`zmt_queue_init`. The queue copies the configuration and each enqueued
ticket. Keep its storage alive and use separate, non-overlapping output
buffers. IDs are nonzero and unique among queued tickets. Region masks use
bits 0 through 7. The base MMR window cannot exceed the maximum.

Cancellation and expiry preserve survivor order. Call `zmt_queue_expire`
before matching to enforce timeouts. It removes tickets strictly older
than `max_wait_s` and reports IDs in queue order. Supply an ID buffer even
for zero capacity. Insufficient space leaves the queue intact.

A false result clears supplied outputs and leaves queue contents unchanged.
An unsuccessful initialization clears the queue descriptor. A successful
matchmaking call with no match clears the match and sets `out_found` false.

## Selection and balance

The earliest enqueue time wins, with the smallest ID breaking ties.
Future tickets wait. The seed stays in every candidate roster. Each party's
absolute MMR difference from the seed may reach the base window plus the
seed's elapsed seconds times the expansion rate, capped at the maximum.
Regions are tried in ascending order. Each party needs the region bit
and an RTT at or below its own limit. The reported RTT is the largest
selected party RTT to that region.

Within a region, the queue scans in insertion order and retains the first
way to reach each combination of team occupancies. A full combination
selects a roster. The occupancy table uses at most 6,561 entries on the
stack. Team assignment then minimizes the difference between the highest
and lowest team averages for that roster. Each average is the sum of
party MMR times party size divided by team size, rounded down. The exact
search prunes equivalent teams and impossible score ranges but can take
exponential time for difficult rosters. Results list whole parties in
descending MMR order with zero-based team indices. Matched tickets leave
the queue together.
