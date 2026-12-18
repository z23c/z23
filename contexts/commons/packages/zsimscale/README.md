# zsimscale

A caller-owned C23 governor for one simulation cell. It translates frame
time, active entity count and inbound traffic into scheduling advice.
It also admits packets against independent per-peer quotas for up to
256 peers. No heap, external dependencies, clock reads or background
work.

## Integration

Include `<zsimscale/zsimscale.h>` and compile `src/zsimscale.c` once.
Keep one initialized governor per cell and serialize calls to it.

```c
zss_config config = zss_default_config();
static zss_governor cell;
if (!zss_init(&cell, &config)) return false;

/* Run once per tick with measured milliseconds, entities and packets/s. */
zss_shed_plan plan;
if (!zss_step_governor(&cell, 18.5, 500, 800) ||
    !zss_compute_shed_plan(&cell, &plan)) return false;
```

Apply the plan in the host scheduler. The host performs any cell split.
The hero budget covers local players and duels. Increasing bias selects
coarser distant detail.

| Pressure | Hero Hz | NPC Hz | Particles % | Distant bias |
| --- | ---: | ---: | ---: | ---: |
| Green | 60 | 60 | 100 | 0 |
| Yellow | 60 | 30 | 70 | 1 |
| Orange | 60 | 10 | 35 | 2 |
| Red | 60 | 2 | 10 | 3 |

The first valid frame seeds the moving average. Each subsequent sample
has weight 1/4. Load is the largest of the three ratios to budget.
Defaults are 1000/60 ms, 250 entities and 5000 inbound packets/s.
Two consecutive ticks above 1.00, 1.25 or 1.75 move up one tier from
green, yellow or orange. Eight consecutive ticks below 1.50, 1.10 or
0.90 move down one tier from red, orange or yellow. Interrupted runs
reset. A steady 500-entity crowd reaches red on tick six.

Split advice is independent of tier. It requires more than 400 entities
for 120 consecutive ticks by default. At or below the threshold it clears
immediately. Configure these values with `split_threshold` and
`split_hold_ticks`. All integer settings must be positive. Target time
must be finite in [0.001, 1e9] ms and frame samples in [0, 1e9] ms.
Invalid inputs to the boolean functions return false without writes.

## Packet admission

Call `zss_peer_admit(&cell, peer_id, now_ms, packet_bytes)` before
processing each packet. Use stable transport-assigned IDs and a common
monotonic clock. Each peer starts with one second of burst capacity
(default 120 packets and 131072 bytes). Both buckets refill continuously
in thousandths of a token, capped at one second of credit.

- `ZSS_ADMIT_OK` consumes one packet and the supplied byte count.
- `ZSS_ADMIT_THROTTLED` indicates temporary shortage in either bucket.
  Neither cost is deducted.
- `ZSS_ADMIT_DROPPED` covers null or zero-filled state, zero or oversize
  packets, a timestamp before the peer's last update, or no available
  slot for a new peer.

The fixed table holds 256 peers, so `zss_governor` is 10312 bytes of
caller storage on 64-bit targets. Give it static or other long-lived
storage rather than a stack frame. After 1000 ms without an update a
slot can be reused because all credit has recovered. A full table
refuses new peers and never displaces a live one. Throttled attempts
also update the timestamp. Admission scans at most 256 entries. Tick
and plan work are constant time. Reinitialization resets all quotas
and history.

## Local checks

From this directory, run the unit suite and the example crowd trace.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/zsimscale.c tests/test_zsimscale.c -o test_zsimscale
./test_zsimscale
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/zsimscale.c app/main.c -o demo
./demo
```

Licensed under Apache-2.0.
