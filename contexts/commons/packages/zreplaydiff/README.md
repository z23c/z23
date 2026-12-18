# zreplaydiff

Caller-owned ISO C23 replay log. A log stores fixed-tick input frames,
periodic state checkpoints, and subsystem observations. The caller owns
every buffer.

## Record

A log is little-endian. The 48-byte header carries magic `ZRD1`, version 1,
input, checkpoint, and observation counts, section offsets, and a CRC-32
of the first 44 header bytes. The payload is a run-length and delta
compressed input stream, checkpoint records, and fixed 48-byte
observations. A CRC-32 of the bytes before it closes the log.

Each checkpoint stores a 64-bit FNV-1a and the first 64 bits of SHA3-256
over the caller state bytes. Observations carry a cumulative FNV-1a.
Binary search on that cumulative value returns the first tick where two
runs differ, and the subsystem bits that differ at that tick.

Seek binary-searches the checkpoint index and the input frames. The hit
is the nearest preceding checkpoint and the half-open input range to
replay after it. The codec refuses a short buffer, a tick that does not
advance, a bad CRC, or two buffers that cover the same bytes.

## Divergence reports

`zrd_bisect_obs` locates the first differing observation with a bounded
number of cumulative-hash probes. Its report includes the tick, both
cumulative hashes, the exact per-subsystem difference mask, and the first
changed subsystem. A length difference is reported at the first extra
observation. `zrd_verify_obs_chain` performs a complete observation-chain
audit when strict validation is required.

`zrd_divergence_window` selects the latest checkpoint at or before the
reported tick. The replay count is the tick difference from that
checkpoint, so a checkpoint at tick 2560 and divergence at tick 2731
requires 171 replay ticks.

## Build

```
cc -std=c23 -Wall -Wextra -Werror -O2 -Iinclude \
  src/*.c tests/test_zreplaydiff.c -o test_zreplaydiff
cc -std=c23 -Wall -Wextra -Werror -O2 -Iinclude \
  src/*.c app/main.c -o zreplaydiff
```

See LICENSE.
