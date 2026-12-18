# zsession

Standalone C23 multiplayer and live-ops primitives. Callers own the objects,
backing arrays, clocks and synchronization. Include `zsession/zsession.h` and
compile `src/zsession.c` with your application.

## Lobby and matchmaking

Initialize a lobby with up to 256 slots. Use authenticated, server-side player
identities and resolve them to slots before authorizing lobby commands. A
countdown requires all reserved slots to be connected and ready. Leaving,
kicking, disconnecting or becoming unready during a countdown reopens the lobby.
Call `zsession_tick` with monotonic milliseconds to expire disconnected
reservations and advance the countdown. Losing the host elects the connected
occupant with the lowest slot index. Reconnecting keeps the current host,
or becomes host if nobody is connected.

On every disconnect, the server supplies a fresh, unpredictable, nonzero
64-bit token and delivers it privately to the authenticated player. Do not
reuse tokens. Check reconnects against the same lobby and player ID and
rate-limit guesses at the transport boundary. A token preserves the exact slot
until the exclusive TTL deadline and is consumed on success.

`zsession_matchmake` reads a queue snapshot of up to 256 distinct players. It
filters by the inclusive latency cap, then selects the cohort with the minimum
maximum-minus-minimum skill spread subject to the inclusive skill cap. It sorts
by skill then player ID and picks the first minimum-width cohort. For teams it
splits adjacent skill pairs, starting with the highest pair. It assigns each
higher-rated player to the team with the lower current total, favoring team 0
on ties. The cohort spread is optimal and the team assignment is greedy.

## Voice

Provide `max_depth` ring slots and use one 160-sample PCM16 frame per sequence
number. Insert frames with monotonic receiver arrival timestamps in
microseconds. Pop once per frame period. Sequence numbers wrap at 32 bits.
The jitter estimate smooths forward arrival-spacing error relative to the
configured frame period, with a 1/16 update toward each observation.
Target depth is the minimum depth plus the estimate rounded up to whole frame
periods, capped at the maximum depth. A forward jump outside the ring
discards pending frames and resumes from the new sequence.

`ZSESSION_VOICE_WAIT` leaves output untouched during startup and while adding frame
periods to the playout delay. As the target falls, playout can drop an oldest
pending sequence to reduce delay. `ZSESSION_VOICE_CONCEALED` returns a frame fading
from the previous PCM endpoint to zero. Consecutive losses then yield silence.
The G.711 μ-law codec maps one PCM16 sample to an 8-bit code. Decoding yields a
quantized PCM16 reconstruction. For spatial mixing, supply per-source left and
right Q15 gains and a separate 320-sample interleaved stereo output buffer.

## Saves

The save wire begins with the four ASCII bytes `ZSAV`, a nonzero 32-bit schema
version, a 32-bit payload length, and a 64-bit FNV-1a checksum. Integers are
little-endian. The checksum covers the first 12 header bytes followed by the
payload. Use it to detect corruption. If authenticity is required, authenticate
the wire at the application boundary.

`zpersist_unpack` returns a borrowed payload view and accepts only exact
container lengths. To migrate, supply a plan with one unambiguous forward step
per visited version and a disjoint, disposable payload scratch buffer. Callbacks
may update only that scratch payload and its length within the supplied
capacity. The original container and output length change only after the full
migration succeeds.

## LiveOps

Provide an initialized window with a fixed number of sample slots. Each record
adds frame and RTT timings in microseconds and event counts for that sample.
New records evict the oldest values when the window fills. For reports, supply
a disjoint scratch array with at least as many uint32_t entries as there are
samples. Percentiles use the sample at rank ceil(N × p / 100), counting from 1.
Every healthy threshold is inclusive. Exceeding any healthy threshold yields
degraded, and exceeding any critical threshold yields critical. Reports require
at least one sample.

## Build and test

```sh
clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zsession.c tests/test_zsession.c -o test_zsession
./test_zsession
clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zsession.c app/main.c -o zsession
./zsession selftest
```

The test binary also prints elapsed time for 10,000 jitter insert/pop pairs and
10,000 G.711 frame encode/decode pairs. Apache-2.0. See `LICENSE`.
