# zreplay

Record fixed-tick input and inspect or replay a timeline in C23. No heap or
external dependencies. Apache-2.0. HASH_PQ_ONLY. The 64-bit checksums detect
accidental changes and are unsuitable for authentication.

## Recording and inspection

Initialize a log with nonzero interval K and state width W. For N positive
ticks reserve N hashes, up to N runs and ceil(N/K) times W frame bytes.
All arrays must be distinct, writable and live as long as the log. Keep
wire buffers separate from the log and its storage. Only the library changes
the log. Failed appends and failed decodes leave it intact.

Call zrp_append after each simulation step starting at tick zero. Pack the
controls into one 32-bit command and supply W canonical bytes including all
state needed to resume. Use explicit byte order and deterministic arithmetic.
A run begins only when the command changes. zrp_inspect returns the command,
run index, state hash and a borrowed frame pointer at multiples of K.

zrp_seek binary searches frames and runs, restores the post-step frame,
then calls step for each subsequent tick through the target. Work is
O(log N + K) with at most K - 1 steps. A false callback stops immediately.
The context may be partially advanced and steps counts completed steps.

zrp_diff compares recorded hashes by bisecting ranges and checks input
runs separately. It takes O(N) time and constant extra space, even when
streams reconverge. Match state encodings across recordings. A collision
can hide a state change. Missing ticks differ at the shorter length.

## Wire version 1

All integers are little endian. The header contains four bytes ZRK1 then
five 32-bit fields for version, K, W, tick count and run count. Each run
holds a 32-bit start tick and command. Runs start at zero, increase strictly
and never repeat adjacent commands. Next come one 64-bit hash per tick,
then full frames in tick order and the 64-bit zrp_digest of all preceding
bytes. Both state and wire hashes start at 14695981039346656037 and for
each byte XOR then multiply by 1099511628211 modulo 2^64.

Allocate zrp_wire_size bytes for serialization. For decoding initialize
the destination with matching K and W and pass the exact encoded length.

## Streaming compatibility

The zreplay_ functions retain the original ZRP1 format for axis deltas,
markers, playback speed and observed checksum verification. They store
key hashes only. Use zrp_ for full snapshots and bounded scrubbing.

## Local checks

    cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zreplay.c -o test
    ./test
    cc -std=c23 -Iinclude src/*.c app/main.c -o demo
    ./demo
