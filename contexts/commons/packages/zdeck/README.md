# zdeck

A deterministic C23 deck and effect stack with no dependencies beyond the
standard library. See `app/main.c` for a three-card hand and a cancellation.

Supply separate, nonoverlapping typed arrays with positive capacities.
Keep arrays alive, use separate output objects, and let the API manage counts
and contents. The hand limit is positive and at most the hand capacity.
IDs include zero. Card instance IDs are unique across all four piles.
Adding and moving append to a pile. Moving preserves the other cards' order.

The top of draw is its last entry. Fisher-Yates uses the upper 32 bits of
SplitMix64 with multiply-high reduction and rejection. A draw stops at the
hand limit or exhaustion. With automatic reshuffling, requesting another
card from an empty draw pile transfers the entire discard in order, shuffles
it and increments the counter. An oversized refill or counter overflow
rejects the whole request before any cards move.

Push uncanceled effects with distinct live IDs. Cancel marks an entry in
place. Pop skips canceled entries and reports an empty stack with a cleared
effect and false presence flag. Errors produce false and clear supplied
outputs. Initialization errors clear the deck or stack descriptor. Other
errors preserve existing state.

Build from the package directory with a C23 compiler.

```sh
cc -std=c23 -Iinclude src/zdeck.c tests/test_zdeck.c -o test_zdeck
./test_zdeck
cc -std=c23 -Iinclude src/zdeck.c app/main.c -o demo
./demo
```

The test prints FNV-1a-64 over the 500 played instance IDs, one byte per
ID in play order, with seed 42. No object padding enters the digest.

Licensed under Apache-2.0.
