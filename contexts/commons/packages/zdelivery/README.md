# zdelivery

`zdelivery` is a zero-dependency ISO C23 library for content-addressed asset
transfer. Every object and every byte buffer is caller-owned; the library
performs no heap allocation. It provides deterministic 64-bit FNV-1a chunk
manifests, verified out-of-order assembly, rarest-first peer selection, and a
bounded pinned LRU cache. FNV-1a detects accidental corruption; it is not a
cryptographic authentication mechanism.

## Manifest and transfer

Chunk sizes range from 64 through 65,536 bytes, with at most 1,024 chunks.
`zdel_manifest_init` records the whole-asset digest, each chunk digest, exact
chunk count, and final chunk length. Empty assets have no chunks. Exact
multiples have a full final chunk, not a zero-length tail.

`zdel_transfer_init` borrows a manifest and an output buffer of at least the
asset length. `zdel_transfer_accept` checks the index, exact chunk length,
and chunk digest before writing. Out-of-order arrival is expected. Corrupt,
short, oversized, duplicate, and out-of-range pieces do not overwrite an
already verified piece. Once all bits arrive, the complete output must also
match the whole-asset digest before `complete` becomes true.

## Scheduling

Each peer supplies an availability bitset, RTT, failure count, and busy/banned
flags. `zdel_pick_next` ignores received chunks, chunks already in flight,
and unavailable peers. It chooses the missing chunk offered by the fewest
eligible peers, breaking rarity ties by lowest chunk index. It then chooses
the offering peer with the lowest `RTT + 250 ms * failures`, breaking score
ties by lowest peer index. All peer lists and bitsets are bounded.

## Verified cache

`zdel_cache` has at most 16 fixed slots and a caller-selected byte budget.
Insertion verifies that the supplied bytes match their asset digest. If space
is needed, the least-recently-used unpinned slot is evicted; equal recency is
resolved by lowest slot index. Pinned entries are never evicted. Failed
insertions leave the original cache unchanged. Cached data remains in
caller-owned buffers and must stay alive and unchanged while cached.

## Demo and verification

The demo transfers a 200-byte, four-chunk asset through three peers using the
scheduler. It injects one corrupt chunk, reports its clean rejection, retries
with verified bytes, completes out of order, and stores the result in the
cache.

```sh
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude \
  src/zdelivery.c tests/test_zdelivery.c -o /tmp/test_zdelivery
/tmp/test_zdelivery

clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude \
  src/zdelivery.c app/main.c -o /tmp/zdelivery_demo
/tmp/zdelivery_demo

gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zdelivery.c tests/test_zdelivery.c -o /tmp/test_zdelivery_gcc
/tmp/test_zdelivery_gcc

gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zdelivery.c app/main.c -o /tmp/zdelivery_demo_gcc
/tmp/zdelivery_demo_gcc
rm -f /tmp/test_zdelivery /tmp/zdelivery_demo \
  /tmp/test_zdelivery_gcc /tmp/zdelivery_demo_gcc
```

Tests cover digest vectors, manifest bounds and overflow, tail lengths,
out-of-order arrival, every rejection class, whole-asset verification,
rarest-first and penalty scheduling, pin protection, LRU order, byte budgets,
cache rollback, empty assets, and clock exhaustion.

## License

Apache-2.0. See `LICENSE`.
