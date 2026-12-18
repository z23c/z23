# zhotload

`zhotload` is an ISO C23 live-world asset revision manager. It uses only
caller-owned arrays: logical slots, retained revisions, staged candidates and
dependency records. It starts no threads, loads no code and performs no heap
operations. The caller supplies and validates content bytes; the manager tracks
their 32-byte digest and byte size.

## Registry and transactions

A logical `asset_id` owns a generational slot. Lookup returns its active
revision, digest, size, generation, pin count and in-flight reader count. A
reader or pin handle names the exact revision, so it remains valid for release
after the slot advances. Acquire and pin reject a stale generation. Generation
exhaustion, reference-count exhaustion and capacity exhaustion fail before
active state changes.

One manager has at most one transaction:

1. `zhotload_tx_begin` clears the staging area.
2. `zhotload_stage` copies a candidate and its dependencies. Duplicate assets,
   duplicate retained revision identifiers, malformed references and full
   staging storage are rejected without applying the candidate.
3. `zhotload_tx_validate` resolves every dependency against the proposed world.
   A reference names an exact asset revision and content digest. Dependencies
   on other staged candidates work in any stage order. The callback then sees
   candidates in ascending asset order. A missing or mismatched dependency, or
   a rejected candidate, aborts the entire transaction.
4. `zhotload_tx_commit` runs at a caller-selected safe frame boundary. Frame
   and fence values must strictly increase. It preflights every required slot,
   revision record and generation before changing any active entry, then swaps
   all candidates together.
5. `zhotload_tx_abort` discards all staged work. Staging, validation failure and
   abort never alter active slots, retained revisions or the active-world
   digest.

The callback and all public calls run under external synchronization. During
validation, mutating calls on the same manager return `ZHOTLOAD_ERR_STATE`.
Callbacks must return normally. Input and output objects must not alias
manager-owned arrays. Metadata is copied, so caller candidate and dependency
arrays may be reused after each stage call.

## Retirement, health and rollback

Replacement marks the prior revision retiring at the commit frame and fence.
Its slot retains it as the one-step health fallback. A subsequent commit for
the same asset accepts the older fallback implicitly. Use `zhotload_accept`
after a successful runtime health check to release that fallback explicitly.

`zhotload_complete_fence` accepts a monotonic value no greater than the latest
issued fence. A future value or a backwards value is rejected without changing
retained state. Once the fallback hold is released, a retiring revision is
reclaimed only when both conditions hold:

- completed fence is at least its retirement fence;
- its reader and pin counts are both zero.

Release and unpin also attempt collection. Thus fence completion alone cannot
retire memory still used by a reader, and dropping the last reader cannot
retire memory ahead of the fence.

After a failed runtime health check, `zhotload_rollback` restores the exact
prior active revision at a new frame boundary and clears the fallback. The
rejected revision becomes retiring with the new fence. A second rollback is
rejected until another commit creates a new fallback. Restoring the prior
active content restores the prior table digest. Rollback preserves outstanding
readers and pins. Each count retains its release generation until it reaches
zero. Acquire and pin always require the current slot generation.

## Deterministic digest

`zhotload_table_digest` is FNV-1a-64 over a canonical ascending-asset encoding
of active asset identifiers, revision identifiers, content digests and byte
sizes. Integers use little-endian bytes. Addresses, array order, capacities,
generations, fences and transient counts are excluded. It is a repeatable
content fingerprint, not an authentication mechanism.

## Build from the package directory

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zhotload.c src/transaction.c src/lifetime.c \
  tests/test_zhotload.c -o test_zhotload
./test_zhotload
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zhotload.c src/transaction.c src/lifetime.c app/main.c -o demo
./demo
```
