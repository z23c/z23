<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->
# Generic Merkle Mountain Belt

A standalone C23 implementation using only libc and `platform/modules/sha3`.
It provides canonical power-of-two mountains, constant-size-state cached
suffix-bag roots, inclusion proofs, bottom-up Steiner multi-proofs, and
append-only consistency proofs. The tree owns an append-only in-memory node
store; callers retain leaf data and hashes.

## Build and test

```sh
make test-mmb
```

The public interface is `include/mmb/mmb_generic.h`. All hash domains are
SHA3-256 with one-byte tags. Internal nodes commit to their height, and the
suffix bag commits to the total leaf count. Multi-proofs accept at most 64
sorted, unique leaf indices. Proof structures are fixed-size and caller-owned.
SHA3-256 has a 136-byte Keccak sponge rate. With the one-byte domain tag and
SHA3 padding, compact leaves of at most `ZCL_MMB_MAX_INLINE_LEAF` (134) bytes
fit in one permutation; longer leaves are hashed normally across multiple blocks.

No OpenSSL, SQLite, node, consensus, or engine dependency is used.
