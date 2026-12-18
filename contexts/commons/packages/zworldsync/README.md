# zworldsync

Incremental peer-to-peer world content synchronization with verified staging and atomic revision activation.

## Model

A revision's trusted SHA3-256 root binds its ID, the chunk Merkle tree, the canonical asset dependency graph, and the asset range records in manifest order. Each Merkle leaf binds the SHA3-256 chunk ID, byte offset, byte length, and swarm scheduling digest. Each graph node's content hash must equal SHA3-256 of the concatenated chunk IDs in its range. Use `zworldsync_revision_root` to compute the root when producing a manifest. Revisions must retain the same asset set.

All objects and arrays are caller-owned. The caller supplies cache storage, hotload storage, graph storage, peer availability, and a `zworldsync_workspace`. Serialize all access to the synchronizer, cache, and hotload manager, including hotload readers. Keep revision manifests immutable while in use and let the synchronizer manage the pins for its revision chunks.

## Synchronization

1. Initialize `zworldsync` with the cache, hotload manager, and workspace.
2. Call `zworldsync_begin` with the active and target revisions plus peer descriptors. It verifies both manifests and checks the active manager state. Verified cache hits are pinned. Corrupt cache entries are evicted and scheduled for retrieval if the target needs them.
3. Call `zworldsync_schedule`, issue its requests, and pass each response to `zworldsync_deliver`. Replan after each response. A corrupt response bans its sender and leaves the chunk eligible for an honest peer.
4. When scheduling returns no requests, call `zworldsync_activate`. Activation verifies the target cache, validates dependencies, and rechecks the live table before committing all changed assets in one hotload transaction. On success it unpins chunks exclusive to the superseded revision.
5. Call `zworldsync_rollback` to restore the prior revision while its chunks and hotload fallbacks are still available. Rollback preflights every fallback and switches the retained assets under caller serialization at the supplied frame and fence.

The target chunk table must contain unique, nonempty chunks, and each chunk must belong to exactly one asset. The workspace needs one request, missing-ID, and Merkle-work entry per chunk; one topology and changed-asset entry per asset; and one dependency entry per graph arc.

`zworldsync_digest` returns a deterministic fingerprint of synchronization progress, peer bans, target content, and the active hotload table. It is a regression and health fingerprint, not a content authentication primitive.
