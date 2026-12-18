# zworldjoin

Allocation-free multiplayer late-join, authoritative reconciliation, prioritized updates, region handoff, and reconnect recovery for ISO C23.

## Model

A publisher freezes a baseline at the current world tick. Each baseline chunk is a bounded packet containing one quantized entity record, its stable entity id, region id, snapshot tick, and slot. A checksum covers the complete chunk header and payload. Chunks may arrive in any order. Once every chunk has validated, the client applies decodable buffered deltas and publishes the resulting world in one transition to `ZWORLDJOIN_SYNCHRONIZED`.

Every delta references the frozen baseline rather than the previous network packet. This makes buffered and reconnect deltas independent of packet loss and permits deterministic tick ordering. A publisher uses the area-of-interest scheduler for each observer and tracks each entity's last-sent pose. An entity omitted by the bandwidth cap retains that pose instead of returning to its join baseline. Baseline and delta packets share the `ZWORLDJOIN_MAX_PACKET` bound.

The client owns its prediction history. An authoritative pose at an acknowledged tick is compared with the predicted history using the configured epsilon. Divergence replaces the acknowledged state, replays unacknowledged inputs with the caller's deterministic step function, and either interpolates the displayed state over six ticks or snaps past the configured threshold.

Region ownership uses offer, acknowledgment, and commit. Acknowledgment checks the target, region, and epoch; commit updates both client and publisher region tables. The baseline, world tick, and entity slots remain intact throughout handoff. Disconnect reserves the original session slot with a single-use token. A valid reconnect inside the grace window keeps the baseline and entity slots; only newer deltas are required. Expiry releases the session reservation and requires a fresh join.

## Storage and failure behavior

The caller owns `zworldjoin_client`, `zworldjoin_publisher`, the session lobby, packet buffers, and simulation state. No package function allocates heap storage or retains temporary packet pointers. Capacities are fixed by `ZWORLDJOIN_MAX_ENTITIES`, `ZWORLDJOIN_DELTA_DEPTH`, and `ZWORLDJOIN_MAX_PACKET`.

The baseline streams up to 256 entities in single-entity chunks of at most 85 bytes. A cumulative delta can carry all 256 changed poses, with a maximum logical size of 8,468 bytes at 30-bit position and velocity precision. Supply a smaller capacity when the delta fits the transport payload budget. For larger deltas, the transport must deliver the complete logical packet, for example by segmenting and reassembling it before calling `zworldjoin_accept_delta`. Publishing returns false when the delta exceeds the supplied capacity.

Functions reject checksum failures, inconsistent baseline metadata, duplicate chunks or ticks, stale deltas, foreign baseline epochs, full buffers, invalid tokens, and expired reservations. Baseline chunks authenticate and decode before changing client state. A baseline with duplicate entity ids enters `ZWORLDJOIN_ERROR`. During join, the client discards buffered deltas that fail to decode. Reconnecting after a partial baseline discards the old chunks and buffered deltas so a fresh baseline can start.

## Acceptance scenario

The app and test share `app/scenario.h`. The scenario runs 16 moving entities in two regions for 120 ticks, joins a second player, streams a multi-packet baseline under a 96-byte packet limit while advancing the world, and checks quantized bit-exact convergence. The 72-byte AOI budget limits refreshes to one entity per tick in this scenario. Baseline-relative packets encode entities whose last-sent poses differ from the baseline. The scenario verifies that an entity awaiting a refresh holds its last pose and catches up on the next tick. It then injects prediction divergence, verifies two-input replay and smooth correction, exercises a large-error snap, commits a region 1 to region 2 handoff, and recovers 30 missed ticks after reconnect without a second baseline or duplicate player slot. Negative tests cover damaged and duplicate chunks, foreign epochs, invalid tokens, and reconnect attempts after grace expiry.

The test compares the final canonical `uint64_t` digest with its pinned golden value. The digest covers quantized world state, entity ids and regions, ticks, reconciliation activity, handoff state, and reconnect counters.

```sh
./build/bin/z23-capsule check zworldjoin --root=.
```
