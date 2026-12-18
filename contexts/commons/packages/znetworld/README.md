# znetworld

Caller-owned C23 region arbitration with HASH_PQ_ONLY content verification.
The package has no network, storage, wallet, custody or consensus hooks.
The host authenticates peer IDs, authorizes initialization and grant changes,
serializes access and persists the authoritative records. Treat fields as
read-only. Use disjoint live buffers for all arguments. Zero IDs are invalid.

## Entity transfer

Initialize a new entity once with `znw_own`. Route all writes and transfers
for that entity to one authoritative record. Supply measured penetration
into the destination in the same spatial units as the positive margin.
`znw_offer` freezes writes once penetration reaches the margin. Reversing
direction requires crossing the margin on the other side. The destination
acknowledges the frozen state with its peer, region and current epoch.
The original owner commits once, changing the owner and incrementing the
epoch. A lost acknowledgment leaves the record frozen until acknowledgment
and commit. Never initialize a second writable copy during a partition.
The host must fence disconnected replicas and retain epochs across restarts.

## Snapshot pacing

Use one link per peer. Rates named bps are bytes per second, with a minimum
of 60. Accrue `tick_bytes` on a fixed 60 Hz simulation clock, rounded down.
Send at the separate 5–60 Hz snapshot cadence and discard unused credit
after each send to limit bursts. Sample RTT in milliseconds (0–60000) and
loss as a fraction (0–1). RTT and loss use weight 1/8 after initialization.
Jitter tracks absolute RTT deviation with weight 1/4. Loss of 2% or more,
RTT of at least 250 ms, or an increase above 40 ms plus twice prior jitter
cuts both rates by a quarter. Clean samples restore one Hz and a fixed
byte increment until the configured ceilings.

## Regional edits

Open one world per region. Grant up to 256 peers individual capability
masks with `znw_permit`. A zero mask revokes access. Replacing any grant
clears its verified root. A viewing peer can sync one root at a time.
Supply the expected SHA3-256 root from trusted metadata and the complete
nonempty asset bytes to `znw_sync`. The host bounds transfers. A spawn or
publication requires that verified root. Other operations verify any
nonzero reference. Hold the batch on ZNW_ERR_ASSET and retry after sync.

Gather up to 64 concurrent edits for one base revision before calling
`znw_apply`. Each operation is a single edit permission and replaces a cell
in the 64-cell region. Duplicate peer and sequence pairs, stale revisions
and invalid edits reject the entire batch. The greatest (peer ID, sequence)
wins each cell. One successful batch advances the revision once. Replicas
must agree on batch membership. Later submissions need a new base.

`znw_digest` hashes region and revision followed by each cell in index order.
Each cell contributes base revision, peer, sequence, operation, value and
32 root bytes. Integers are unsigned 64-bit little-endian. Local grant and
sync state are excluded. See app/main.c for handoff, pacing and terrain edits.
