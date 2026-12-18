<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Pure C23 Asset Vault (`~/.z23/assets`) & Host Hygiene

Z23 keeps game assets (3D `.glb` models, textures, audio, reference kits) and
host garbage collection 100% native ISO C23 — zero shell wrappers and zero Python.

## 1. Protected Content-Addressed Asset Vault (`~/.z23/assets`)

Default vault root: `$ZCL_ASSET_VAULT_DIR` if set (absolute), otherwise
`$HOME/.z23/assets` (`%USERPROFILE%\.z23\assets` on Windows), mode `0700`.

```
~/.z23/assets/
├── blobs/<hh>/<sha3_64>         immutable SHA3-256 blobs (streamed, deduplicated)
├── manifests/<collection>.json  canonical z23.asset_vault.manifest.v1 + blobmerkle root
├── peers/<peer>.json            verified z23.asset_vault.peer.v1 replica receipts
└── telemetry.json               atomic z23.asset_vault.telemetry.v1 swarm metrics
```

### Properties
- **Hard-protected by native C23 `ops.host.gc`:** `.z23/assets` is listed in
  `tools/command/host_gc_paths.c` (`k_hg_protected[]`), so host GC refuses to
  touch it directly, via `..`, or via symlinks.
- **No 64 MiB package cap:** Files are streamed in 64 KiB chunks through
  `sha3_256` and published via atomic no-clobber staging
  (`platform_private_file_publish_no_clobber`).
- **Canonical Merkle roots:** Every collection manifest commits its sorted
  `(path, blob_sha3)` list with `bmerk_root()` (`platform/modules/blobmerkle`).
- **Fleet redundancy tracking:** Each peer records a verified
  `z23.asset_vault.peer.v1` receipt. `ops.storage.assets.status` counts
  replicas whose `merkle_root` matches bit-for-bit and flags any collection
  with `replicas < min_replicas` (default `2`).

### Native C23 Commands

```bash
# Ingest a game asset collection into ~/.z23/assets
z23 ops storage assets ingest --collection=northline-snowplow --source=/abs/path

# Deep SHA3-256 + blobmerkle verification of all collections
z23 ops storage assets verify --deep=true

# Check local storage and fleet replication factor (default min_replicas=2)
z23 ops storage assets status --min_replicas=2

# Structured health audit: status healthy | degraded | critical, with an issues[] list
# --probe_peers=true also pings every receipt that names an endpoint
z23 ops storage assets health --min_replicas=2 --stale_hours=24 --probe_peers=true

# Live fleet catalog: reachability, round-trip time and inventory of every swarm seeder
z23 ops storage assets catalog --peers=seed1.example:22330,seed2.example:22330

# Record this host's verified replica receipt for peer exchange;
# --endpoint advertises where this holder serves the swarm
z23 ops storage assets record-peer --peer=node-a --host=node-a.example \
  --endpoint=node-a.example:22330

# Verify and materialize a collection cleanly into a game directory
z23 ops storage assets materialize --collection=northline-snowplow --out=/abs/out

# Run a standalone loopback seeder for ad-hoc testing
z23 ops storage assets serve --bind=127.0.0.1 --port=0 --port_file=/abs/port

# Multi-peer parallel striped P2P swarm download (with automatic corrupt-peer failover)
z23 ops storage assets pull --collection=northline-snowplow \
  --peers=seed1.example:22330,seed2.example:22330 --workers=4 --out=/abs/out
```

### P2P Swarm Distribution (`serve` / `pull`)

The asset swarm seeder runs inside the Z23 node service. Public listening
mainnet nodes auto-enable it when the resolved vault has a `manifests/`
directory. The default vault is `~/.z23/assets`. Private, loopback-only, and
onion-only nodes, research networks, and the soak, dev, and test lanes skip
auto-enable.
Set `-assetswarm=1 -assetswarmport=22330` to enable it explicitly, or use
`-assetswarm=0` or `-noassetswarm` to turn it off. Set `-assetswarmvault` to
an absolute path to override the vault. The default bind is `0.0.0.0`.
Private, loopback-only, and onion-only nodes use `127.0.0.1` by default and
require a loopback `-assetswarmbind`. Both `-confine` modes disable the
seeder because their syscall profiles omit the lock used by telemetry.
A vault or bind failure logs a warning and the node continues booting.
<!-- claim: symbol-present boot_asset_swarm_register_node engine/composition/src/boot_asset_swarm.c # optional node seeder policy and flags -->
<!-- claim: symbol-present ZCL_SERVICE_OPTIONAL engine/composition/src/boot_asset_swarm.c # a failed seeder startup leaves the node running -->

Use standalone `ops.storage.assets.serve` for ad-hoc runs and testing. Both
entry points serve assets read-only over the framed `Z23A` v1 protocol with up
to 64 concurrent clients and 256 KiB chunk reads. For a standalone ephemeral
listener, use `--port=0 --port_file=<path>`. `ops.storage.assets.pull`
probes all `--peers` with `PING`, verifies the canonical `blobmerkle` manifest root,
skips blobs already present locally (instant dedup resume), stripes missing blobs
across healthy peers in parallel, verifies every blob's SHA3-256 before atomic
`publish_no_clobber`, fails over automatically if any peer drops or returns corrupt
bytes, and records live metrics (`last_pull_mbps_x100`, `last_pull_p95_chunk_ms`,
`failovers`, `corrupt_rejections`, `served_bytes`, `fetched_bytes`) to
`<vault>/telemetry.json`.
<!-- claim: symbol-present zcl_native_handle_ops_storage_assets_serve tools/command/ops_storage_assets_swarm.c # the read-only swarm seeder -->
<!-- claim: symbol-present zcl_native_handle_ops_storage_assets_pull tools/command/ops_storage_assets_swarm.c # the multi-peer striped downloader -->

### Peer endpoints, live catalog and reachability probing

A peer receipt (`z23.asset_vault.peer.v1`) may carry the holder's swarm
address as an optional `"endpoint"` string in `host:port` form.
`ops.storage.assets.record-peer --endpoint=<host:port>` writes it; a holder
that names none is still a valid replica, only never probed. The loader keeps
the field only for a non-empty endpoint that fits it (under 256 bytes), so an
absent, empty or oversized endpoint leaves the holder unprobed rather than
guessed at.
<!-- claim: symbol-present av_load_peers tools/command/ops_storage_assets_io.c # loads each receipt and the endpoint it names -->

`ops.storage.assets.catalog` answers the fleet question: it probes explicit
`--peers`, or discovers them from `ZCL_ASSET_SWARM_PEERS`, the vault's peer
receipts, or `z23.sh:22330`, and reports per-peer reachability, round-trip
time and inventory. Each collection row names one root with its number of
hosting peers; conflicting roots get separate rows and count as one conflict
per collection name. Pass `--cursor` with the returned `next_cursor` for
further rows.

`ops.storage.assets.health --probe_peers=true` checks this node's own
receipts against the live fleet. For every receipt that names an endpoint it
sends one bounded `Z23A` ping (in receipt order, each under the swarm's 5 s
deadline) and adds `peer_probes[]` to the reply, one
`{peer, endpoint, reachable, rtt_ms, collections, blobs}` row per probe; a
holder that does not answer has null measurements, never zero. Without the
flag, or when no receipt names an endpoint, `peer_probes` is an empty array
and nothing is dialed. The audit still writes nothing. The pings run one
after another, so a silent holder costs its whole deadline and a probing audit
outruns the leaf's fast budget; the reply says so with `budget_exceeded`.
<!-- claim: symbol-present av_swarm_ping_peer tools/command/ops_storage_assets_health.c # the one bounded ping behind each probe row -->

Probing raises two issues, each with its remedy:

- `ASSET_PEER_UNREACHABLE`, one row per holder that did not answer. It is
  critical when the probes leave fewer than two reachable holders while at
  least two receipts named endpoints and `min_replicas` is 2 or more; any
  other silent holder is a warning.
- `ASSET_PEER_HIGH_LATENCY`, a warning for a holder that answered slower than
  500 ms.
<!-- claim: symbol-present ASSET_PEER_UNREACHABLE tools/command/ops_storage_assets_health.c # the silent-holder issue -->
<!-- claim: symbol-present ASSET_PEER_HIGH_LATENCY tools/command/ops_storage_assets_health.c # the slow-holder issue -->

### Health audit and the Command Center card

`ops.storage.assets.health` is a READ leaf: it audits the vault and repairs
nothing. It checks the manifests directory and host-GC protection, free disk
against `disk_warn_gib` and `disk_crit_gib`, each collection's blobs and
merkle root, fleet replicas against `min_replicas`, peer receipt root drift
and staleness against `stale_hours`, and the live swarm counters in
`<vault>/telemetry.json`. The reply is a `z23.asset_vault.health.v1` document:
`status` is `healthy`, `degraded` (warnings only) or `critical`, `issues[]`
lists `{severity, code, collection, message, remedy}`, `peer_probes[]` holds
the reachability rows described above, and `_health.ok` is true only for a
`healthy` audit.
<!-- claim: symbol-present zcl_native_handle_ops_storage_assets_health tools/command/ops_storage_assets_health.c # the read-only audit handler -->
<!-- claim: symbol-present z23.asset_vault.health.v1 tools/command/ops_storage_assets_health.c # the reply schema -->

The `/wallet/node` Command Center shows the same picture live: it reads the
node's vault receipts directly (manifests, peer receipts, `telemetry.json`)
into a "P2P Asset Vault & Swarm Health" card and writes nothing. The page
never opens a socket, so live reachability stays with
`ops.storage.assets.health --probe_peers=true`. The card holds:

- a status badge (`Healthy`, `Degraded`, `Critical`) with the vault path;
- the storage counts: collections, unique blobs, stored bytes and free space;
- **Fleet Replicas** (the replica floor, peer receipt count and
  under-replicated collections) and **Host GC** protection;
- **Swarm Telemetry** for the last pull: `X.XX Mbps`, `p95 N ms` chunk
  latency, `N pull(s), M failed`, bytes served in chunks, bytes fetched,
  failovers, corrupt rejections, and serve errors once any are recorded;
- **FLEET ASSET HOLDERS**, one row for each of the first eight peer receipts:
  peer, endpoint (or host when the receipt names no endpoint), collection
  count, freshness (`Xm ago`, `Xh ago`, `stale, Xh ago`, `undated`) and a
  status pill (`OK`, `STALE`, `DRIFT`; drift outranks staleness);
- **ACTIVE HEALTH ISSUES**, each with severity, code, collection, message and
  the same `Remedy:` the audit gives for that finding.
<!-- claim: symbol-present asset_vault_section contexts/explorer/views/templates/node-page.chtml # the card's slot on the page -->
<!-- claim: symbol-present render_node_asset_vault_section contexts/wallet/controllers/src/wallet_view_node.c # the bounded read-only vault scan -->
<!-- claim: symbol-present wv_render_asset_vault_section contexts/wallet/views/src/wallet_view_node_view.c # the card renderer -->
<!-- claim: symbol-present wv_av_holders contexts/wallet/views/src/wallet_view_node_view.c # the holder table renderer -->
<!-- claim: symbol-present wv_av_record_holder contexts/wallet/controllers/src/wallet_view_node.c # fills one holder row from a receipt without a socket -->

## 2. Native C23 Host Hygiene (`ops.host.gc`)

Run dry-run or apply directly through Z23's pure C23 GC engine:

```bash
z23 ops host gc --apply=false
z23 ops host gc --apply=true --land_pool=true
```

- Default pools cover `~/github/.z23p`, `/dev/shm/z23p`,
  `~/.cache/neon-worktrees` (when present), and `<state>/land-remote`
  (queue-gated so `queued`/`inflight` rows are never touched).
- Dirty worktrees, locked worktrees, live `/proc`-occupied directories, and all
  protected trees (`~/.zclassic*`, `~/.z23/assets`, `~/wallet_backups`,
  `~/.zcash-params`, `~/.ssh`, `~/.config/zclassic23`) are always refused by name.
