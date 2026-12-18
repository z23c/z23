/* Copyright 2026 Rhett Creighton
 *
 * Wallet node-page view — the peer table and the P2P asset vault card for
 * /wallet/node. The controller fetches the peer rows and the vault facts
 * through read-only seams, packs them into the structs below, and delegates
 * the HTML assembly here. */

#ifndef ZCL_VIEWS_WALLET_VIEW_NODE_VIEW_H
#define ZCL_VIEWS_WALLET_VIEW_NODE_VIEW_H

#include "ports/wallet_view_port.h"

#include <stddef.h>
#include <stdint.h>

/* Render the node-page peer table into the caller-owned `out` buffer
 * (size `outmax`). `peers` is the fetched peer rows (`n` of them, may be
 * 0 → "Connecting to network..." row). Returns bytes written. */
size_t wv_render_peer_table(char *out, size_t outmax,
                             const struct wallet_view_peer_row *peers, int n);

/* ── P2P asset vault card ──────────────────────────────────────────
 * What the controller observed in this node's asset vault: the storage
 * counts, the replica and peer picture, the swarm telemetry counters and the
 * issues that picture raises. `issues` holds the first `issues_listed` of
 * `issue_count`, critical before warning. */

#define WV_ASSET_VAULT_ISSUE_MAX 8
#define WV_ASSET_VAULT_PEER_MAX 8
#define WV_ASSET_VAULT_TEXT_MAX 160
#define WV_ASSET_VAULT_PATH_MAX 256
#define WV_ASSET_VAULT_CODE_MAX 48
#define WV_ASSET_VAULT_NAME_MAX 72
/* Capacity of the buffer the card renders into: a card with every holder
 * row and every issue row filled to its widest plain text fits. A smaller
 * buffer makes wv_render_asset_vault_section refuse the whole card rather
 * than truncate it. */
#define WV_ASSET_VAULT_CARD 16384

enum wallet_view_asset_vault_state {
    WV_ASSET_VAULT_ABSENT = 0, /* no vault directory on this machine */
    WV_ASSET_VAULT_HEALTHY,
    WV_ASSET_VAULT_DEGRADED,
    WV_ASSET_VAULT_CRITICAL
};

struct wallet_view_asset_vault_issue {
    char severity[16]; /* "critical" or "warning" */
    char code[WV_ASSET_VAULT_CODE_MAX];
    char collection[WV_ASSET_VAULT_NAME_MAX];
    char message[WV_ASSET_VAULT_TEXT_MAX];
    char remedy[WV_ASSET_VAULT_TEXT_MAX]; /* the operator's next step */
};

/* One fleet holder as its peer receipt describes it. `endpoint` is the
 * holder's swarm "host:port" when the receipt names one, else "". */
struct wallet_view_asset_vault_peer {
    char name[WV_ASSET_VAULT_NAME_MAX];
    char host[WV_ASSET_VAULT_NAME_MAX];
    char endpoint[WV_ASSET_VAULT_NAME_MAX];
    int collection_count;
    int64_t age_seconds; /* <0 if missing timestamp */
    int stale;
    int drifted;
};

struct wallet_view_asset_vault_status {
    enum wallet_view_asset_vault_state state;
    char vault[WV_ASSET_VAULT_PATH_MAX];
    int protected_by_host_gc;
    int collection_count;
    int64_t unique_blobs;
    int64_t dedup_blob_bytes; /* <0 when the blob store was not measured */
    int64_t disk_free_bytes;  /* <0 when unavailable */
    int peer_count;
    int min_replicas;
    int under_replicated_count;
    int issue_count;
    int issues_listed;
    struct wallet_view_asset_vault_issue issues[WV_ASSET_VAULT_ISSUE_MAX];
    /* The first WV_ASSET_VAULT_PEER_MAX peer receipts, in directory order;
     * `peer_count` still counts every receipt the scan read. */
    int peer_rows_count;
    struct wallet_view_asset_vault_peer peer_rows[WV_ASSET_VAULT_PEER_MAX];
    /* Swarm telemetry; has_telemetry stays 0 until a valid telemetry.json
     * exists, so an unrecorded counter is shown as absent, never as zero. */
    int has_telemetry;
    int64_t served_chunks, served_bytes, served_manifests, serve_errors;
    int64_t pulls_total, pulls_failed, fetched_blobs, fetched_bytes;
    int64_t failovers, corrupt_rejections, last_pull_mbps_x100;
    int64_t last_pull_p95_chunk_ms;
    int64_t last_pull_at, last_serve_at;
};

/* Render the "P2P Asset Vault & Swarm Health" card into the caller-owned
 * `out` buffer (size `outmax`). A NULL `st` or an ABSENT status renders the
 * "Not Configured" card. Returns bytes written, or 0 with an empty `out`
 * when the capacity is too small. Every text field is HTML-escaped here. */
size_t wv_render_asset_vault_section(char *out, size_t outmax,
                                     const struct wallet_view_asset_vault_status *st);

#endif /* ZCL_VIEWS_WALLET_VIEW_NODE_VIEW_H */
