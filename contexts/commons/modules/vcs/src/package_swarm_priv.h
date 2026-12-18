/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_swarm_priv — engine internals shared by package_swarm_node.c
 * (scheduler, serve, accounting) and package_swarm_complete.c
 * (COMPLETE + immediate ANNOUNCE). Not a public header. */

#ifndef ZCL_VCS_PACKAGE_SWARM_PRIV_H
#define ZCL_VCS_PACKAGE_SWARM_PRIV_H

#include "vcs/package_swarm_node.h"

#include "vcs/package_manifest.h"
#include "vcs/package_public_shape.h"
#include "vcs/package_store.h"

#include "package_store_priv.h"

#include "util/log_macros.h"

#include <pthread.h>
#include <string.h>

#define SWARM_DL_INFLIGHT_MAX 32u
#define SWARM_MANIFEST_CHUNK UINT32_MAX
#define SWARM_MANIFEST_DISCONNECT_RETRIES 8u
#define SWARM_US_PER_SECOND UINT64_C(1000000)
#define SWARM_TIMEOUT_US (VCS_SWARM_REQUEST_TIMEOUT_TICKS * SWARM_US_PER_SECOND)
#define SWARM_HEDGE_WINDOWS (2u * VCS_SWARM_MAX_PEERS)

enum vcs_swarm_fetch_result vcs_swarm_fetch_internal(
    struct vcs_swarm_engine *engine, const uint8_t package_root[32],
    int64_t day, uint64_t now, const uint64_t *provider_peers,
    size_t provider_count, bool restricted, uint64_t maximum_package_bytes,
    bool continuation, const char **rule);

struct swarm_req {
    bool used;
    uint32_t global_chunk; /* SWARM_MANIFEST_CHUNK for the manifest */
    uint64_t peer;
    uint64_t deadline;
    uint64_t issued_us;
    uint64_t dispatch_tick;
    bool dispatch_timed;
    bool dispatched;
    uint64_t predicted_us;
    uint64_t bytes;
    void *lease;
    bool monotonic_timeout;
    bool speculative;
    struct vcs_package_swarm_object want; /* the exact outstanding WANT */
};

struct swarm_tombstone {
    uint64_t id;
    uint64_t peer;
    bool fulfilled; /* fulfilled: replay offence; cancelled: quiet drop */
    /* Only timeout tombstones retain a bounded, exact chunk request.
     * used marks grace eligibility, not an in-flight request slot. */
    struct swarm_req expired;
};

struct swarm_download {
    bool used;
    uint8_t root[32];
    char root_hex[65];
    enum vcs_swarm_download_state state;
    const char *rule; /* static; the named failure when FAILED */
    struct vcs_package_manifest manifest; /* valid when loaded */
    bool manifest_loaded;
    uint32_t total_chunks;   /* flattened coordinate count */
    uint32_t *file_of;       /* global chunk -> manifest file index */
    uint32_t *chunk_of;      /* global chunk -> in-file chunk index */
    uint8_t *have;           /* verified-present bitmap */
    uint64_t *peer_failed;   /* per-chunk bitmask of failed peer slots */
    uint32_t *chunk_attempts;
    uint8_t *hedged;          /* one speculative assignment per plan chunk */
    bool scheduled;
    struct vcs_swarm_object_schedule schedule;
    struct vcs_swarm_chunk_schedule overrides[VCS_SWARM_MAX_SCHEDULED_CHUNKS];
    size_t override_count;
    uint64_t chunk_timeouts, chunk_invalid;
    bool exhausted_chunk_known;
    uint32_t exhausted_chunk, exhausted_attempts;
    uint32_t have_count;
    uint32_t inflight;
    uint64_t manifest_failed_mask; /* peer slots that served a bad manifest */
    uint32_t manifest_attempts;
    uint32_t manifest_disconnects; /* across all providers and reconnects */
    struct swarm_req reqs[SWARM_DL_INFLIGHT_MAX];
    struct swarm_tombstone tombs[VCS_SWARM_TOMBSTONES_PER_DL];
    size_t tomb_pos;
    size_t tomb_count;
    uint64_t fetched_bytes;
    uint64_t requested_bytes;
    uint64_t transferred_bytes;
    uint64_t reused_bytes;
    uint32_t requested_objects;
    uint32_t transferred_objects;
    uint32_t reused_objects;
    uint64_t maximum_package_bytes; /* zero means unbounded */
    int64_t created_day;
    bool provider_restricted;
    uint64_t provider_peers[VCS_SWARM_PROVIDER_MAX];
    size_t provider_count;
};

void vcs_swarm_log_failure(const struct swarm_download *dl, const char *rule);
void vcs_swarm_invalid_chunk(struct swarm_download *dl, uint32_t chunk);
void vcs_swarm_exhaustion_status(const struct swarm_download *dl, struct vcs_swarm_download_status *out);

struct swarm_bundle_progress {
    uint8_t root[32];
    uint64_t chunks;
    bool manifest;
    bool used;
};

struct swarm_peer {
    bool used;
    uint64_t id;
    uint8_t key[33];
    enum vcs_policy_tier tier;
    uint8_t ads[VCS_SWARM_MAX_PEER_ADS][32];
    /* Zero means a live-session ANNOUNCE. A nonzero value is the exact
     * signed-evidence expiry for an offer injected by peer_offer(). */
    uint64_t ad_expires_at[VCS_SWARM_MAX_PEER_ADS];
    size_t ad_count;
    /* Roots WE already announced TO this peer. Immediate repeat calls dedupe;
     * announced_tick permits a bounded retry after a lost queue/wire frame. */
    uint8_t announced[VCS_SWARM_MAX_LOCAL_ANNOUNCES][32];
    uint64_t announced_tick[VCS_SWARM_MAX_LOCAL_ANNOUNCES];
    uint64_t announced_offer[VCS_SWARM_MAX_LOCAL_ANNOUNCES];
    uint64_t announced_at[VCS_SWARM_MAX_LOCAL_ANNOUNCES];
    bool announced_retried[VCS_SWARM_MAX_LOCAL_ANNOUNCES];
    size_t announced_count;
    /* Sliding window over the receiver's hourly unique-root budget: monotonic
     * seconds of the last 64 sends (ring; 512 bytes per peer, so
     * 32 KiB for VCS_SWARM_MAX_PEERS). A send needs the 64th-previous one
     * to be older than the window plus margin. */
    uint64_t ann_ring[VCS_SWARM_MAX_LOCAL_ANNOUNCES];
    bool ann_priority[VCS_SWARM_MAX_LOCAL_ANNOUNCES];
    size_t ann_ring_pos;
    size_t ann_ring_count;
    uint32_t inflight;
    uint64_t queued_bytes, queued_chunk_bytes;
    uint64_t latency_us, error_us, last_assignment;
    uint64_t denied_bytes;
    uint64_t service_rtt_us, goodput_bps;
    uint64_t timeout_penalty_us, last_timeout_us;
    uint64_t burst_start;
    uint32_t burst_count;
    uint64_t announce_start;
    uint32_t announce_count;
    uint64_t seen[VCS_SWARM_SEEN_IDS_PER_PEER];
    size_t seen_pos;
    size_t seen_count;
    uint64_t verified_served;
    uint64_t verified_from;
    bool allowance_exhausted;
    int64_t allowance_week;
    /* Dominant verified transfer with this peer, for dual-signed
     * receipts. One root: the first credited package this session. */
    uint8_t xfer_root[32];
    uint64_t xfer_served;
    uint64_t xfer_fetched;
    struct vcs_swarm_transfer root_xfers[VCS_SWARM_TRANSFER_ROOTS_PER_PEER];
    uint8_t root_xfer_count, root_xfer_next;
    uint32_t root_xfer_evictions;
    struct swarm_bundle_progress bundle_progress[VCS_SWARM_TRANSFER_ROOTS_PER_PEER];
    uint8_t bundle_progress_count, bundle_progress_next;
};

struct swarm_outbound {
    uint64_t peer;
    uint64_t want_id;
    struct swarm_req *pending; /* stable slot until drain or req_finish */
    uint8_t len;
    uint8_t bytes[VCS_SWARM_OUTBOUND_FRAME_MAX];
};

struct swarm_retired_request {
    uint64_t id, peer;
    uint8_t root[32];
    bool fulfilled;
};

/* Direct-mapped public-hosting verdict cache. One announce sweep touches
 * at most VCS_SWARM_MAX_LOCAL_ANNOUNCES roots, so a table that size keeps a
 * full sweep off the verifier while a hot serve root stays resident.
 * Collisions simply reclassify. */
#define VCS_SWARM_PUBLIC_CACHE_SLOTS VCS_SWARM_MAX_LOCAL_ANNOUNCES
struct swarm_public_entry {
    uint8_t root[32];
    uint64_t generation; /* this package's own mutation generation */
    uint64_t epoch;      /* store-wide, only meaningful when dep_scoped */
    enum vcs_package_public_shape shape;
    const char *rule;
    bool dep_scoped;
    bool used;
};

struct swarm_served_receipt {
    bool used;
    uint64_t peer;
    uint64_t serial;
    uint8_t root[32];
    uint8_t peer_prefix[8];
    uint64_t bytes;
    uint64_t at;
};

struct swarm_hedge_window {
    uint64_t window;
    uint64_t verified_bytes, hedge_bytes;
    uint8_t key[33];
    bool used;
};

struct vcs_swarm_engine {
    pthread_mutex_t lock;
    struct vcs_package_store *store; /* borrowed */
    struct vcs_service_book *book;   /* borrowed */
    char zcode_dir[STORE_PATH_MAX];
    bool persist;
    vcs_swarm_score_fn score_fn;
    void *score_ctx;
    struct swarm_peer peers[VCS_SWARM_MAX_PEERS];
    struct swarm_hedge_window hedge_windows[SWARM_HEDGE_WINDOWS];
    struct swarm_download dls[VCS_SWARM_MAX_DOWNLOADS];
    uint64_t next_request_id;
    struct swarm_outbound outq[VCS_SWARM_OUTBOUND_MAX];
    size_t outq_count;
    uint32_t inflight;
    uint64_t last_tick;
    uint64_t dispatch_clock, assignments;
    int64_t schedule_day;
    bool ticked;
    uint64_t monotonic_us, last_tick_us;
    struct package_swarm_budget_ops budget;
    void *budget_ctx;
    unsigned bulk_deficit;
    struct swarm_retired_request retired[VCS_SWARM_GLOBAL_INFLIGHT_MAX * 4u];
    size_t retired_pos;
    /* Touched only by the tick: the disk generation whose catalog refresh was
     * last refused and when, so a persistent refusal is retried once a minute
     * (or as soon as the disk moves again) instead of on every tick. */
    uint64_t refresh_refused_generation;
    uint64_t refresh_refused_at;
    bool refresh_refused;
    /* Single-entry serve cache: the last manifest parsed for serving
     * inbound chunk WANTs, and the public-hosting verdict for that same
     * root. Both are keyed by the store's mutation generation, so a
     * package that completes, gains bytes, or is evicted is reclassified
     * rather than served off a stale decision. */
    uint8_t serve_root[32];
    struct vcs_package_manifest serve_manifest;
    bool serve_loaded;
    struct swarm_public_entry public_cache[VCS_SWARM_PUBLIC_CACHE_SLOTS];
    struct swarm_served_receipt served[VCS_SWARM_SERVED_RECEIPT_CAP];
    size_t served_pos;
    uint64_t served_serial;
    uint64_t served_evicted;
};

/* Reasons a node stays silent toward a peer. Each is logged at most once
 * per window (package_swarm_gate.c), with the repeats folded into a count. */
enum vcs_swarm_drop {
    VCS_SWARM_DROP_NO_STORE,         /* engine has no package store */
    VCS_SWARM_DROP_MANIFEST_UNTRACKED,
    VCS_SWARM_DROP_CHUNK_UNTRACKED,
    VCS_SWARM_DROP_CHUNK_COORDINATE, /* file/chunk index out of range */
    VCS_SWARM_DROP_CHUNK_HASH,       /* expected hash is not the manifest's */
    VCS_SWARM_DROP_CHUNK_MISSING,    /* tracked but the chunk is not held */
    VCS_SWARM_DROP_ANNOUNCE_FULL,    /* session announce inventory is full */
    VCS_SWARM_DROP_COUNT
};

bool vcs_swarm_drop_due(enum vcs_swarm_drop why, uint64_t *suppressed);

/* Sender side of the ANNOUNCE contract (package_swarm_gate.c). The receiver
 * admits 64 new unique roots per hour per session and bans the sender for
 * more. plan returns the announced[] slot `root` may take (append or an
 * evicted entry that is not on `shelf`), or -1 when the session or the hour
 * budget is spent; commit records the send. Caller holds engine->lock. */
int vcs_swarm_announce_plan(struct vcs_swarm_engine *engine,
                            struct swarm_peer *peer, const uint8_t root[32],
                            const struct vcs_package_store_summary *shelf,
                            size_t shelf_n);
void vcs_swarm_announce_commit(struct swarm_peer *peer, int slot,
                               const uint8_t root[32], uint64_t offer, bool priority);
bool vcs_swarm_announce_priority_open(const struct swarm_peer *peer);
void vcs_swarm_announce_pending_done(struct vcs_swarm_engine *engine,
    const uint8_t root[32], uint64_t offer);
bool vcs_swarm_announce_root_due(const struct vcs_swarm_engine *engine,
                                 const struct swarm_peer *peer,
                                 const uint8_t root[32], bool retries);

/* Log one rate-limited drop reason. `fmt` must not end in a period. */
#define SWARM_DROP(why, fmt, ...)                                           \
    do {                                                                    \
        uint64_t drop_suppressed_;                                          \
        if (vcs_swarm_drop_due((why), &drop_suppressed_))                   \
            LOG_WARN("vcs.swarm", fmt " (repeats folded: %llu)"             \
                     __VA_OPT__(,) __VA_ARGS__,                             \
                     (unsigned long long)drop_suppressed_);                 \
    } while (0)

static inline enum vcs_swarm_fetch_result vcs_swarm_cached_fetch_result(
    const struct vcs_package_store_status *status, uint64_t ceiling)
{
    return ceiling > 0 && status->total_bytes > ceiling
        ? VCS_SWARM_FETCH_BYTE_LIMIT : VCS_SWARM_FETCH_ALREADY_COMPLETE;
}

/* Lock held. Implemented in package_swarm_node.c. */
bool peer_advertises(const struct swarm_peer *peer, const uint8_t root[32]);
int vcs_swarm_peer_slot(const struct vcs_swarm_engine *engine, uint64_t peer);
bool vcs_swarm_peer_offers_download(const struct swarm_download *dl,
                          const struct swarm_peer *peer);
uint32_t advertisers_of(const struct vcs_swarm_engine *engine,
                        const struct swarm_download *dl);
bool vcs_swarm_queue_frame(struct vcs_swarm_engine *engine, uint64_t peer,
                           const struct vcs_package_swarm_message *message);
bool vcs_swarm_public_serveable(struct vcs_swarm_engine *engine,
                                const uint8_t root[32], const char **rule_out);
bool vcs_swarm_serve_cache_load(struct vcs_swarm_engine *engine,
                                const uint8_t root[32]);
void vcs_swarm_serve_note_object(struct vcs_swarm_engine *engine,
                                 struct swarm_peer *peer,
                                 const struct vcs_package_swarm_object *want,
                                 bool manifest, uint64_t now);
void vcs_swarm_cancel_outstanding(struct vcs_swarm_engine *engine,
                                  struct swarm_download *dl);
void vcs_swarm_record_delete_dl(struct vcs_swarm_engine *engine,
                                const struct swarm_download *dl);
void vcs_swarm_dl_fail(struct vcs_swarm_engine *engine, struct swarm_download *dl,
             const char *rule);
uint32_t vcs_swarm_dl_inflight(const struct swarm_download *dl);
uint32_t vcs_swarm_global_inflight(const struct vcs_swarm_engine *engine);
uint64_t vcs_swarm_chunk_len(const struct swarm_download *dl, uint32_t chunk);
struct swarm_peer *vcs_swarm_reserve_chunk(struct vcs_swarm_engine *engine,
    const struct swarm_download *dl, struct swarm_peer *original, uint32_t chunk,
    uint64_t bytes, bool timed, void **lease);
void vcs_swarm_tick_verified(struct swarm_peer *peer, const struct swarm_req *req, uint64_t now);
void vcs_swarm_schedule_ready_locked(struct vcs_swarm_engine *engine, int64_t day, uint64_t now);
bool vcs_swarm_issue_want(struct vcs_swarm_engine *engine,
    struct swarm_download *dl, struct swarm_peer *peer, uint32_t chunk,
    uint64_t now, uint64_t predicted_us, bool timed, bool speculative);
void vcs_swarm_cancel_request(struct vcs_swarm_engine *engine,
    struct swarm_download *dl, struct swarm_req *req);
void vcs_swarm_schedule_locked(struct vcs_swarm_engine *engine, int64_t day,
                               uint64_t now);
void vcs_swarm_expire_locked(struct vcs_swarm_engine *engine);
void vcs_swarm_note_timeout(struct vcs_swarm_engine *engine,
                            const struct swarm_req *req);
void vcs_swarm_note_verified(struct vcs_swarm_engine *engine,
    struct swarm_peer *peer, const struct swarm_req *req, uint64_t bytes);
bool vcs_swarm_has_request(const struct swarm_download *dl, uint32_t chunk);
uint64_t vcs_swarm_request_elapsed(const struct vcs_swarm_engine *engine,
                                   const struct swarm_req *req);
const struct vcs_swarm_object_schedule *vcs_swarm_chunk_schedule(
    const struct swarm_download *dl, uint32_t chunk);
bool vcs_swarm_schedule_expired(const struct vcs_swarm_object_schedule *schedule,
                                uint64_t monotonic_us);

/* Implemented in package_swarm_download.c: release, reset, and
 * build of a download's manifest-derived coordinate maps. */
/* Request lifetime helpers; caller holds the engine lock. */
bool vcs_swarm_bitmap_get(const uint8_t *map, uint32_t bit);
void vcs_swarm_bitmap_set(uint8_t *map, uint32_t bit);
bool vcs_swarm_provider_allowed(bool restricted, const uint64_t *allowed,
                                size_t count, uint64_t peer);
/* Returns true when a live WANT had already left the outbound queue. */
bool vcs_swarm_req_finish(struct vcs_swarm_engine *engine,
                          struct swarm_download *dl, struct swarm_req *req,
                          bool tombstone, bool fulfilled);
void vcs_swarm_timeout_grace_clear(struct swarm_download *dl, uint64_t peer);
struct swarm_tombstone *vcs_swarm_find_tombstone(struct swarm_download *dl, uint64_t id);
void vcs_swarm_timeouts_locked(struct vcs_swarm_engine *engine, uint64_t now);
struct swarm_req *vcs_swarm_data_request(struct swarm_download *dl, uint64_t peer,
    uint64_t id, uint64_t now, uint64_t monotonic_us, struct swarm_req *late);

void dl_free_maps(struct swarm_download *dl);
void dl_reset(struct swarm_download *dl);
bool dl_build_maps(struct swarm_download *dl);

/* Lock held. Implemented in package_swarm_complete.c. */
bool vcs_swarm_rebuild_have(struct vcs_swarm_engine *engine,
                            struct swarm_download *dl);
/* May run with or without the engine lock; store is fixed at create. */
enum vcs_swarm_fetch_result vcs_swarm_local_complete_result(
    struct vcs_swarm_engine *engine, const uint8_t package_root[32],
    uint64_t maximum_package_bytes);
/* Lock held. */
void vcs_swarm_complete_download(struct vcs_swarm_engine *engine,
                                 struct swarm_download *dl);

/* Lock NOT held. Implemented in package_swarm_complete.c. Admission for a
 * provider-restricted fetch before any state is registered: OK when at
 * least one nonzero authenticated handle is named; BAD_INPUT for a
 * malformed set; otherwise ALREADY_COMPLETE (or BYTE_LIMIT) only for a
 * complete, possession-proven local copy of the exact root, else
 * NO_PROVIDER. Never registers work or queues a frame. */
enum vcs_swarm_fetch_result vcs_swarm_restricted_precheck(
    struct vcs_swarm_engine *engine, const uint8_t package_root[32],
    const uint64_t *provider_peers, size_t provider_count,
    uint64_t maximum_package_bytes);

/* Lock NOT held. Implemented in package_swarm_refresh.c. Rebuilds the store
 * catalog when another writer advanced the on-disk generation; a refused
 * refresh is retried once a minute or when the generation moves again. */
void vcs_swarm_refresh_moved_store(struct vcs_swarm_engine *engine,
                                   uint64_t now);

#endif /* ZCL_VCS_PACKAGE_SWARM_PRIV_H */
