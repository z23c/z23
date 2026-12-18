/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_store — the node's local content-addressed ZCODE package store
 * (slice 2: LOCAL STORE ONLY — no P2P, no RPC spend, no reward credit).
 * Hosting is disabled by default and gated on -packagehost=1; the store
 * never compiles, executes, installs, or publishes what it holds.
 *
 * Layout under <datadir>/zcode/:
 *   manifests/<root-hex>        committed content.v2 manifest wire; the
 *                               package's existence record
 *   releases/<release-id-hex>   accepted signed release envelope wire
 *   recipes/<recipe-root-hex>   validated declarative build recipe wire
 *                               (slice 5; committed by the envelope's
 *                               recipe_root)
 *   attestations/<id-hex>       signed external-verifier attestation wire
 *                               (slice 6; committed by zclassic23-package-verify)
 *   badges/                     created empty; a later slice fills it
 *   cas/sha3/<hh>/<hash-hex>    verified chunk bytes, named by SHA3-256
 *                               (<hh> is the hash's first byte, hex)
 *   staging/<root-hex>/manifest in-flight manifest, not yet complete
 *   pins/<root-hex>             zero-byte operator pin marker
 * Every committed file is written to <dest>.zstmp.<pid>.<seq> beside its
 * destination, fsynced, then atomically renamed (the contexts/commons/modules/vcs revert
 * convention). A leftover temp is never a valid object.
 *
 * Verify-before-store: a chunk is written only after its SHA3-256 equals
 * the hash committed at those exact manifest coordinates. Identical chunk
 * content is stored once (dedup by hash). A package is COMPLETE exactly
 * when every chunk hash of its manifest is present in the CAS — completion
 * is a pure function of CAS state, never a marker, so it is rebuilt from
 * the CAS after any crash. Only complete packages count as hosted content;
 * unverified bytes and incomplete packages earn no hosting credit.
 *
 * Crash recovery — RESUMABLE staging (documented choice): at open the
 * store serializes recovery/GC against manifest and CAS transactions with
 * an exact-root process lock. A one-shot observer therefore cannot snapshot
 * "no manifest" and delete chunks the resident writes moments later. Then
 * the store
 * (1) deletes leftover *.zstmp.* temps, (2) reloads committed and
 * staged manifests (a staged manifest that fails to parse is discarded
 * with its staging dir, logged), (3) deletes CAS objects no loaded
 * manifest references (orphan GC; also non-hex filenames), then (4)
 * commits any staged package the CAS already completes, in ascending
 * root-hex order. Work in flight survives a crash; torn writes never do.
 *
 * Quota pools (-packagequota bytes, default 10 GiB; frozen fractions):
 *   PINS     20%  operator-pinned packages — NEVER evicted
 *   HOT      40%  complete, verified, frequently-requested
 *   RARE     30%  complete, verified, few observed replicas
 *   STAGING  10%  incomplete (in-flight), unpinned packages
 * Pool assignment: pinned -> PINS; incomplete -> STAGING; complete -> its
 * class pool. New packages start RARE (no observed demand or replication
 * yet); promotion is explicit via vcs_package_store_set_class(). A
 * package's charge is its present unique-chunk bytes, counted per package:
 * a chunk shared by N packages charges all N (conservative — the pools
 * together may over-count real disk usage, never under-count it). Quota is
 * enforced BEFORE new bytes are accepted: a put that would exceed its
 * pool first tries deterministic eviction (HOT/RARE only), then fails
 * VCS_PACKAGE_STORE_ERR_QUOTA. STAGING and PINS never evict — full is
 * full; in-flight work is never auto-discarded. The chunk that completes
 * a package is charged against the pool the package moves INTO (the whole
 * package's bytes move with it), so a completion that cannot fit fails
 * before the byte is stored and the package stays incomplete.
 *
 * Deterministic eviction order (victims never include the incoming or a
 * pinned package):
 *   HOT  — smallest access_count, then smallest last_access, then
 *          ascending root hex (least-recently-requested first);
 *   RARE — LARGEST replicas first (best-replicated elsewhere is safest
 *          to drop locally), then smallest access_count, then ascending
 *          root hex.
 * Eviction deletes the victim's manifest and its CAS chunks no other
 * tracked package references.
 *
 * v1 per-package cap: 64 MiB (VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES).
 *
 * Release envelopes are admitted through the node-bound
 * acceptance layer: the store owns one derived in-memory vcs_package_accept
 * context; an envelope is persisted only when acceptance returns OK or
 * DUPLICATE (idempotent redelivery). On open and refresh, the complete
 * present immutable releases/ directory is checked and replayed into a fresh
 * context before publication. Unreadable, malformed, or contradictory entries
 * refuse recovery; a failed refresh retains the previous context. Deletion of
 * an unreferenced release cannot be inferred from the remaining files alone.
 *
 * Package file paths are validated by the manifest grammar itself
 * (vcs_package_path_valid rejects dot/dot-dot segments, backslashes,
 * drive letters, and every non-regular-file mode including symlinks);
 * the store only ever writes beneath cas/, manifests/, staging/, and
 * pins/ at names it computes from hashes, so a package path can never
 * become a filesystem path. */

#ifndef ZCL_VCS_PACKAGE_STORE_H
#define ZCL_VCS_PACKAGE_STORE_H

#include "vcs/package_accept.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES UINT64_C(10737418240) /* 10 GiB */
#define VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES (UINT64_C(64) * 1024u * 1024u)
#define VCS_PACKAGE_STORE_PAGE_MAX 256u

/* Frozen pool fractions of the total quota (tenths). */
#define VCS_PACKAGE_STORE_PINS_TENTHS 2u
#define VCS_PACKAGE_STORE_HOT_TENTHS 4u
#define VCS_PACKAGE_STORE_RARE_TENTHS 3u
#define VCS_PACKAGE_STORE_STAGING_TENTHS 1u

enum vcs_package_store_result {
    VCS_PACKAGE_STORE_OK = 0,
    VCS_PACKAGE_STORE_ERR_NULL,        /* null argument */
    VCS_PACKAGE_STORE_ERR_IO,          /* filesystem failure (logged) */
    VCS_PACKAGE_STORE_ERR_MANIFEST,    /* manifest grammar/parse failure */
    VCS_PACKAGE_STORE_ERR_PACKAGE_CAP, /* package exceeds the 64 MiB cap */
    VCS_PACKAGE_STORE_ERR_CHUNK_HASH,  /* chunk bytes != committed hash */
    VCS_PACKAGE_STORE_ERR_CHUNK_COORD, /* path/index not in the manifest */
    VCS_PACKAGE_STORE_ERR_CHUNK_MISSING, /* valid coords, chunk absent */
    VCS_PACKAGE_STORE_ERR_UNKNOWN_PACKAGE, /* root not tracked */
    VCS_PACKAGE_STORE_ERR_QUOTA,       /* pool full, no eviction victim */
    VCS_PACKAGE_STORE_ERR_ACCEPT,      /* release failed acceptance */
    VCS_PACKAGE_STORE_ERR_ALLOC,       /* allocation failed */
    VCS_PACKAGE_STORE_ERR_LIMIT,       /* bounded operation limit */
    VCS_PACKAGE_STORE_ERR_RECIPE,      /* recipe grammar/parse failure */
};

enum vcs_package_store_class {
    VCS_PACKAGE_STORE_CLASS_HOT = 0, /* frequently requested */
    VCS_PACKAGE_STORE_CLASS_RARE,    /* few observed replicas (default) */
};

enum vcs_package_store_pool {
    VCS_PACKAGE_STORE_POOL_PINS = 0,
    VCS_PACKAGE_STORE_POOL_HOT,
    VCS_PACKAGE_STORE_POOL_RARE,
    VCS_PACKAGE_STORE_POOL_STAGING,
};

struct vcs_package_store; /* opaque */

struct vcs_package_store_status {
    bool tracked;
    bool pinned;
    bool complete;
    enum vcs_package_store_class class_;
    enum vcs_package_store_pool pool;
    uint32_t replicas;
    uint64_t access_count;
    uint64_t present_bytes;   /* unique-in-package chunk bytes in the CAS */
    uint64_t total_bytes;     /* manifest total */
    uint32_t present_chunks;  /* unique-in-package chunks present */
    uint32_t total_chunks;    /* unique-in-package chunks committed */
    uint64_t mutation_generation; /* changes on byte/completion/pin mutation */
    /* Transient intent in this local store handle, never a delivery receipt. */
    bool announce_pending_observed;
    bool announce_pending;
};

enum vcs_package_possession_failure {
    VCS_PACKAGE_POSSESSION_NONE = 0,
    VCS_PACKAGE_POSSESSION_UNTRACKED,
    VCS_PACKAGE_POSSESSION_INCOMPLETE,
    VCS_PACKAGE_POSSESSION_UNPINNED,
    VCS_PACKAGE_POSSESSION_MANIFEST,
    VCS_PACKAGE_POSSESSION_CHUNK_MISSING,
    VCS_PACKAGE_POSSESSION_CHUNK_HASH,
    VCS_PACKAGE_POSSESSION_MUTATED,
    VCS_PACKAGE_POSSESSION_ALLOC,
};

enum vcs_package_possession_step {
    VCS_PACKAGE_POSSESSION_PROGRESS = 0,
    VCS_PACKAGE_POSSESSION_BUDGET,
    VCS_PACKAGE_POSSESSION_SUCCESS,
    VCS_PACKAGE_POSSESSION_FAILED,
};

struct vcs_package_possession_receipt {
    uint64_t mutation_generation;
    uint64_t bytes_verified;
    uint32_t chunks_verified;
    bool complete;
    bool pinned;
    enum vcs_package_possession_failure failure;
};

struct vcs_package_possession_proof; /* opaque, one in-progress proof */

const char *vcs_package_store_result_string(
    enum vcs_package_store_result result);
const char *vcs_package_store_pool_string(enum vcs_package_store_pool pool);

/* Flag accessors: -packagehost=0|1 (default 0, hosting off) and
 * -packagequota=<bytes> (default 10 GiB; a negative value means the
 * default, zero means a store that accepts nothing). */
bool vcs_package_store_hosting_enabled(void);
uint64_t vcs_package_store_quota_bytes(void);

/* Deferred durable-write mode: OFF by default (every store_atomic_write
 * fsyncs/FlushFileBuffers before its atomic rename, per the crash-recovery
 * contract documented above). A caller that is about to perform many
 * back-to-back durable writes whose individual per-write barrier it does
 * not need (a multi-chunk fixture build the caller will fsync or discard
 * as a unit) may enable it, then disable it again when done; this changes
 * only whether each write's own fsync fires; content-address verification
 * and the temp+rename discipline are unaffected. Global, not store-scoped,
 * because store_atomic_write is called from several package_store
 * translation units that do not share one store handle. */
void vcs_package_store_set_deferred_sync(bool enabled);
bool vcs_package_store_deferred_sync_enabled(void);

/* Strict, read-only snapshot of one existing store's signed release cursor.
 * This does not reserve a sequence or observe releases on other stores. */
enum vcs_package_publisher_observe_result {
    VCS_PACKAGE_PUBLISHER_OBSERVED,
    VCS_PACKAGE_PUBLISHER_BUSY,
    VCS_PACKAGE_PUBLISHER_UNAVAILABLE,
};
enum vcs_package_publisher_observe_result vcs_package_store_observe_publisher(
    const char *datadir, const uint8_t publisher[33], bool *found,
    uint64_t *sequence, uint8_t release_id[32]);

/* Open (creating + recovering) the store beneath <datadir>/zcode with the
 * given quota, or close it. Open runs the full crash recovery described
 * above; returns NULL on I/O or allocation failure (logged). */
struct vcs_package_store *vcs_package_store_open(const char *datadir,
                                                  uint64_t quota_bytes);
void vcs_package_store_close(struct vcs_package_store *store);
/* Rebuild a stale handle's derived catalog from authoritative manifests and
 * CAS under the store process lock. A failed rebuild retains the old catalog
 * and refuses the caller; page continuations still report STALE. */
bool vcs_package_store_refresh(struct vcs_package_store *store);
/* True when the datadir's on-disk store generation differs from this handle's
 * (another writer advanced it); the on-disk value goes to *disk_generation
 * when it is non-NULL. A cheap 8-byte read; it never rebuilds. */
bool vcs_package_store_generation_moved(struct vcs_package_store *store,
                                        uint64_t *disk_generation);

/* The directory this handle owns, exactly as it was built: "<datadir>/zcode".
 * A caller that must decide whether the resident store already covers the
 * datadir it was handed compares against this rather than guessing. */
const char *vcs_package_store_root_dir(const struct vcs_package_store *store);
/* Local-only stores may build/install but never become hosting stores.
 * Any privacy marker (including malformed or unreadable) denies hosting. */
bool vcs_package_store_network_allowed(const struct vcs_package_store *store);

/* Bind a pin/unpin plan token to the pin-relevant package facts observed
 * under the store's in-process lock: root, desired pin, current pin,
 * tracked, complete, and pool. Access counts and replica counters are not
 * in the token, so a concurrent read cannot stale a pin commit. False means
 * the root is not tracked. Shared by the resident RPC and the offline
 * native fallback so plan/commit cannot drift. */
bool vcs_package_store_pin_plan(
    struct vcs_package_store *store, const uint8_t root[32], bool pinned,
    struct vcs_package_store_status *status_out, uint8_t token_out[32]);

/* The node-global instance: open_global reads the flags and GetDataDir
 * (base, not network-specific — content is chain-agnostic; chain binding
 * happens at release acceptance) and is a no-op returning false when
 * hosting is disabled. */
bool vcs_package_store_open_global(void);
struct vcs_package_store *vcs_package_store_global(void);
void vcs_package_store_close_global(void);

/* Admit a content.v2 manifest wire. Parses and validates it, enforces the
 * 64 MiB package cap, computes the package
 * root into root_out (when non-NULL), and stages it atomically. A package
 * whose chunks are all already in the CAS (full dedup hit) commits
 * immediately. Re-admitting an identical manifest is an idempotent OK. */
enum vcs_package_store_result vcs_package_store_put_manifest(
    struct vcs_package_store *store, const uint8_t *wire, size_t wire_len,
    uint8_t root_out[32]);
/* Recovery admission for exact local proof blobs: same validation and quota
 * pools, but returns QUOTA before selecting any HOT/RARE eviction victim.
 * A refused or interrupted manifest/chunk may remain staged; callers must
 * still require a complete CAS read before publishing reconstructed state. */
enum vcs_package_store_result vcs_package_store_put_manifest_no_evict(
    struct vcs_package_store *store, const uint8_t *wire, size_t wire_len,
    uint8_t root_out[32]);
/* Long-lived receiver variant: refresh a changed derived catalog from disk
 * before admission. A failed or racing refresh returns IO without admission. */
enum vcs_package_store_result vcs_package_store_put_manifest_resync(
    struct vcs_package_store *store, const uint8_t *wire, size_t wire_len,
    uint8_t root_out[32]);

/* Admit one chunk for a tracked package at exact manifest coordinates.
 * The SHA3-256 of the bytes must equal the hash committed there; only
 * then is it stored (dedup by hash) — never before. Enforces the pool
 * quota (with eviction) before accepting new bytes and runs the
 * completion commit sweep afterwards. */
enum vcs_package_store_result vcs_package_store_put_chunk(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const char *path, uint32_t chunk_index, const uint8_t *chunk,
    size_t chunk_len);
enum vcs_package_store_result vcs_package_store_put_chunk_no_evict(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const char *path, uint32_t chunk_index, const uint8_t *chunk,
    size_t chunk_len);

/* Read one chunk back (allocates *out; caller frees). The CAS bytes are
 * re-hashed before return. A missing or corrupt object is removed from the
 * presence index so a swarm fetch can repair the coordinate; corrupt bytes
 * return VCS_PACKAGE_STORE_ERR_CHUNK_HASH. A successful read counts as a
 * logical access: it bumps the package's access_count/last_access, the
 * "frequently-requested" signal the HOT pool evicts by. */
enum vcs_package_store_result vcs_package_store_get_chunk(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const char *path, uint32_t chunk_index, uint8_t **out, size_t *out_len);

/* Slice 12 (package swarm) index-addressed reads. get_chunk_at resolves
 * (file_index, chunk_index) — the manifest's canonical ascending path-order
 * coordinates the swarm wire speaks — to the file and behaves exactly like
 * get_chunk (same logical-access bump). get_manifest_wire reads back the
 * stored canonical manifest wire (staged or committed; allocates *out).
 * chunk_present is a pure CAS-presence probe at exact coordinates (no
 * access bump, no bytes read) for resumable-download bitmap rebuilds. */
enum vcs_package_store_result vcs_package_store_get_chunk_at(
    struct vcs_package_store *store, const uint8_t package_root[32],
    uint32_t file_index, uint32_t chunk_index, uint8_t **out,
    size_t *out_len);
/* Verify stored bytes and independent digest/length expectations. Mismatch
 * clears outputs without quarantining valid CAS data. */
enum vcs_package_store_result vcs_package_store_get_chunk_at_expected(
    struct vcs_package_store *store, const uint8_t package_root[32],
    uint32_t file_index, uint32_t chunk_index, const uint8_t expected_hash[32],
    size_t expected_len, uint8_t **out, size_t *out_len);

/* Read and verify directly into caller-owned unpublished memory. Capacity
 * is checked before writing. On refusal *out_len is zero; destination may
 * contain untrusted partial bytes and must not be published. Successful
 * reads retain the allocating API's hash, quarantine and logical access
 * contract, without allocating or copying a temporary chunk. */
enum vcs_package_store_result vcs_package_store_get_chunk_at_into(
    struct vcs_package_store *store, const uint8_t package_root[32],
    uint32_t file_index, uint32_t chunk_index, uint8_t *destination,
    size_t capacity, size_t *out_len);
#ifdef ZCL_TESTING
struct vcs_package_store_read_stats {
    uint64_t path_lookups;
    uint64_t verified_bytes;
    uint64_t into_reads;
    uint64_t allocated_reads;
};
/* Calling thread only; observes successful verified reads, not elapsed time. */
struct vcs_package_store_read_stats vcs_package_store_read_stats_for_test(
    bool reset);
struct vcs_package_store_accounting_stats {
    uint64_t cas_contains_probes;
    uint64_t cas_inserts;
    uint64_t cas_removes;
    uint64_t present_recomputes;
    uint64_t quota_projections;
};
/* Calling thread only; deterministic work counters for quota/presence paths. */
struct vcs_package_store_accounting_stats
vcs_package_store_accounting_stats_for_test(bool reset);
/* Verify cached present_chunks/present_bytes match ground truth from store->cas. */
bool vcs_package_store_verify_present_cache_for_test(
    struct vcs_package_store *store);
#endif
enum vcs_package_store_result vcs_package_store_get_manifest_wire(
    struct vcs_package_store *store, const uint8_t package_root[32],
    uint8_t **out, size_t *out_len);
bool vcs_package_store_chunk_present(
    struct vcs_package_store *store, const uint8_t package_root[32],
    uint32_t file_index, uint32_t chunk_index);

/* Bounded tracked-package enumeration for swarm announcements (slice
 * 12). Fills up to `max` summaries in tracked (insertion) order and
 * returns the row count written. complete_only skips staged packages. */
struct vcs_package_store_summary {
    uint8_t root[32];
    uint32_t manifest_bytes;
    uint32_t file_count;
    uint64_t total_bytes;
    uint32_t total_chunks;
    bool complete;
    bool pinned;
    uint64_t pending_announce; /* transient scheduling hint, never canonical package data */
};

/* Finite local announcement intent on an already complete package. Repeats
 * retain the same ordinal until fulfilled. Survives handle refresh, not restart;
 * neither admission age nor persisted bytes change. Clear compares the ordinal. */
uint64_t vcs_package_store_note_announce(struct vcs_package_store *store,
                                        const uint8_t root[32]);
void vcs_package_store_clear_announce(struct vcs_package_store *store,
                                     const uint8_t root[32], uint64_t ordinal);
size_t vcs_package_store_pending_announces(struct vcs_package_store *store,
    struct vcs_package_store_summary *out, size_t max);

/* A page is ordered by immutable manifest root. Pass NULL for after_root and
 * zero for expected_generation on the first call; then pass next_root and
 * generation unchanged. A package-catalog or release-admission mutation
 * invalidates continuation. Recipe files do not change these summaries. A complete
 * scan ends only when has_more is false, including an exact full last page. */
enum vcs_package_store_page_result {
    VCS_PACKAGE_STORE_PAGE_OK = 0,
    VCS_PACKAGE_STORE_PAGE_INCOMPLETE,
    VCS_PACKAGE_STORE_PAGE_STALE,
    VCS_PACKAGE_STORE_PAGE_IO,
    VCS_PACKAGE_STORE_PAGE_INPUT,
};

struct vcs_package_store_page {
    uint64_t generation;
    uint8_t next_root[32];
    size_t count;
    bool has_more;
};

enum vcs_package_store_page_result vcs_package_store_page_summaries(
    struct vcs_package_store *store, const uint8_t after_root[32],
    size_t limit, uint64_t expected_generation,
    struct vcs_package_store_summary *rows,
    struct vcs_package_store_page *page);
/* The whole catalog's row count and generation, under the same locks and
 * refusals as a page read (STALE handle, INCOMPLETE catalog). A caller that
 * must scan the complete catalog derives its finite row budget from this
 * instead of guessing one. Outputs are zero on every refusal. */
enum vcs_package_store_page_result vcs_package_store_catalog_rows(
    struct vcs_package_store *store, size_t *rows, uint64_t *generation);

/* Publish a fully reconstructed in-memory view while the store's generation
 * still matches. The callback only swaps prepared pointers and cannot call a
 * store API or allocate. A stale generation leaves the old view unchanged. */
enum vcs_package_store_page_result vcs_package_store_publish_if_generation(
    struct vcs_package_store *store, uint64_t generation,
    void (*publish)(void *context), void *context);
/* Recheck the exact CAS chunks consumed by a staged projection while holding
 * the store's publication lock. Each hash names one chunk of at most 1 MiB.
 * Missing or changed bytes refuse publication without invoking the callback. */
enum vcs_package_store_page_result vcs_package_store_publish_checked(
    struct vcs_package_store *store, uint64_t generation,
    const uint8_t (*chunk_hashes)[32], size_t chunk_count,
    void (*publish)(void *context), void *context);
/* Rare durable publication bridge. Revalidate the full catalog generation,
 * caller-bounded row count, and exact selected CAS chunks under the store
 * process lock, then run one conditional DB commit. The callback and any DB
 * hooks it runs must not call a package-store API: the store lock is held.
 * A false callback leaves committed_out false; stale/incomplete catalogs
 * never call it. Package/chain workers must not call this on a P0 path. */
enum vcs_package_store_page_result vcs_package_store_commit_if_generation(
    struct vcs_package_store *store, uint64_t generation,
    size_t max_catalog_rows,
    const uint8_t (*chunk_hashes)[32], size_t chunk_count,
    bool (*commit)(void *context), void *context, bool *committed_out);
size_t vcs_package_store_list_summaries(
    struct vcs_package_store *store, bool complete_only,
    struct vcs_package_store_summary *out, size_t max);

/* Announcement shelf: complete packages, pins first, newest admission in
 * this catalog first within each class. Selects before truncating at max.
 * Catalog replay after restart does not preserve durable admission chronology.
 * The generic summary API retains its insertion-order contract. */
size_t vcs_package_store_list_announce_summaries(
    struct vcs_package_store *store,
    struct vcs_package_store_summary *out, size_t max);

/* Read-only observation of exact canonical bytes in durable accepted history.
 * Uses current generation and store/process locks, bounded no-follow read,
 * digest/name and signature validation. False includes missing/damaged history
 * and read/allocation failure; callers must then use ordinary admission.
 * Does not admit a release, change its cursor, or infer missing history.
 * The releases directory is the existing replay authority described above. */
bool vcs_package_store_release_history_matches(
    struct vcs_package_store *store, const struct vcs_package_release *release);

/* Admit a signed release envelope through the acceptance layer. OK and
 * DUPLICATE persist the envelope under releases/<release-id-hex>; any
 * other acceptance result stores nothing and returns ERR_ACCEPT with
 * *accept_out (when non-NULL) naming the acceptance failure. */
enum vcs_package_store_result vcs_package_store_put_release(
    struct vcs_package_store *store,
    const struct vcs_package_release *release,
    enum vcs_package_accept_result *accept_out);

/* Admit a declarative build recipe wire. Parses and validates it
 * against the closed recipe grammar, computes the recipe root into
 * root_out (when non-NULL), and persists the wire atomically under
 * recipes/<recipe-root-hex>. Re-admitting an identical recipe is an
 * idempotent OK. The release-envelope binding (recipe root ==
 * release.recipe_root) is the publication layer's rule; the store checks
 * the wire itself. */
enum vcs_package_store_result vcs_package_store_put_recipe(
    struct vcs_package_store *store, const uint8_t *wire, size_t wire_len,
    uint8_t root_out[32]);

/* Operator pin: pinned packages charge the PINS pool and are never
 * evicted. Pinning fails with ERR_QUOTA when the package's bytes do not
 * fit the pins budget — pins are never made room for by eviction. The
 * package must be tracked. */
enum vcs_package_store_result vcs_package_store_pin(
    struct vcs_package_store *store, const uint8_t package_root[32],
    bool pinned);

/* Reclassify a tracked package (hot/rare) and set its observed replica
 * count. Moving a complete package into a pool enforces that pool's
 * budget (with eviction) first. */
enum vcs_package_store_result vcs_package_store_set_class(
    struct vcs_package_store *store, const uint8_t package_root[32],
    enum vcs_package_store_class class_, uint32_t replicas);

/* Snapshot one package's derived state. Returns false when untracked. */
bool vcs_package_store_package_status(
    struct vcs_package_store *store, const uint8_t package_root[32],
    struct vcs_package_store_status *out);

/* O(1), lock-bounded possession metadata. Unlike package_status this never
 * walks the package's chunk set or touches the filesystem: committed means
 * that the store completed its crash-safe commit, and generation changes on
 * every store-mediated byte/completion/pin mutation. */
bool vcs_package_store_possession_snapshot(
    struct vcs_package_store *store, const uint8_t package_root[32],
    struct vcs_package_possession_receipt *out);

/* The store-wide mutation counter: strictly increasing across every
 * store-mediated mutation of ANY package, including eviction. A per-package
 * generation cannot see a sibling change, so a cached decision that depended
 * on more than one package (a dependency closure, say) must key on this
 * instead. O(1), lock-bounded. Zero when `store` is NULL. */
uint64_t vcs_package_store_mutation_epoch(struct vcs_package_store *store);

/* Expensive possession proof for STORAGE_ACK authorship. Requires a complete
 * package (and, when requested, a current local pin), re-parses and root-binds
 * the manifest, reads every chunk, re-hashes every coordinate, then rechecks
 * derived status to close unpin/eviction races. */
bool vcs_package_store_verify_possession(
    struct vcs_package_store *store, const uint8_t package_root[32],
    bool require_pinned);
bool vcs_package_store_verify_possession_receipt(
    struct vcs_package_store *store, const uint8_t package_root[32],
    bool require_pinned, struct vcs_package_possession_receipt *receipt);

/* Incremental form used by the bounded STORAGE_ACK proof scheduler. Begin
 * snapshots the package generation and manifest under the store lock. Step
 * verifies at most `chunk_budget` chunks and never starts a chunk larger than
 * `byte_budget`; callers must provide at least VCS_PACKAGE_CHUNK_BYTES when
 * they want a full-size chunk to advance. Final success is recorded only
 * while the store lock confirms generation, complete state and pin state are
 * unchanged from the snapshot. */
struct vcs_package_possession_proof *vcs_package_store_possession_begin(
    struct vcs_package_store *store, const uint8_t package_root[32],
    bool require_pinned, struct vcs_package_possession_receipt *receipt);
enum vcs_package_possession_step vcs_package_store_possession_step(
    struct vcs_package_possession_proof *proof, uint64_t byte_budget,
    uint32_t chunk_budget, struct vcs_package_possession_receipt *receipt,
    uint64_t *bytes_used);
void vcs_package_store_possession_free(
    struct vcs_package_possession_proof *proof);
const char *vcs_package_possession_failure_string(
    enum vcs_package_possession_failure failure);

typedef void (*vcs_package_possession_apply_fn)(void *context, bool current);
/* Atomically recheck a successful receipt and invoke `apply` before any
 * store-mediated mutation can advance the package generation. The callback
 * must not re-enter this package store. */
void vcs_package_store_possession_apply_if_current(
    struct vcs_package_store *store, const uint8_t package_root[32],
    uint64_t successful_generation, bool require_pinned,
    vcs_package_possession_apply_fn apply, void *context);

/* Read-only CAS presence probe, addressed by DIRECTORY rather than by an
 * open store. vcs_package_store_open() runs the mutating recovery sweep,
 * so a read-only projection over <datadir>/zcode (the property catalog,
 * contexts/commons/modules/metaverse) cannot use it; this is the getter that lets such a
 * reader answer "are these bytes here?" without writing anything. True
 * when <zcode_dir>/cas/sha3/<hh>/<hex> is a non-empty regular file. It
 * proves PRESENCE only — the bytes are not re-hashed here. */
bool vcs_package_cas_present_in(const char *zcode_dir,
                                const uint8_t hash[32]);

/* Current charge of one pool in bytes (diagnostics/tests). */
uint64_t vcs_package_store_pool_usage(struct vcs_package_store *store,
                                      enum vcs_package_store_pool pool);

/* See AGENTS.md "Adding state introspection". Reentrant-safe.
 * Store-wide totals with a NULL/empty key; a 64-hex package root as the
 * key drills into that package's status. Reports {"enabled":false} when
 * no global store is open. */
struct json_value;
bool vcs_package_store_dump_state_json(struct json_value *out,
                                       const char *key);

/* ── the NON-BLOCKING totals read (telemetry collector plane) ─────────
 *
 * The dumper takes the global lock and then the store lock BLOCKING, and both
 * are held across real work (crash-recovery open, CAS file writes). A
 * telemetry collector runs on the thread that serves `status`, so blocking
 * would make this node go dark while busiest; this is a trylock-or-say-so
 * read, like progress_store_tx_trylock().
 *
 * Cost, so the never-blocks contract can be checked by reading it: every
 * field is an O(1) load off the store struct, including the incrementally
 * maintained manifest_bytes_total. No filesystem access, no hashing, no
 * allocation. In particular
 * it does NOT count persisted releases or compute pool usage — both walk
 * per-package chunk sets or the releases directory.
 *
 * BUSY and CLOSED are different answers and the caller must keep them
 * different: CLOSED is a fact about this node ("no store is open"), BUSY is
 * a fact about this call ("someone else held the lock"). Collapsing BUSY
 * into zeros publishes a plausible empty store that never existed. */
enum vcs_package_store_totals_result {
    VCS_PACKAGE_STORE_TOTALS_OK = 0,
    VCS_PACKAGE_STORE_TOTALS_CLOSED, /* no node-global store is open */
    VCS_PACKAGE_STORE_TOTALS_BUSY,   /* a lock was held; nothing was read */
    VCS_PACKAGE_STORE_TOTALS_NULL,   /* caller passed no output */
};

struct vcs_package_store_totals {
    uint64_t quota_bytes;
    uint64_t tracked_packages;
    uint64_t cas_chunks;
    uint64_t manifest_bytes_total; /* sum of DECLARED manifest totals */
    uint64_t evictions_total;
    uint64_t gc_orphans_total;
    uint64_t quota_rejects_total;
    /* Static string with program lifetime; "none" until a release has been
     * offered. Never a pointer into store memory. */
    const char *last_release_accept;
};

/* Fill *out from the node-global store without ever blocking. *out is
 * zeroed (and last_release_accept set to "none") on every path, so a caller
 * that ignores the result still cannot read indeterminate memory — but a
 * caller that ignores it publishes zeros for BUSY, which is the one thing
 * this enum exists to prevent. */
enum vcs_package_store_totals_result vcs_package_store_try_totals(
    struct vcs_package_store_totals *out);

/* Parsed-manifest cache work on this handle since open: manifests parsed
 * again from disk after the bounded cache released them, and catalog passes
 * that released cached manifests. Diagnostics for scan cost; no authority. */
struct vcs_package_store_cache_counts {
    uint64_t manifest_loads;
    uint64_t trim_passes;
};

bool vcs_package_store_cache_counts(struct vcs_package_store *store,
                                    struct vcs_package_store_cache_counts *out);

/* Persisted release records moved to <store>/quarantine/releases at open
 * because they were provably not valid releases (zero length, oversize,
 * broken wire structure, or an id that differs from the file name). I/O
 * errors are never counted here: they refuse the open. Zero for a null
 * store. */
uint64_t vcs_package_store_quarantined_releases(
    struct vcs_package_store *store);

#endif /* ZCL_VCS_PACKAGE_STORE_H */
