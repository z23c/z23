/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Block Index Loader: block_index.bin flat cache, SQLite cache, LevelDB block
 * tree compatibility, and projection-backed boot rebuild.
 *
 * Background
 * ----------
 * This service isolates block-index I/O behind a clean boundary. The flat,
 * SQLite, and LevelDB loaders remain compatibility/fallback paths; the
 * reducer-aligned boot path rebuilds from block_index_projection through
 * load_block_index_from_projection().
 *
 * On-disk flat format (block_index.bin)
 * -------------------------------------
 *   [48B embedded "BIIE" version/size/SHA3 integrity header]
 *   [4B payload magic "ZCLI" = 0x5A434C49]
 *   [4B count (LE)]
 *   [count * 172B block_index_flat entries, height-sorted]
 *
 * Each entry is a packed struct containing hash, prev_hash, height,
 * PoW metadata, chain_work, and Sapling root.
 *
 * Integrity is verified in a single fused pass during row loading by the
 * sibling block_index_integrity service using the embedded SHA3-256 header,
 * rolling back every inserted row if the digest or file identity fails.
 */

#ifndef ZCL_SERVICES_BLOCK_INDEX_LOADER_H
#define ZCL_SERVICES_BLOCK_INDEX_LOADER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util/result.h"

/* Forward declarations — avoids pulling in heavy headers */
struct main_state;
struct node_db;
struct chain_params;
struct block_tree_db;
struct block_index_projection;
struct block_index;
struct block_index_snapshot_expectation;
struct sqlite3;

uint32_t block_index_genesis_bits(const struct chain_params *params);

/* Initialize or validate the compiled genesis block index in memory. */
bool block_index_initialize_genesis(struct block_index *genesis, const struct chain_params *params);

/* Verify and persist a supplied genesis body before publishing HAVE_DATA. */
struct zcl_result block_index_store_genesis_body(struct block_index *genesis,
                                    const struct chain_params *params,
                                    const uint8_t *wire, size_t len,
                                    const char *datadir);

/* Restore missing genesis body or verify the existing body byte for byte. */
struct zcl_result block_index_ensure_genesis_body(struct block_index *genesis,
                                     const struct chain_params *params,
                                     const uint8_t *wire, size_t len,
                                     const char *datadir);

/* Height comparator for forward-pass pointer arrays (qsort order), and
 * the linear already-sorted predicate the flat loader uses to skip the
 * qsort on writer-ordered files. Both are pure views over nHeight. */
int block_index_ptr_cmp_height(const void *a, const void *b);
bool block_index_ptrs_height_sorted(struct block_index *const *arr,
                                    size_t n);
/* Sort forward-pass input by height. Already-ordered arrays are unchanged;
 * dense heights use a stable counting sort, with qsort for sparse input or
 * allocation failure. */
void block_index_sort_forward_pass_input(struct block_index **arr, size_t n);
#ifdef ZCL_TESTING
bool block_index_sort_counting_allowed_for_test(int32_t max_height, size_t count);
#endif

/* ── Flat file (block_index.bin) ─────────────────────────── */

/* Save all block_index entries to a height-sorted flat file.
 * Creates <datadir>/block_index.bin.  Overwrites if present. */
struct block_index_flat_identity {
    uint8_t payload_sha3[32];
    uint64_t payload_size;
    uint64_t row_count;
};

void save_block_index_flat(const char *datadir, struct main_state *ms);

/* Path ("incremental"|"full") and bytes written by the most recent flat save. */
bool block_index_flat_last_save_stats(const char **path, uint64_t *bytes);

/* Boot-composition seam: boot_steps.c's leaves call through this instead of
 * gaining their own call site into the flat/LevelDB/SQLite header-cache
 * writer, so the Program H0 baseline
 * (tools/scripts/check_no_block_index_flat_baseline.txt) does not need a
 * new row for that file. Defined next to save_block_index_flat itself. */
void boot_persist_block_index(const char *datadir, struct main_state *ms);

/* Boot scan flat-save gate: refresh the flat cache ONLY when the boot
 * actually mutated the in-memory index — the block-file scan's marked count
 * or the stale-HAVE_DATA clear step's cleared count is nonzero. A skipped
 * save costs a rescan next boot, never correctness; a mutation that is NOT
 * saved is a real bug, so any nonzero mutation count saves. Defined next to
 * save_block_index_flat so the demoted-store consumer set (Program H0
 * baseline) stays frozen. */
void save_block_index_flat_if_mutated(const char *datadir,
                                      struct main_state *ms,
                                      int marked, int cleared);
struct zcl_result save_block_index_flat_identity(
    const char *datadir, struct main_state *ms,
    struct block_index_flat_identity *out);
bool block_index_flat_verified_identity(
    const char *datadir, struct block_index_flat_identity *out);
bool block_index_projection_bind_saved_flat(
    struct block_index_projection *bip,
    const struct block_index_flat_identity *identity);
bool block_index_projection_bind_saved_flat_state(
    struct block_index_projection *bip,
    const struct block_index_flat_identity *identity,
    struct main_state *state);
/* True only when the verified flat identity is projection-bound and its
 * dirty journal contains a well-formed row for hash at height. Used by the
 * boot ladder to distinguish a recoverable stale flat tip from corruption. */
bool block_index_projection_bound_covers_tip(
    struct block_index_projection *bip, const char *datadir,
    const uint8_t hash[32], int32_t height);

/* Load block_index.bin via mmap.  Returns .ok=true if >= 1 entry loaded.
 * Allocates a contiguous arena for all entries, links pprev by hash,
 * recomputes nChainWork/nChainTx from pprev chain. On failure the result
 * self-describes the cause (open/fstat/mmap/format/size failures), each a
 * distinct negative code; the previous bare-bool true/false maps to .ok.
 * The bulk probe visits at most capacity buckets per row. A full table
 * refuses with -11, closes the mapping, and releases this attempt's arena.
 * On that refusal, rows inserted by this attempt are removed; resident
 * entries and their nodes are unchanged (reserved capacity may grow).
 * Exact duplicate rows still skip without changing the resident node.
 * Failed loads invalidate the verified flat identity. */
struct zcl_result load_block_index_flat(const char *datadir, struct main_state *ms);

/* Expected clean-shutdown frontier for verified block-index arena resume. */
struct block_index_arena_expectation {
    uint32_t entry_count;
    int32_t tip_height;
    uint8_t tip_hash[32];
};

/* Clean-boot verified arena resume: attempts to map the persisted file-backed
 * .block_index.arena at its recorded base address via MAP_FIXED_NOREPLACE after
 * verifying the clean-shutdown expectation, flat/arena file metadata, sidecar
 * SHA3-256, and parallel chunked Merkle SHA3-256 of the full arena. On ANY
 * miss or verification failure, cleans up fail-closed and falls back to
 * load_block_index_flat(). */
struct zcl_result load_block_index_flat_or_resume(
    const char *datadir, struct main_state *ms,
    const struct block_index_arena_expectation *expected);

/* Clean-shutdown arena persistence: msync(MS_SYNC) the canonical file-backed
 * block-index arena and atomically write its verified sidecar
 * (.block_index.arena.meta). Fails closed (removes any stale sidecar) on
 * unsupported platforms, research profiles, dirty cold span, or I/O error.
 * live_boot is the boot publish path: the map stays live, so header
 * extensions are neither freed nor cleared. A live extension, or any map
 * row outside the canonical arena, refuses without writing a sidecar.
 * Shutdown passes live_boot false and still releases extensions. */
bool block_index_arena_persist(
    const char *datadir, struct main_state *ms,
    const struct block_index_flat_identity *identity,
    int32_t tip_height, const uint8_t tip_hash[32], bool live_boot);

/* Remove any persisted arena resume sidecar (.block_index.arena.meta). */
void block_index_arena_sidecar_remove(const char *datadir);

/* Process-monotonic counters for flat-load vs arena-resume verification. */
uint64_t block_index_flat_absorb_calls_for_testing(void);
uint64_t block_index_flat_forward_pass_calls_for_testing(void);
uint64_t block_index_flat_cold_span_build_calls_for_testing(void);
uint64_t block_index_arena_resume_hits_for_testing(void);
uint64_t block_index_arena_resume_misses_for_testing(void);

#ifdef ZCL_TESTING
void block_index_arena_test_set_msync_fail(bool fail);
bool block_index_arena_test_unmap(struct main_state *ms);
bool block_index_arena_test_read_saved_base(const char *datadir,
                                            uintptr_t *base_out);
bool block_index_arena_test_reseal_flipped_merkle(uint8_t *buf, size_t len);
#endif

/* Verified-clean pointer-free snapshot rung. Refusal leaves an empty map. */
struct zcl_result load_block_index_snapshot(
    const char *datadir, struct main_state *ms,
    const struct chain_params *params,
    const struct block_index_snapshot_expectation *expected);

/* Refuse a decoded count above max_entries before reserving the map or allocating rows. */
struct zcl_result load_block_index_flat_bounded(const char *datadir, struct main_state *ms,
                                                size_t max_entries);

/* Hot tip window the aging entry point below leaves resident: the newest
 * BLOCK_INDEX_ARENA_HOT_WINDOW_BYTES of the arena (the newest blocks'
 * entries, where pprev/pskip walks concentrate). The steady-state node RSS
 * objective is arena_bytes minus this window, so the default is the largest
 * window that keeps the objective under its 1024 MB ceiling on a full
 * mainnet index (~700 MB arena) while leaving recent-block walks hot. */
#define BLOCK_INDEX_ARENA_HOT_WINDOW_BYTES (64u * 1024u * 1024u)

/* Age the successful canonical file-backed load arena: advise
 * MADV_DONTNEED over the cold prefix below the newest `window_bytes` and
 * keep that tip window resident. The arena is height-ascending, so the
 * cold prefix is the oldest blocks' entries. The shared mapping preserves
 * writes and entries read back identically on refault. The boot worker
 * repeats the advice after each elapsed interval. The owner pointer is the
 * guard: g_bil_flat_arena_* are written only by the boot-time flat load
 * (bil_flat_arena_register), before any caller of this entry point can
 * exist, so a foreign main_state — or a call on an anonymous fallback
 * arena, which registration never admits — is a lock-free no-op, and no
 * separate lock exists or is needed. Returns 0 for another owner, an
 * anonymous fallback arena, a window covering the whole arena, an
 * unsupported platform, or an advisory failure; otherwise the advised
 * byte count. */
size_t block_index_flat_age_arena_pages(struct main_state *ms,
                                        size_t window_bytes);

/* Boot-recorded cold prefix of the canonical file-backed arena. Built once
 * while those pages are still resident, before MADV_DONTNEED. A later census
 * of a height above max_height skips every pointer in [lo, hi) that is not
 * in exceptions, without reading it. exceptions is sorted by address.
 * valid is false when this process has no canonical cold prefix.
 * cold_nbits_clean is true when every cold entry that has block data also
 * has nBits != 0, so a later integrity scan can skip [lo, hi) unread.
 * cold_ntx_clean is true when every cold entry with h > 0, BLOCK_HAVE_DATA,
 * nFile >= 0, nDataPos != 0, and phashBlock != NULL already carries nTx != 0,
 * so topup_recover_ntx_from_disk() can skip [lo, hi) unread unless the top-up
 * itself dirtied a cold entry with nTx == 0.
 * Callers that receive true from block_index_flat_cold_span_view() hold a
 * reference on the immutable snapshot and must release it via
 * block_index_flat_cold_span_release(). */
/* Boot-recorded algebraic reduction of the cold prefix for
 * boot_step_scan_block_index(). Accumulated once during cold_scan() while
 * pages are resident, before MADV_DONTNEED. Comparison keys are stored by
 * value so merging against hot entries never dereferences cold pages. */
struct block_index_cold_scan_summary {
    struct block_index *best_header;
    uint32_t best_header_work[8];
    int best_header_height;
    struct block_index *fallback;
    uint32_t fallback_work[8];
    struct block_index *reindex_best;
    int reindex_best_height;
    int max_have_data_h;
    int have_data_count;
    int missing_header_data;
    bool has_clearable_failed;
    bool has_zero_work;
    bool all_have_data_to_genesis;
    bool have_data_closed_to_genesis;
};

struct block_index_flat_cold_span {
    uintptr_t lo;
    uintptr_t hi;
    int max_height;
    struct block_index *const *exceptions;
    size_t n_exceptions;
    void *ref_token;
    bool valid;
    bool cold_nbits_clean;
    bool cold_ntx_clean;
    bool has_scan_summary;
    bool scan_dirtied;
    struct block_index_cold_scan_summary scan_summary;
};

bool block_index_flat_cold_span_view(const struct main_state *ms,
                                     struct block_index_flat_cold_span *out);
void block_index_flat_cold_span_release(struct block_index_flat_cold_span *span);
/* Latch scan_dirtied on the current boot cold span when a post-load pass
 * mutates a cold entry in [lo, hi) (or unconditionally when bi == NULL). */
void block_index_flat_cold_span_mark_scan_dirty(const struct main_state *ms,
                                                const struct block_index *bi);
/* Drop any recorded span. The flat loader calls this before a canonical reload. */
void block_index_flat_cold_span_clear(void);
/* Scan arena[0, cold_count) once. cold_count is the prefix below the hot
 * tip window. An allocation failure leaves the span invalid. */
void block_index_flat_cold_span_build(struct main_state *ms,
                                     struct block_index *arena,
                                     size_t arena_bytes);
#ifdef ZCL_TESTING
bool block_index_flat_cold_span_test_set(struct main_state *ms,
    uintptr_t lo, uintptr_t hi, int max_height,
    struct block_index **exceptions, size_t n_exceptions);
void block_index_flat_cold_span_test_reset(void);
/* Nonzero replaces BLOCK_INDEX_ARENA_HOT_WINDOW_BYTES for the next build. */
void block_index_flat_cold_span_test_set_window(size_t bytes);
#endif

/* Re-age window the paced entry point below enforces: a pass runs only
 * when at least this many seconds elapsed since the last one. */
#define BLOCK_INDEX_ARENA_REAGE_SECONDS 300

/* Paced re-aging with a height-change requirement:
 * age only when BOTH guards hold — at least BLOCK_INDEX_ARENA_REAGE_SECONDS
 * elapsed since the last pass (idle-time cadence), AND `tip_height`
 * changed since it. Both re-age entry points share the same baselines.
 * The baselines are loader-owned and start "due immediately" (clock 0,
 * height -1), so the first valid pass is due immediately. The
 * baselines advance even when the age itself no-ops (anonymous fallback
 * arena): they ARE the pace. Callers are the boot composition's single
 * re-age worker (the boot-time pass runs before the worker spawns), so
 * the plain baselines need no lock. Returns the advised byte count, 0
 * when paced out or when the underlying age is a no-op. */
size_t block_index_flat_paced_reage(struct main_state *ms, int tip_height,
                                    int64_t now_ms, size_t window_bytes);

/* Refault reclaim. A deep pprev walk faults the cold prefix back in, and
 * paced re-age will not drop it until the tip moves and
 * BLOCK_INDEX_ARENA_REAGE_SECONDS elapse. This samples up to 8 cold pages
 * and advises MADV_DONTNEED only when enough are resident in this process
 * again. A successful age or reclaim holds the next pass off for
 * BLOCK_INDEX_ARENA_REFAULT_COOLDOWN_MS. On a busy public mainnet the
 * connman refaults the ~656 MB cold arena between ticks. Two seconds is
 * long enough to avoid reclaim thrash and short enough that those pages
 * do not stay resident for the old ten-second window. Sampling eight
 * pages is a few tens of microseconds, so the re-age worker polls every
 * BLOCK_INDEX_ARENA_REFAULT_POLL_SECONDS. Full re-age and its log stay
 * paced at BLOCK_INDEX_ARENA_REAGE_SECONDS. Returns the advised byte
 * count, or 0 when the prefix is still cold, the cooldown is open, the
 * caller does not own the arena, or the platform cannot advise. */
#define BLOCK_INDEX_ARENA_REFAULT_COOLDOWN_MS 2000
/* Sleep between refault samples in the boot re-age worker. */
#define BLOCK_INDEX_ARENA_REFAULT_POLL_SECONDS 1
size_t block_index_flat_reclaim_if_refaulted(struct main_state *ms,
                                             int64_t now_ms,
                                             size_t window_bytes);
#ifdef ZCL_TESTING
/* Re-age baselines return to due-immediately. The refault cooldown
 * returns to never-ran. */
void block_index_flat_arena_test_reset(void);
#endif

/* Maintenance tick and initial boot pass. Requires a valid tip and uses
 * the shared time gate, including after scans at an unchanged tip. */
size_t block_index_flat_periodic_reage(struct main_state *ms, int tip_height,
                                      int64_t now_ms, size_t window_bytes);

/* Private rows are owned until all users of the state have detached and the
 * state is freed. An escaped public ancestry must be promoted before linking;
 * promoted rows and their extensions then live for the process lifetime. */
struct block_index_history_arena {
    struct block_index *rows;
    size_t count;
    bool promoted;
};
void block_index_history_arena_release(struct block_index_history_arena *arena);
void block_index_history_arena_promote(struct block_index_history_arena *arena);
#ifdef ZCL_TESTING
void block_index_history_test_release_counts(size_t *arenas, size_t *extensions);
#endif

/* Load a bounded flat index into an empty private state without publishing a
 * global flat identity. This admits no header, chain or endpoint authority.
 * Discard the private state after any failure. */
struct zcl_result block_index_history_index_load(const char *datadir, struct main_state *state,
    size_t max_entries, struct block_index_history_arena *arena);

/* Caller owns an empty standalone state and keeps archive bytes immutable for
 * this call and subsequent replay. Endpoint must already be admitted by the
 * caller. Success proves hash-linked header ancestry, not PoW or state authority.
 * Existing linkage guards may refuse selection and update counters. On failure
 * discard the state; no active chain is published. When non-NULL, top_window
 * holds 28 headers, cleared on refusal and newest first on success. */
struct block_header;
struct zcl_result block_index_history_archive_open(struct main_state *state,
    const char *archive_dir, size_t max_entries, int32_t endpoint_height,
    const uint8_t endpoint_hash[32], struct block_header *top_window,
    struct block_index_history_arena *arena);
#ifdef ZCL_TESTING
struct uint256;
struct zcl_result block_index_history_archive_test_open(struct main_state *state,
    const char *archive_dir, size_t max_entries, int32_t endpoint_height,
    const uint8_t endpoint_hash[32], const struct uint256 *genesis, struct block_header *top_window,
    struct block_index_history_arena *arena);
#endif


/* Point-read one entry's block hash + sapling root straight from
 * block_index.bin WITHOUT
 * the full multi-million-entry arena load: mmap, embedded-integrity verify
 * (a legacy sidecar-only file is REFUSED — a bind this load-bearing does not
 * read unverified bytes), binary search the height-sorted flat rows. This is
 * the ONLY store that carries hashFinalSaplingRoot for header-only heights:
 * the blocks projection writes rows on body fold / lean sync / block import
 * only (replay-canary FAIL#6), and the event-log block_index projection is
 * empty for a bulk P2P header sync (FAIL#7 — no EV_BLOCK_HEADER events).
 * The -import-complete-shielded verb derives its tip bind here. Returns
 * .ok=true with out_root filled on an exact-height hit; .ok=false with a
 * self-describing message on any integrity/format failure or a missing row
 * (the message carries the flat tip so "save predates the header" is
 * distinguishable from corruption). Siblings at one height return an
 * arbitrary row — a caller binding a frontier against a foreign root fails
 * CLOSED downstream, never a silent misbind. */
struct zcl_result block_index_flat_header_at(const char *datadir,
                                             int32_t height,
                                             uint8_t out_hash[32],
                                             uint8_t out_root[32]);

/* Batched cursor over the same integrity-bound flat file. Opening runs
 * the identical open + embedded-verify + format prologue as
 * block_index_flat_header_at exactly once; each read then binary-searches
 * the pinned mapping with the identical lookup and error taxonomy
 * (same codes; messages carry the cursor/read name instead of _at).
 * A range of N heights costs one verify instead of N — the per-read
 * cost drops from O(file size) to O(log rows).
 *
 * The cursor holds no lock of any kind (fd + read mapping only), so it
 * never interacts with the reducer-drive/coins_kv lock order: drive
 * holds coins_kv, this holds nothing. It snapshots the file at open:
 * a concurrent atomic replace is not observed mid-scan. Close is
 * NULL-safe; every open must be closed exactly once. */
struct block_index_flat_cursor;
struct zcl_result block_index_flat_cursor_open(
    const char *datadir, struct block_index_flat_cursor **out);
struct zcl_result block_index_flat_cursor_read(
    struct block_index_flat_cursor *cur, int32_t height,
    uint8_t out_hash[32], uint8_t out_root[32]);
/* The best header the file holds: of the rows the node accepted as headers
 * (BLOCK_VALID_TREE or above) that carry no failure mark, the one with the
 * most chain work, the highest among equals. -112 when there is none. */
struct zcl_result block_index_flat_cursor_best(
    struct block_index_flat_cursor *cur, int32_t *height);
/* The hash of the best header's ancestor at `height`, walked down through
 * prev_hash, so it is a block of the chain that header extends, never a
 * sibling at that height. Each step is one binary search, so the cost grows
 * with the distance below the best header. -110 above the best header,
 * -113 when a parent row is missing. */
struct zcl_result block_index_flat_cursor_best_ancestor(
    struct block_index_flat_cursor *cur, int32_t height, uint8_t out_hash[32]);
void block_index_flat_cursor_close(struct block_index_flat_cursor *cur);
/* Test-only count of block_index_flat_cursor_open calls this process made
 * that tried to open the file, whether or not it opened. Not gated behind
 * ZCL_TESTING: a cheap atomic read, the convention of
 * block_index_cache_envelope_demotions_for_testing. */
uint64_t block_index_flat_cursor_opens_for_testing(void);

/* load_block_index_flat ALWAYS re-derives the pointer-graph-derived fields
 * (nChainWork, nChainTx, skip links, cached branch id) through the canonical
 * forward pass — measured ~861ms on a 3.19M-entry index. The former Tier-2 P2
 * "trust-flat" fast-restart arm that skipped this pass under a verified-clean
 * shutdown binding was removed: it saved <1s but a stale binding (saved best
 * tip <= the coins/fold tip) left pindex_best_header pinned at the coins tip and
 * converged the reducer drive with unfolded bodies (a live wedge). The big
 * fast-restart win — skipping the disk chain-restore + finalize rebuild — is
 * unaffected; it lives in boot_fast_restart_try, not here. */

/* ── SQLite cache (block_index_cache table) ──────────────── */

/* Write all block_index entries to the block_index_cache table.
 * Commits in 50K-row batches for write throughput. */
void save_block_index_recent(struct node_db *ndb, struct main_state *ms);

/* Load block_index from the block_index_cache table.
 * Returns .ok=true if >= 1 entry loaded.  Requires >= 1000 cached rows.
 * The previous bare-bool true/false maps to .ok.
 *
 * Integrity envelope (Wave N hardening, docs/work/FORWARD_PLAN.md item 7.3,
 * services/block_index_cache_envelope.h): a mismatch DEMOTES the cache
 * (discarded, named TRANSIENT blocker, .ok=false so the loader ladder falls
 * through to the next rung) — it is a pure, re-derivable cache, so this
 * NEVER refuses boot. An ABSENT envelope (a cache written before this
 * feature existed) falls back to the pre-existing COUNT(*)>1000 trust. */
struct zcl_result load_block_index_sqlite(struct node_db *ndb, struct main_state *ms);

/* ── node.db `blocks` table hydrate (--importblockindex sink) ─────── */

/* Hydrate the in-memory block_index map from the node.db `blocks` table — the
 * sink the `--importblockindex` CLI bulk-loads header rows into. That import
 * writes NO flat file, NO block_index_cache, and NO datadir LevelDB, so on a
 * freshly-imported datadir every other loader rung leaves a genesis-only map
 * and the node serves H*=0 until the legacy pull rescues it; this rung closes
 * that hole.
 *
 * Each row's header is re-serialized and its PoW hash recomputed; a row whose
 * stored `hash` does not equal that value (J5) is QUARANTINED per-row —
 * db_block_delete purges it, a typed blocker names height+hash+reason, a
 * dumpstate counter (block_index_blocks_hydrate_quarantined) increments, and
 * the load CONTINUES with the remaining rows (the purged height re-fetches via
 * header sync + body_fetch). Only a grossly-shredded table refuses whole.
 * Parent linkage is asserted via the pprev link pass, and nChainWork is
 * recomputed from the linked chain (the imported chain_work column is zero).
 * Entries install HONESTLY as header-only: BLOCK_VALID level clamped to at
 * most BLOCK_VALID_TREE, no HAVE_DATA/HAVE_UNDO (bodies fetched lazily via
 * P2P) — higher validity is never fabricated.
 *
 * Intended as a boot loader rung that fires ONLY when the earlier rungs leave a
 * (near-)empty map yet `blocks` has rows. Returns .ok=true on a non-empty
 * hydrate (even with some rows quarantined); .ok=false (map untouched by the
 * refusal paths) on an empty table, a prepare error, all-rows-poisoned, or the
 * gross-corruption refusal. */
struct zcl_result load_block_index_from_blocks_table(struct node_db *ndb,
                                                     struct main_state *ms);

/* Dumpstate-visible tally (process-monotonic) of poisoned `blocks` rows purged
 * by the load_block_index_from_blocks_table per-row quarantine (J5). Surfaced
 * by diag_block_index_dump_state_json. Reentrant/lock-free. */
int64_t block_index_blocks_hydrate_quarantined(void);

/* Outer bound shared by the per-row quarantine loaders (blocks-hydrate + flat):
 * localized corruption heals per-row (skip + quarantine the offending row), but
 * a source with more than this many poisoned rows is grossly shredded — defer to
 * the whole-file re-derive / reindex recovery rather than seed a lace-riddled
 * map. */
#define BLOCKS_HYDRATE_MAX_QUARANTINE 4096

/* Dumpstate-visible tally (process-monotonic) of block_index.bin flat rows
 * dropped by the per-row PoW-target admission gate in load_block_index_flat.
 * The flat cache stores no solution to hash-bind or re-check Equihash, so this
 * gate re-checks only that each stored hash still meets its own PoW difficulty
 * target; a failing row is dropped from the map (header sync + body_fetch
 * re-supply it). Surfaced by diag_block_index_dump_state_json. Reentrant. */
int64_t block_index_flat_row_quarantined(void);

/* THE per-row admission gate, shared by the flat loader and the projection
 * top-up so a row one drops can never re-enter via the other: effective
 * bits (legacy genesis correction) then block_row_verify (hash vs target,
 * header==NULL). cp==NULL skips the check (admits). A failing row bumps the
 * flat-row quarantine counter + blocker + throttled WARN and returns false;
 * the caller skips it. *effective_bits (optional) gets the bits to store. */
struct chain_params;
/* Side-effect-free half of the gate: same verdict as block_index_row_admit
 * but no quarantine counter, blocker or WARN. For read-only coverage proofs
 * (the shutdown flat-bind) that must agree with the loaders per row. */
bool block_index_row_admissible(int32_t height, const uint8_t hash[32],
                                const uint8_t prev_hash[32], uint32_t n_bits,
                                const struct chain_params *cp,
                                uint32_t *effective_bits);
bool block_index_row_admit(int32_t height, const uint8_t hash[32],
                           const uint8_t prev_hash[32], uint32_t n_bits,
                           const struct chain_params *cp,
                           int64_t *bad_count, uint32_t *effective_bits);

/* ── LevelDB block tree ──────────────────────────────────── */

/* Load block_index from LevelDB block tree database.
 * Post-processes: recomputes nChainWork, nChainTx, skip links,
 * branch IDs, and failed-child propagation.
 * If btdb_open is false and no entries exist, inserts genesis.
 *
 * Returns ZCL_OK on success (including the empty-but-genesis-seeded case).
 * On failure the result self-describes the cause (Law 2, "one way out"):
 *   code -1  LevelDB block-tree deserialization failed (corruption)
 *   code -2  out of memory allocating the post-load sort array (io/resource)
 *   code -3  csr rejected the genesis tip commit (integrity)
 * The previous bare-bool true/false maps to .ok true/false. */
struct zcl_result load_block_index(struct main_state *ms,
                       const struct chain_params *params,
                       struct block_tree_db *btdb, bool btdb_open);

/* Supplied wire is validated and persisted before the fresh tip is published. */
struct zcl_result load_block_index_with_genesis(struct main_state *ms,
                       const struct chain_params *params,
                       struct block_tree_db *btdb, bool btdb_open,
                       const uint8_t *wire, size_t wire_len, const char *datadir);

/* ── Shared internal helpers ─────────────────────────────────────── */

struct block_index;

/* Persisted-FAILED-bit trust policy verdict for one just-loaded entry
 * (block_index_apply_persisted_failure_trust). */
enum block_index_failure_trust_action {
    BLOCK_FAILURE_TRUST_NONE = 0, /* no persisted FAILED bit — left untouched */
    BLOCK_FAILURE_TRUST_STRIPPED, /* below the ROM checkpoint — bits stripped */
    BLOCK_FAILURE_TRUST_DEMOTED,  /* above — demoted to a revalidation candidate */
    BLOCK_FAILURE_TRUST_OPERATOR_KEPT, /* operator invalidateblock — verdict kept */
};

/* Reconcile a just-loaded block_index entry's PERSISTED negative verdict against
 * the baked ROM checkpoint trust boundary. Called per entry by the flat and
 * SQLite loaders (single-threaded, right after nHeight + nStatus are seated),
 * so it is O(1) per entry and adds NO extra boot-time scan.
 *
 *   Below the baked ROM checkpoint height (get_rom_state_checkpoint()->height):
 *     the state is checkpoint-trusted and re-derived from the baked keystone —
 *     STRIP any persisted BLOCK_FAILED_VALID/FAILED_CHILD (never trust a
 *     persisted verdict below the ROM), and do not flag revalidation.
 *
 *   Above it: a persisted FAILED verdict is a revalidation CANDIDATE, never
 *     final — clear the real FAILED bits (so a STALE bit can never exclude this
 *     block from find_most_work_chain / promote_best_header before revalidation
 *     re-confirms it — the "stale BLOCK_FAILED_VALID wedges tip" class) and set
 *     the node-local BLOCK_REVALIDATE_PENDING marker. The stages re-run full
 *     validation when the fold reaches the block; a GENUINE failure is re-set
 *     fresh by the connect path, so behavior for genuinely-failed blocks is
 *     unchanged (no weakening).
 *
 * Exception: BLOCK_OPERATOR_INVALID (set by invalidateblock, cleared only by
 * reconsiderblock) is an operator decision with no evidence to re-derive it
 * from, so it is kept (BLOCK_FAILURE_TRUST_OPERATOR_KEPT) at every height.
 *
 * The BLOCK_REVALIDATE_PENDING marker is runtime-derived: any bit a prior save
 * round-tripped to disk is cleared first, so it reflects only THIS load. Returns
 * the action taken (for the caller's per-load summary + the process counters). */
enum block_index_failure_trust_action
block_index_apply_persisted_failure_trust(struct block_index *pindex,
                                           int32_t checkpoint_height);

/* Process-monotonic tallies of persisted FAILED bits the loaders reconciled:
 * stripped below the ROM checkpoint, or demoted to revalidation candidates above
 * it. Surfaced by diag_block_index_dump_state_json. Reentrant/lock-free. */
int64_t block_index_failed_bits_stripped(void);
int64_t block_index_failed_bits_demoted(void);
/* Operator invalidateblock roots kept at load (BLOCK_FAILURE_TRUST_OPERATOR_KEPT).
 * Each is also logged with its height and hash. Reentrant/lock-free. */
int64_t block_index_operator_invalid_kept(void);

/* One entry's nChainWork from its parent (or, parentless, its own proof; the
 * registered FlySync island root keeps its recorded work). The loader, the
 * top-up and the forward pass all derive work through it. */
void block_index_set_chainwork(struct block_index *bi);

/* Forward pass over a height-sorted block_index array: recompute
 * nChainWork, nChainTx, skip links, cached branch id, and failed-child
 * propagation from each entry's (already-linked) pprev. Shared by the
 * LevelDB loader (load_block_index) and the projection rebuild so both compute
 * the pointer-graph-derived fields identically. `sorted` must be height-ASC
 * ordered. */
void block_index_forward_pass(struct block_index **sorted, size_t count);

/* Publish the max-chainwork header of a just-loaded, forward-passed map into
 * pindex_best_header and seat it in the active_chain[] window (THE LINCHPIN so
 * active_chain_tip() is non-NULL over a freshly-hydrated header map). Shared by
 * the LevelDB rung and the `blocks`-table hydrate (block_index_blocks_hydrate.c)
 * so both anchor the getheaders locator identically. Idempotent + work-ranked
 * (never downgrades); changes only which header the locator anchors at, never
 * consensus validity/coins/H*. `sorted` must be height-ASC. */
void promote_best_header_after_load(struct main_state *ms,
                                    struct block_index **sorted, size_t count);

/* ── Projection-backed boot rebuild (event_log -> projection -> map) ───── */

/* Rebuild the in-memory block_index map purely from the
 * block_index_projection (the log-derived authoritative source), then
 * seed the active tip from the tip_finalize cursor in progress.kv.
 *
 * This is the reducer-aligned boot rebuild. It does NOT touch any
 * $HOME/.zclassic path.
 *
 * Sequence:
 *   1. block_index_projection_catch_up(bip) — drain the event log.
 *   2. block_index_projection_iterate — fold every disk_block_index into
 *      ms->map_block_index via chainstate_insert_block_index (fields per
 *      block_index_db.c. Block-file payload positions are copied exactly;
 *      the projection records this node's own positions in the same format).
 *   3. Link pprev via the carried hashPrev.
 *   4. Forward pass: recompute nChainWork, nChainTx, skip links, branch
 *      ids, failed-child propagation (mirrors load_block_index post-load).
 *   5. Seed the tip: read the tip_finalize cursor from `progress_db`
 *      (stage_cursor table), look up the finalized tip hash at cursor-1,
 *      find that block_index, set the authoritative tip + publish via
 *      chain_set_active_tip.
 *
 * Empty projection (cold datadir) → no entries folded, no tip set,
 * returns ZCL_OK (the node sits at genesis; fast_sync seeds it).
 *
 * `bip` is the open projection; `progress_db` is the progress.kv handle
 * (progress_store_db()). Both may be NULL — a NULL `bip` makes this a
 * no-op (returns ZCL_OK, empty map); a NULL `progress_db` skips the tip
 * seed (map rebuilt, no tip published).
 *
 * Returns .ok=true on success (including the empty case), .ok=false on a
 * hard fold/iterate error — the previous bare-bool true/false maps to .ok. */
struct zcl_result load_block_index_from_projection(struct main_state *ms,
                                      const struct chain_params *params,
                                      struct block_index_projection *bip,
                                      struct sqlite3 *progress_db);

/* Max forward gap the finalized-tip seed will adopt in one shot, measured
 * against the SAME effective_floor that drives the walk (cur_h for the
 * extend branch, 0 for the genesis-root branch). A larger gap means the
 * active chain is not yet at the coins/UTXO frontier (the full-restore
 * loaders' job), so the seed no-ops instead of walking the whole chain —
 * this is the load-bearing mainnet refusal (≈3.1M > 50000). */
#define BLOCK_INDEX_LOADER_SEED_MAX_GAP 50000

/* FORWARD-ONLY finalized-tip seed for the NORMAL boot path.
 *
 * After the normal loaders establish the active tip from the coins/UTXO
 * authority, this adopts the durable tip_finalize frontier ONLY when it is a
 * strictly-higher, CONTIGUOUS forward extension — every intermediate block
 * HAVE_DATA + script-valid + failure-free.
 *
 * TWO structural branches, selected SOLELY on active_chain_cached_tip()==NULL:
 *   - cached tip != NULL (extend-live-chain): the pprev walk down to the cached
 *     tip's height MUST land pointer-equal on that cached active tip — a pure
 *     forward extension, never a fork.
 *   - cached tip == NULL (genesis-root): the durable finalized tip exists but
 *     the coins authority never installed a cached tip (the kill-9-at-genesis
 *     class). Walk pprev all the way to height 0, requiring the terminus to be
 *     the CANONICAL genesis (params->consensus.hashGenesisBlock), then install
 *     + densify the [0..tip] window. This is the load-bearing recovery for a
 *     fresh node that mined N blocks, was kill-9'd, and rebooted to a NULL
 *     cached active tip.
 *
 * Both branches are bounded by BLOCK_INDEX_LOADER_SEED_MAX_GAP against the
 * SAME effective_floor that drives the walk (cached tip height for extend, 0
 * for genesis-root) — so a pathological NULL-tip mainnet boot (tip≈3.1M,
 * floor=0) REFUSES rather than walking millions of pprev links. A runtime
 * finalized<=coins precondition (coins_kv_get_applied_height >= tip_height)
 * gates install so a height with no coins behind it is never published.
 *
 * It never rewinds the tip, never swaps a fork, and never mutates the
 * tip_finalize_log or any cursor (read only), so a sparse/header-only frontier
 * yields a no-op rather than a hole.
 *
 * Returns 1 = seeded forward, 0 = no-op, -1 = error.
 *
 * WIRED at engine/composition/src/boot_services.c right after staged_sync_supervisor_register
 * (which runs tip_finalize_stage_init → registers the chain-height authority and
 * seeds it from the coins-restore tip). That is the race-free window: the
 * authority is live (so active_chain_height reads the real coins tip, not the
 * genesis value seen earlier in boot) but the runtime services / reducer ingest
 * have not started yet. Safe to call anywhere: it no-ops unless the finalized
 * frontier is a small, strictly-higher, contiguous have-data + script-valid
 * extension landing on the current tip. */
int block_index_loader_seed_tip_from_finalized(struct main_state *ms,
                                               const struct chain_params *params,
                                               struct sqlite3 *progress_db);

/* DURABLE, crash-recoverable cold-import staged-sync seed.
 *
 * A cold LDB import (utxo_recovery_import_ldb, ldb_import_found branch) seeds
 * the coins set + CSR-commits the public tip to H but NEVER seeds the 8 staged
 * reducer stage logs, so reducer_frontier_compute_hstar stays at the compiled
 * checkpoint and the staged-sync reducer cannot advance past the import floor. The
 * import path writes a DURABLE anchor (cold_import_seed_anchor_height/hash) to
 * node_db state; this consumer re-derives the wedge EVERY boot from that
 * durable marker plus the live frontier, so a kill-9 mid-seed self-heals on the
 * next boot.
 *
 * Fires the TRUSTED seed (tip_finalize_stage_seed_anchor(H, hash, true) — the
 * same fast-sync trust model snapshot_apply.c uses) ONLY when ALL hold:
 *   (1) the durable anchor (H, hash) is present (a real ldb_import_found ran),
 *   (2) the live active tip is exactly that (H, hash) and H >= the SHA3
 *       checkpoint anchor (partial/rewound import is excluded),
 *   (3) reducer_frontier_compute_hstar(progress_db) is far below H (the
 *       genuinely-pinned signal — NOT the tip_finalize cursor, which the boot
 *       reconcile clamp force-stamps to H+1 on every cold-import boot).
 * It sets coins_applied_height = H+1 first (the utxo_apply cursor convention),
 * then seeds. Forward-only, deletes no rows, idempotent (the gate self-clears
 * once H* == H). Returns 1 = seeded, 0 = no-op, -1 = error.
 *
 * WIRED right after block_index_loader_seed_tip_from_finalized in boot_services.c. */
int block_index_loader_seed_stages_from_cold_import(struct main_state *ms,
                                                    struct node_db *ndb,
                                                    struct sqlite3 *progress_db);

/* SYNC-STRENGTH W1-L1 — cold-start auto-seed from an imported block index.
 *
 * A fresh node built via the two-step recipe (`--importblockindex <legacy
 * datadir>` then a normal boot) has the FULL header/block index but an EMPTY
 * coins_kv and NO durable cold-import seed provenance key — `--importblockindex`
 * seeds ONLY the block index, never coins_kv or the reducer cursors — so
 * block_index_loader_seed_stages_from_cold_import returns 0 and the reducer
 * folds the eight stages from GENESIS instead of resuming at the baked SHA3
 * checkpoint anchor (h=3,056,758).
 *
 * When (1) coins_kv is EMPTY, (2) the loaded block index contains the checkpoint
 * block at exactly the checkpoint height (the header chain WAS imported past the
 * anchor), and (3) a SHA3-checkpoint-bound anchor snapshot artifact is reachable
 * (<datadir>/utxo-anchor.snapshot, fully body-SHA3-verified AND independently
 * bound to the compiled checkpoint — boot_refold_from_anchor_artifact_available,
 * the W1-L3 gate), this routes the cold start through the EXISTING atomic anchor
 * installer boot_refold_from_anchor_reset: it FULL-resets coins_kv, re-seeds the
 * SHA3-verified anchor set, HARD-ASSERTS it == the compiled checkpoint (FATAL on
 * mismatch), forces the 8 stage cursors to the anchor, and seeds the tip_finalize
 * base there — all under the installer's own transactions (all-or-nothing; never
 * a mixed-provenance seed). The fold then climbs the ~131k-block TAIL from the
 * anchor to the imported header tip over bodies the body_fetch stage pulls
 * lazily (the from-genesis mechanism, started 3.05M blocks higher), then marks
 * refold_from_anchor so the L0 floor holds at the anchor.
 *
 * We do NOT set COLD_IMPORT_SEED_HEIGHT_KEY: the from-anchor reset forces the
 * cursors to the anchor directly (a superset of what that key achieves) and
 * clears the cold-import provenance, so arming both would double-seed with
 * conflicting provenance — the single-provenance atomic install IS this path.
 *
 * FAIL-CLOSED: if the checkpoint or the verified snapshot is absent, returns
 * 0 — the caller falls through to the UNCHANGED genesis-fold behavior; never a
 * faked seed. Consensus validity math is untouched (only WHERE the reducer
 * cursors start changes, and only after the anchor set re-verifies against the
 * baked checkpoint). Returns 1 iff a from-anchor refold was armed (caller then
 * SKIPS the cold-import seed), else 0 (int return matches the sibling
 * block_index_loader_seed_stages_from_cold_import convention). WIRED into the
 * seed-vs-anchor decision in boot_services.c, after
 * boot_refold_from_anchor_arm_if_torn. */
int block_index_loader_arm_cold_start_from_index(struct main_state *ms,
                                                 struct node_db *ndb,
                                                 struct sqlite3 *progress_db);

/* (2a.5) BOOT-TIME TORN-IMPORT GATE — the durable forward-evidence verdict
 * that runs on a cold-import boot BEFORE the forward-only early-return (the
 * live wedge sits in the forward-applied region). Its own focused TU; the
 * full contract + the THREE-condition durability guard live in
 * block_index_loader_torn_gate.c.
 *
 * Returns true iff a GENUINELY-UNRECOVERABLE tear fired the verdict (the caller
 * MUST then refuse to bless and return its no-bless 0 — the gate stamps
 * NOTHING, so H* stays pinned at the compiled checkpoint). false = no tear /
 * transient-only / not-yet-refused → the caller proceeds. Caller passes the
 * already-validated seed height H and the SHA3 checkpoint. */
bool block_index_loader_torn_import_gate_fires(struct main_state *ms,
                                               struct sqlite3 *progress_db,
                                               int32_t H, int32_t checkpoint);

/* PURE detect predicate — the SAME three-condition durability guard as
 * block_index_loader_torn_import_gate_fires, but with NO event/blocker
 * side-effects. Returns true iff a genuinely-unrecoverable tear is present;
 * *out_hole_h / *out_ceiling (nullable) receive the load-bearing coordinates.
 * The boot from-anchor auto-arm consults this so it can decide to REPAIR (refold
 * from the anchor) instead of paging an operator; the gate-fires verdict above
 * remains the FATAL fallback when arming is impossible. Read-only on
 * progress.kv. */
bool block_index_loader_torn_import_detect(struct main_state *ms,
                                           struct sqlite3 *progress_db,
                                           int32_t checkpoint,
                                           int32_t *out_hole_h,
                                           int32_t *out_ceiling);

/* Shared projection-rebuild front door for boot (see the .c for contract).
 * Folds block_index_projection into ms's map, accepts iff the folded map has
 * > min_entries nodes. `publish_tip`=true publishes the cursor tip (the
 * projection-as-authority -rebuildfromlog path); =false does a PURE map
 * rebuild with NO tip publish (the kill-9 fallback — the coins authority +
 * the guarded forward seed own the tip). Returns .ok=true on accept; the
 * previous bare-bool true/false maps to .ok. */
struct zcl_result boot_try_rebuild_block_index_from_projection(struct main_state *ms,
                                                  const struct chain_params *params,
                                                  size_t min_entries,
                                                  bool publish_tip);

/* Projection top-up for the NORMAL boot path (defect #10, task #29).
 *
 * The flat/LevelDB loaders only know the last boot-time save; every block
 * connected since then exists durably ONLY in the event log → projection.
 * This folds the projection over the loaded map RAISE-ONLY: applies
 * HAVE_DATA + nFile/nDataPos an entry lacks, raises nTx and the
 * BLOCK_VALID level, inserts entries the loaders never saw (with pprev
 * link + bounded chainwork), and recovers nTx from the block file for
 * legacy rows emitted with n_tx=0 (hash-bound read-back). It never
 * lowers a field, never copies FAILED bits, and refuses rows whose
 * height disagrees with the loaded entry (logged, counted).
 *
 * Call AFTER the legacy loaders and BEFORE boot's nChainTx propagation
 * pass, which turns the topped-up nTx into the connected nChainTx chain
 * the boot scan and active-chain rebuild key on. NULL projection → no-op
 * true. Returns false only on a hard projection iterate/OOM error. */
bool block_index_projection_topup_with(struct block_index_projection *bip,
                                       struct main_state *ms,
                                       const char *datadir);
bool block_index_projection_topup(struct main_state *ms,
                                  const char *datadir);

/* node.db forward-extent top-up — cold-import restart-fragility fix.
 *
 * A node that cold-imported a UTXO snapshot (seed anchor at H_seed) and
 * forward-synced past it has, after a flat-index reload, the contiguous
 * chain up to ~H_seed in the map PLUS the seed anchor as a DETACHED
 * non-genesis root (its pprev chain to genesis is legitimately absent —
 * a UTXO-snapshot base is not P2P-downloaded). coins_best (the coins
 * authority) is the forward tip; the window (H_seed, coins_best] is
 * body-backed/connected (status>=3) in node.db `blocks` but is NOT
 * linked into the in-memory block index, so the seed anchor stays an
 * orphan tip and the coins-best restore refuses → tip drops to genesis.
 *
 * This folds ONLY that prev-linked, body-backed window [H_seed+1 ..
 * coins_best] from node.db `blocks` into ms->map_block_index RAISE-ONLY:
 * it inserts entries the loaders never saw (with pprev link + bounded
 * chainwork), applies HAVE_DATA + nFile/nDataPos an entry lacks, and
 * raises nTx + the BLOCK_VALID level. It NEVER lowers a field, never
 * copies FAILED bits, refuses (logs) any height conflict, and bounds the
 * scan to the window (hundreds of rows — never a full chain scan).
 *
 * STRICT NO-OP when there is no durable cold-import seed anchor (any
 * normal / P2P-origin datadir), when the window is empty, or when the
 * seed anchor block is not held in the map at exactly H_seed.
 *
 * Call AT THE SAME boot point as block_index_projection_topup (after the
 * legacy loaders, before the nChainTx propagation pass). `ndb` is the
 * open node.db (the seed-anchor provenance + `blocks` source); a NULL or
 * closed `ndb` makes it a no-op true. `progress_db` is the coins
 * authority (coins_best = coins_applied_height - 1); a NULL `progress_db`
 * makes it a no-op true. Returns false only on a hard alloc error. */
bool block_index_node_db_topup_with(struct main_state *ms,
                                    struct node_db *ndb,
                                    struct sqlite3 *progress_db,
                                    const char *datadir);
bool block_index_node_db_topup(struct main_state *ms,
                               struct node_db *ndb,
                               const char *datadir);

#ifdef ZCL_TESTING
/* Test oracle: true makes the node.db top-up read its window with one
 * db_block_find_by_height per height (the pre-range-scan path). */
extern bool g_node_db_topup_perheight_oracle;
/* Rows the last node.db top-up read from node.db (0 when it resumed past a
 * proven-clean prefix and the remainder was empty). */
extern size_t g_node_db_topup_last_rows_seen;
#endif

#endif /* ZCL_SERVICES_BLOCK_INDEX_LOADER_H */
