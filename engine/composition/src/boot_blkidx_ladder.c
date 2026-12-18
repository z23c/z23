/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * PURPOSE: The block-index load ladder, folded out of engine/composition/src/boot.c
 * app_init into a const rung table. Each rung is { name, applicable, load,
 * post }. The verified snapshot rung follows the optional projection rebuild
 * and precedes the flat rung; every refusal uses the unchanged fallback order.
 * Legacy rung numbers below are stable identifiers, not table indices. The
 * driver fires each applicable load and optional post and bumps its counter.
 * This file owns dispatch, post-load repair, flat_union_tainted and counters.
 * Split out of boot.c for the E1 file-size ceiling (same seam pattern as
 * engine/composition/src/boot_legacy_import.c). */

#include "config/boot_blkidx_ladder.h"
#include "config/boot_internal.h"

#include "config/boot.h"                     /* app_context, boot_dispatch_blocks_table_hydrate */
#include "config/boot_shutdown_marker.h"
#include "services/block_index_loader.h"     /* load_block_index* / rebuild / save_block_index_flat */
#include "services/block_index_snapshot.h"
#include "storage/block_index_projection.h"  /* verified bound-delta preflight */
#include "models/block.h"                     /* db_block, db_block_find_by_height, db_block_max_height */
#include "controllers/sync_controller.h"      /* node_db_sync_get_tip_height / _hash */
#include "validation/main_state.h"            /* struct main_state, map_block_index */
#include "validation/chainstate.h"            /* block_index, block_map_find */
#include "chain/chainparams.h"
#include "util/util.h"
#include "chain/chain.h"                       /* struct uint256, block_index fields */
#include "event/event.h"                       /* event_emitf, EV_BOOT_BLOCK_INDEX */
#include "platform/time_compat.h"              /* platform_time_wall_time_t */
#include "json/json.h"
#include "base/safe_alloc.h"
#include "config/boot_cursor_state.h"          /* boot_cursor_propagate_nchaintx */
#include "config/boot_memory_guard.h"
#include "services/block_index_integrity.h"
#include "util/log_macros.h"                   /* LOG_WARN */
#include "boot_timing_marks_internal.h"       /* boot_clock_ms, boot_submark */
#include "platform/file_metadata.h"

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* ── Rungs ──────────────────────────────────────────────────────────
 * Each rung keeps the EXACT applicability condition + action of the inline
 * ladder it replaces. `applicable` decides whether the rung runs at all;
 * `load` performs the (unchanged) loader call and folds the result into the
 * shared context; `post` runs after a successful applicability match (used
 * only by the LevelDB rung's flat_union_tainted-guarded flat re-save).
 * Ordering is authoritative and MUST match the original chain. */

/* Rung 0 — projection-as-authority rebuild (-rebuildfromlog).
 * Original guard: `ctx->boot_from_log && rebuild(...,1000,true).ok`. When it
 * accepts, rebuilt_from_log latches and every later rung is suppressed; on a
 * non-accept it falls through to the legacy loaders so a sparse/empty
 * projection never bricks boot. */
static bool rung_from_log_applicable(const struct boot_blkidx_load_ctx *c)
{
    return c->ctx->boot_from_log;
}
static bool rung_from_log_load(struct boot_blkidx_load_ctx *c)
{
    struct zcl_result result = boot_try_rebuild_block_index_from_projection(
            c->st, c->params, 1000, /*publish_tip=*/!chain_research_profile_current());
    if (result.ok) {
        c->rebuilt_from_log = true;
        c->loaded = true;
        return true;
    }
    if (chain_research_profile_current() && result.code == -6)
        c->genesis_failed = true;
    return false;
}

/* Rung 1 -- flat file (mmap, <2s). Runs only when neither the projection nor
 * the verified snapshot has already populated the map. */
static bool rung_flat_applicable(const struct boot_blkidx_load_ctx *c)
{
    return !c->rebuilt_from_log && !c->loaded;
}

static bool rung_flat_binding_eligible(const struct shutdown_clean_binding *b)
{
    return b->fr_valid &&
           b->fr_tip_height >= 0 &&
           b->fr_tip_height <= INT32_MAX &&
           b->fr_block_index_count > 0 &&
           b->fr_block_index_count <= UINT32_MAX;
}

static bool rung_flat_resume_eligible(const struct boot_blkidx_load_ctx *c,
                                      struct shutdown_clean_binding *binding)
{
    return c->ctx && !chain_research_profile_current() &&
           !c->ctx->reindex_chainstate &&
           boot_shutdown_marker_peek_fast_restart_binding(binding) &&
           rung_flat_binding_eligible(binding);
}

/* True when no resume sidecar is present. A missing path is not a sidecar. */
static bool rung_flat_sidecar_missing(const char *datadir)
{
    char path[1088];
    int n = snprintf(path, sizeof(path), "%s/.block_index.arena.meta", datadir);
    if (n < 0 || (size_t)n >= sizeof(path))
        return false; // raw-return-ok:path does not name a sidecar
    struct platform_file_metadata meta;
    return platform_file_metadata_read(path, &meta) != PLATFORM_FILE_METADATA_OK;
}

/* Canonical file-backed flat load only: remembered identity, marker count,
 * no dirty cold span. Resume that kept its sidecar is not a publish. */
static bool rung_flat_publish_inputs_ok(
    const struct boot_blkidx_load_ctx *c,
    const struct shutdown_clean_binding *binding,
    struct block_index_flat_identity *id)
{
    if (!c || !c->loaded || !c->ctx || !c->ctx->datadir || !c->st ||
        !binding || !id)
        return false; // raw-return-ok:flat publish has no verified load
    if (!rung_flat_sidecar_missing(c->ctx->datadir))
        return false; // raw-return-ok:resume kept the sidecar
    if (!block_index_flat_verified_identity(c->ctx->datadir, id))
        return false; // raw-return-ok:flat load did not remember identity
    if (id->row_count == 0 ||
        id->row_count != c->st->map_block_index.size ||
        id->row_count != (uint64_t)binding->fr_block_index_count)
        return false; // raw-return-ok:partial load or extra rows
    struct block_index_flat_cold_span span = {0};
    bool viewed = block_index_flat_cold_span_view(c->st, &span);
    bool dirty = viewed && span.scan_dirtied;
    if (viewed)
        block_index_flat_cold_span_release(&span);
    return !dirty;
}

/* After a declined resume, publish the sidecar for the verified marker tip.
 * Persist failure leaves the loaded map; the next boot repeats the flat load. */
static void rung_flat_publish_sidecar(
    struct boot_blkidx_load_ctx *c,
    const struct shutdown_clean_binding *binding,
    bool map_started_empty)
{
    struct block_index_flat_identity id;
    if (!map_started_empty || !rung_flat_publish_inputs_ok(c, binding, &id))
        return;
    if (block_index_arena_persist(
            c->ctx->datadir, c->st, &id,
            (int32_t)binding->fr_tip_height, binding->fr_tip_hash,
            /*live_boot=*/true))
        return;
    LOG_INFO("block_index_arena",
             "boot sidecar publish failed after verified flat load; "
             "loaded map kept");
}

static bool rung_flat_load(struct boot_blkidx_load_ctx *c)
{
    /* Captured before bil_flat_load. Only an empty map is the arena's
     * whole index; a resident row must not be published as a sidecar. */
    bool map_started_empty = c->st->map_block_index.size == 0;
    struct shutdown_clean_binding binding;
    if (rung_flat_resume_eligible(c, &binding)) {
        struct block_index_arena_expectation expected = {
            .entry_count = (uint32_t)binding.fr_block_index_count,
            .tip_height = (int32_t)binding.fr_tip_height,
        };
        memcpy(expected.tip_hash, binding.fr_tip_hash, 32);
        c->loaded = load_block_index_flat_or_resume(
            c->ctx->datadir, c->st, &expected).ok;
        if (c->loaded)
            rung_flat_publish_sidecar(c, &binding, map_started_empty);
        return c->loaded;
    }
    c->loaded = load_block_index_flat(c->ctx->datadir, c->st).ok;
    return c->loaded;
}

#ifdef ZCL_TESTING
bool boot_test_rung_flat_load(struct boot_blkidx_load_ctx *c)
{
    return rung_flat_load(c);
}
#endif

/* Rung 2 — SQLite block_index cache. */
static bool rung_sqlite_applicable(const struct boot_blkidx_load_ctx *c)
{
    return !c->rebuilt_from_log && !c->loaded && c->ndb->open;
}
static bool rung_sqlite_load(struct boot_blkidx_load_ctx *c)
{
    c->loaded = load_block_index_sqlite(c->ndb, c->st).ok;
    return c->loaded;
}

/* Rung 3 — kill-9 recovery: a node SIGKILL'd with no clean shutdown never
 * wrote the flat/SQLite caches, so the legacy loaders above yield an
 * empty/genesis-only map. Rebuild PURELY from the durable per-block
 * block_index_projection, publish_tip=false (the coins/UTXO authority owns
 * the tip; the guarded forward seed advances it). Fires ONLY when the legacy
 * loaders came back empty (map.size<=1) — never reached on a real
 * multi-million-entry boot. */
static bool rung_kill9_applicable(const struct boot_blkidx_load_ctx *c)
{
    return !c->rebuilt_from_log && c->st->map_block_index.size <= 1;
}
static bool rung_kill9_load(struct boot_blkidx_load_ctx *c)
{
    struct zcl_result result = boot_try_rebuild_block_index_from_projection(
            c->st, c->params, 1, /*publish_tip=*/false);
    if (result.ok) {
        c->loaded = true;
        return true;
    }
    if (chain_research_profile_current() && result.code == -6)
        c->genesis_failed = true;
    return false;
}

/* Rung 4 — flat-union taint check (no load; a validation gate). If the loaded
 * flat file has far fewer entries than the chain (stale), drop `loaded` to
 * fall through to LevelDB. If the persisted sync tip hash maps to the WRONG
 * height in the loaded map, the flat is a corrupt union: drop `loaded` AND set
 * flat_union_tainted so the LevelDB rung's mid-boot flat re-save is suppressed
 * (persisting the union would launder the poison record into every future
 * boot — otherwise a height-0 stub can survive across boots).
 * The heal happens later this boot; the shutdown save persists
 * the healed map. */
static bool rung_taint_applicable(const struct boot_blkidx_load_ctx *c)
{
    return !c->rebuilt_from_log && c->loaded && c->ndb->open;
}

/* How a candidate tip hash sits in the loaded flat map. */
enum rung_taint_tip_kind {
    RUNG_TAINT_TIP_MATCH = 0,
    RUNG_TAINT_TIP_PREDATES,
    RUNG_TAINT_TIP_MISMATCH,
};

/* Sync tip height, or the blocks-table max when the sync tip is unset. */
static int64_t rung_taint_resolve_db_height(struct node_db *ndb)
{
    int64_t db_height = node_db_sync_get_tip_height(ndb);
    if (db_height < 0)
        db_height = db_block_max_height(ndb);
    return db_height;
}

/* True when the loaded flat map is far behind the chain. */
static bool rung_taint_flat_is_stale(int64_t db_height, size_t flat_count)
{
    return db_height > 0 && (int64_t)flat_count < db_height - 1000;
}

/* Classify tip_hash_bytes against the loaded flat map. On MISMATCH,
 * *mapped_height is the flat entry's height, or -1 when the hash is
 * absent. MATCH and PREDATES leave *mapped_height unchanged. */
static enum rung_taint_tip_kind rung_taint_classify_tip_hash(
    struct boot_blkidx_load_ctx *c, int64_t db_height,
    const uint8_t tip_hash_bytes[32], int *mapped_height)
{
    struct uint256 tip_hash;
    memcpy(tip_hash.data, tip_hash_bytes, 32);
    struct block_index *flat_tip =
        block_map_find(&c->st->map_block_index, &tip_hash);
    if (!flat_tip || (int64_t)flat_tip->nHeight != db_height) {
        bool absent_and_journaled = !flat_tip &&
            db_height <= INT32_MAX &&
            block_index_projection_bound_covers_tip(
                block_index_projection_singleton(), c->ctx->datadir,
                tip_hash_bytes, (int32_t)db_height);
        if (absent_and_journaled)
            return RUNG_TAINT_TIP_PREDATES;
        *mapped_height = flat_tip ? flat_tip->nHeight : -1;
        return RUNG_TAINT_TIP_MISMATCH;
    }
    return RUNG_TAINT_TIP_MATCH;
}

static bool rung_taint_load(struct boot_blkidx_load_ctx *c)
{
    int64_t db_height = rung_taint_resolve_db_height(c->ndb);
    size_t flat_count = c->st->map_block_index.size;
    if (rung_taint_flat_is_stale(db_height, flat_count)) {
        printf("Block index flat: stale (%zu entries vs chain height %lld)"
               " — reloading from LevelDB\n",
               flat_count, (long long)db_height);
        fflush(stdout);
        c->loaded = false;  /* fall through to LevelDB */
        block_index_flat_cold_span_mark_scan_dirty(c->st, NULL);
    }

    /* Consistency check: the persisted sync projection cursor must exist in
     * the loaded flat block index AT THE CORRECT HEIGHT. Use
     * node_state sync_projection_tip_hash/height first: the blocks table can
     * lag by a block after crash recovery or catchup flushing. */
    if (c->loaded && db_height > 0) {
        uint8_t tip_hash_raw[32];
        bool have_tip_hash = node_db_sync_get_tip_hash(c->ndb, tip_hash_raw);
        int mapped_height = -1;
        if (have_tip_hash) {
            enum rung_taint_tip_kind verdict = rung_taint_classify_tip_hash(
                c, db_height, tip_hash_raw, &mapped_height);
            if (verdict == RUNG_TAINT_TIP_PREDATES)
                printf("Block index flat: authenticated snapshot predates "
                       "SQLite tip %lld; verified projection delta covers "
                       "the tip\n", (long long)db_height);
            else if (verdict == RUNG_TAINT_TIP_MISMATCH) {
                fprintf(stderr,
                    "Block index flat: tip hash maps to wrong "
                    "height (%d vs SQLite %lld). Corrupt flat "
                    "file — reloading from SQLite.\n",
                    mapped_height,
                    (long long)db_height);
                c->loaded = false;
                c->flat_union_tainted = true;
                block_index_flat_cold_span_mark_scan_dirty(c->st, NULL);
            }
        } else {
            struct db_block tip_blk;
            if (db_block_find_by_height(c->ndb, (int)db_height, &tip_blk)) {
                enum rung_taint_tip_kind verdict =
                    rung_taint_classify_tip_hash(
                        c, db_height, tip_blk.hash, &mapped_height);
                if (verdict == RUNG_TAINT_TIP_PREDATES)
                    printf("Block index flat: authenticated snapshot "
                           "predates SQLite tip %lld; verified projection "
                           "delta covers the tip\n",
                           (long long)db_height);
                else if (verdict == RUNG_TAINT_TIP_MISMATCH) {
                    fprintf(stderr,
                        "Block index flat: tip hash maps to wrong "
                        "height (%d vs SQLite %lld). Corrupt flat "
                        "file — reloading from SQLite.\n",
                        mapped_height,
                        (long long)db_height);
                    c->loaded = false;
                    c->flat_union_tainted = true;
                    block_index_flat_cold_span_mark_scan_dirty(c->st, NULL);
                }
            }
        }
    }
    return false;
}

/* The table dispatches this verified-clean rung before the flat rung. */
static bool rung_snapshot_applicable(const struct boot_blkidx_load_ctx *c)
{
    return !c->rebuilt_from_log && !c->loaded && c->ndb && c->ndb->open;
}

static bool rung_snapshot_db_matches(
    const struct boot_blkidx_load_ctx *c,
    const struct shutdown_clean_binding *binding)
{
    if (binding->fr_tip_height < 0 ||
        binding->fr_tip_height > INT32_MAX ||
        binding->fr_block_index_count <= 0 ||
        binding->fr_block_index_count > UINT32_MAX)
        return false;
    int64_t height = rung_taint_resolve_db_height(c->ndb);
    if (height != binding->fr_tip_height) return false;
    uint8_t hash[32];
    if (node_db_sync_get_tip_hash(c->ndb, hash))
        return memcmp(hash, binding->fr_tip_hash, 32) == 0;
    struct db_block tip;
    return db_block_find_by_height(c->ndb, (int)height, &tip) &&
           memcmp(tip.hash, binding->fr_tip_hash, 32) == 0;
}

static bool rung_snapshot_load(struct boot_blkidx_load_ctx *c)
{
    struct shutdown_clean_binding binding;
    if (!boot_shutdown_marker_peek_fast_restart_binding(&binding) ||
        !rung_snapshot_db_matches(c, &binding))
        return false;
    struct block_index_snapshot_expectation expected = {
        .entry_count = (uint32_t)binding.fr_block_index_count,
        .tip_height = (int32_t)binding.fr_tip_height,
    };
    memcpy(expected.tip_hash, binding.fr_tip_hash, 32);
    c->loaded = load_block_index_snapshot(
        c->ctx->datadir, c->st, c->params, &expected).ok;
    return c->loaded;
}

/* Rung 5 — hydrate the map from the node.db `blocks` table (the
 * --importblockindex CLI's sink). Dispatch fires on blocks-table-vs-map-size,
 * NOT on `!loaded` alone, so a small STALE map from an earlier rung never
 * blocks it. Contract: boot_dispatch_blocks_table_hydrate
 * (engine/composition/src/boot_legacy_import.c). */
static bool rung_blocks_hydrate_applicable(const struct boot_blkidx_load_ctx *c)
{
    if (c->rebuilt_from_log) return false;
    const struct chain_research_descriptor *research = chain_research_profile_current();
    if (!research) return true;
    if (!c->params || research->chain != c->params) return false;
    /* Earlier rungs passed research_genesis_ready before this rung runs. */
    struct block_index *genesis = block_map_find(&c->st->map_block_index,
                                                &c->params->consensus.hashGenesisBlock);
    return genesis && (block_index_status_load(genesis) & BLOCK_HAVE_DATA);
}
#ifdef ZCL_TESTING
bool boot_test_blocks_hydrate_applicable(const struct boot_blkidx_load_ctx *c)
{
    return rung_blocks_hydrate_applicable(c);
}
#endif
static bool rung_blocks_hydrate_load(struct boot_blkidx_load_ctx *c)
{
    if (boot_dispatch_blocks_table_hydrate(c->ndb, c->st)) {
        c->loaded = true;
        block_index_flat_cold_span_mark_scan_dirty(c->st, NULL);
        return true;
    }
    return false;
}

/* Rung 6 — LevelDB (our block-tree). Last-resort full load; post = the
 * flat_union_tainted-guarded mid-boot flat re-save. */
static bool rung_leveldb_applicable(const struct boot_blkidx_load_ctx *c)
{
    return !c->rebuilt_from_log && !c->loaded;
}
static bool rung_leveldb_load(struct boot_blkidx_load_ctx *c)
{
    int64_t t_idx_start = (int64_t)platform_time_wall_time_t();
    printf("Loading block index from LevelDB...\n");
    const struct chain_research_descriptor *research = chain_research_profile_current();
    struct zcl_result loaded;
    if (research) {
        char datadir[2048] = {0};
        GetDataDir(true, datadir, sizeof datadir);
        loaded = research->chain == c->params && datadir[0]
            ? load_block_index_with_genesis(c->st, c->params, c->block_tree,
                                            c->block_tree_open, research->genesis_wire,
                                            research->genesis_wire_len, datadir)
            : ZCL_ERR(-1, "research genesis context invalid");
    } else {
        loaded = load_block_index(c->st, c->params, c->block_tree, c->block_tree_open);
    }
    if (!loaded.ok) {
        fprintf(stderr, "Warning: Failed to load block index\n");
        if (research) c->genesis_failed = true;
    }
    int64_t t_idx_elapsed = (int64_t)platform_time_wall_time_t() - t_idx_start;
    printf("Block index loaded: %zu entries in %llds\n",
           c->st->map_block_index.size, (long long)t_idx_elapsed);
    event_emitf(EV_BOOT_BLOCK_INDEX, 0, "loaded entries=%zu elapsed=%llds",
                c->st->map_block_index.size, (long long)t_idx_elapsed);
    return true;
}
static void rung_leveldb_post(struct boot_blkidx_load_ctx *c)
{
    /* Save flat file for next restart — UNLESS the map is a union with a
     * corrupt flat load (flat_union_tainted): the poison record is still in
     * RAM here, and persisting it now re-infects every future boot. The
     * shutdown save runs after the projection topup + height repair heal it. */
    if (c->st->map_block_index.size > 1000) {
        if (c->flat_union_tainted)
            printf("Block index flat: skipping mid-boot re-save of "
                   "the corrupt-flat union — the healed map is "
                   "persisted at shutdown\n");
        else
            save_block_index_flat(c->ctx->datadir, c->st);
    }
}

/* ── Rung table ─────────────────────────────────────────────────────── */

struct boot_blkidx_rung {
    const char *name;
    bool (*applicable)(const struct boot_blkidx_load_ctx *c);
    bool (*load)(struct boot_blkidx_load_ctx *c);
    void (*post)(struct boot_blkidx_load_ctx *c);
};

static const struct boot_blkidx_rung k_blkidx_rungs[] = {
    { "rebuild_from_log", rung_from_log_applicable,       rung_from_log_load,       NULL },
    { "verified_snapshot", rung_snapshot_applicable,      rung_snapshot_load,       NULL },
    { "flat",            rung_flat_applicable,            rung_flat_load,           NULL },
    { "sqlite",          rung_sqlite_applicable,          rung_sqlite_load,         NULL },
    { "kill9_projection", rung_kill9_applicable,          rung_kill9_load,          NULL },
    { "flat_union_taint_check", rung_taint_applicable,    rung_taint_load,          NULL },
    { "blocks_table_hydrate", rung_blocks_hydrate_applicable, rung_blocks_hydrate_load, NULL },
    { "leveldb",         rung_leveldb_applicable,         rung_leveldb_load,        rung_leveldb_post },
};
#define BOOT_BLKIDX_RUNG_COUNT \
    (sizeof(k_blkidx_rungs) / sizeof(k_blkidx_rungs[0]))

/* Per-rung cumulative fire counters (a rung "fires" when it is applicable and
 * its load runs). Touched by the boot thread (driver) and read by the
 * diagnostics thread (dumper) — atomics, per CLAUDE.md "Adding state
 * introspection". */
static _Atomic uint64_t g_rung_fires[BOOT_BLKIDX_RUNG_COUNT];
/* Last-run outcome flags (single-writer: the boot thread). */
static _Atomic bool g_last_rebuilt_from_log;
static _Atomic bool g_last_loaded;
static _Atomic bool g_last_flat_union_tainted;

/* Check the selected profile before a loaded rung can be persisted. */
static bool research_foreign_genesis(const struct boot_blkidx_load_ctx *c)
{
    size_t iter = 0;
    struct block_index *row;
    while (block_map_next(&c->st->map_block_index, &iter, NULL, &row))
        if (row && row->nHeight == 0 && row->phashBlock &&
            !uint256_eq(row->phashBlock, &c->params->consensus.hashGenesisBlock))
            return true;
    return false;
}

static void research_genesis_note_cold_dirty(const struct main_state *st,
                                             const struct block_index *genesis,
                                             unsigned int prev_status,
                                             unsigned int prev_pos,
                                             unsigned int prev_tx)
{
    if (genesis->nStatus != prev_status || genesis->nDataPos != prev_pos ||
        genesis->nTx != prev_tx)
        block_index_flat_cold_span_mark_scan_dirty(st, genesis);
}

static bool research_genesis_ready(struct boot_blkidx_load_ctx *c, bool required)
{
    const struct chain_research_descriptor *research = chain_research_profile_current();
    if (!research) return true;
    if (!c->params || research->chain != c->params) return false;
    if (research_foreign_genesis(c)) LOG_FAIL("boot", "research genesis: foreign height-zero index");
    struct block_index *genesis = block_map_find(&c->st->map_block_index,
                                                 &c->params->consensus.hashGenesisBlock);
    if (!genesis) return !required;
    char datadir[2048] = {0};
    GetDataDir(true, datadir, sizeof datadir);
    if (!datadir[0]) LOG_FAIL("boot", "research genesis: datadir unavailable");
    unsigned int prev_status = genesis->nStatus;
    unsigned int prev_pos = genesis->nDataPos;
    unsigned int prev_tx = genesis->nTx;
    struct zcl_result result = block_index_ensure_genesis_body(
        genesis, c->params, research->genesis_wire, research->genesis_wire_len, datadir);
    research_genesis_note_cold_dirty(c->st, genesis, prev_status, prev_pos, prev_tx);
    if (!result.ok) LOG_FAIL("boot", "research genesis: %s", result.message);
    return true;
}

void boot_blkidx_run_ladder(struct boot_blkidx_load_ctx *c)
{
    if (!c)
        return;
    for (size_t i = 0; i < BOOT_BLKIDX_RUNG_COUNT; i++) {
        const struct boot_blkidx_rung *r = &k_blkidx_rungs[i];
        if (r->applicable && !r->applicable(c))
            continue;
        atomic_fetch_add_explicit(&g_rung_fires[i], 1, memory_order_relaxed);
        if (r->load)
            (void)r->load(c);
        if (c->genesis_failed || !research_genesis_ready(c, false)) {
            c->genesis_failed = true;
            return;
        }
        if (r->post)
            r->post(c);
    }
    if (!research_genesis_ready(c, true)) {
        c->genesis_failed = true;
        return;
    }
    atomic_store_explicit(&g_last_rebuilt_from_log, c->rebuilt_from_log,
                          memory_order_relaxed);
    atomic_store_explicit(&g_last_loaded, c->loaded, memory_order_relaxed);
    atomic_store_explicit(&g_last_flat_union_tainted, c->flat_union_tainted,
                          memory_order_relaxed);
}

bool boot_blkidx_rungs_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    if (!out)
        return false;
    json_set_object(out);

    uint64_t total = 0;
    for (size_t i = 0; i < BOOT_BLKIDX_RUNG_COUNT; i++) {
        uint64_t n = atomic_load_explicit(&g_rung_fires[i],
                                          memory_order_relaxed);
        total += n;
        json_push_kv_int(out, k_blkidx_rungs[i].name, (int64_t)n);
    }
    json_push_kv_int(out, "total_rung_fires", (int64_t)total);
    json_push_kv_bool(out, "last_rebuilt_from_log",
                      atomic_load_explicit(&g_last_rebuilt_from_log,
                                           memory_order_relaxed));
    json_push_kv_bool(out, "last_loaded",
                      atomic_load_explicit(&g_last_loaded,
                                           memory_order_relaxed));
    json_push_kv_bool(out, "last_flat_union_tainted",
                      atomic_load_explicit(&g_last_flat_union_tainted,
                                           memory_order_relaxed));
    return true;
}

/* The post-ladder steps of block_index_load, each timed so the parts sum to
 * the block_index_load phase: projection top-up, node.db top-up, nChainTx
 * propagation, and load_rest (ladder + legacy pull + recent save + file
 * links, everything the three timed steps do not cover). `t_load` is the
 * boot clock reading taken when the whole phase started. */
bool boot_blkidx_run_topups(struct boot_blkidx_load_ctx *c,
                            bool rebuilt_from_log, int64_t t_load)
{
    /* Projection top-up: fold the event-log block_index_projection over
     * the loaded map raise-only so a restart keeps the connected extent
     * instead of dropping to the stale flat floor. Runs BEFORE the
     * nChainTx propagation below; skipped on -rebuildfromlog. Non-fatal
     * (re-synced from peers), but a silent false drops to the flat floor.
     * Full contract: block_index_loader_topup.c. */
    int64_t t_part = boot_clock_ms();
    uint64_t alloc_before = zcl_alloc_failure_count();
    bool topup_ok = rebuilt_from_log ||
        block_index_projection_topup(c->st, c->ctx->datadir);
    if (!topup_ok && zcl_alloc_failure_count() != alloc_before)
        return false;
    if (!topup_ok)
        LOG_WARN("boot",
                 "[boot] block_index projection top-up FAILED — the "
                 "connected extent may regress to the last flat-file "
                 "save; expect a window re-chase (see node.log above)");
    int64_t t_next = boot_submark("blkidx.projection_topup", t_part);
    int64_t timed_ms = t_next - t_part;
    t_part = t_next;
    /* node.db forward-extent top-up (cold-import restart fragility): folds
     * the body-backed window above a cold-import seed anchor into the map
     * so the anchor stops being a DETACHED orphan tip and the tip does not
     * drop to genesis. Contract + STRICT no-op: block_index_loader_topup.c. */
    if (!rebuilt_from_log &&
        !block_index_node_db_topup(c->st, c->ndb, c->ctx->datadir))
        LOG_WARN("boot", "[boot] block_index node.db forward-extent top-up "
                 "FAILED — a cold-import restart may regress (node.log above)");
    t_next = boot_submark("blkidx.nodedb_topup", t_part);
    timed_ms += t_next - t_part;
    t_part = t_next;
    /* Propagate nChainTx for all blocks in the index (OS-S2 #2).
     * Without it, find_most_work_chain() skips blocks with nChainTx=0,
     * causing "tip=X most_work=Y" with Y << X. Cursor-gated
     * (BOOT_CUR_NCHAINTX): a warm boot only re-checks entries above the
     * persisted high-water and skips the O(n log n) rebuild entirely when
     * they are contiguous-complete. Full body: boot_cursor_state.c. */
    boot_cursor_propagate_nchaintx(c->st, c->ndb);
    t_next = boot_submark("blkidx.propagate_nchaintx", t_part);
    timed_ms += t_next - t_part;
    (void)boot_submark("blkidx.load_rest",
                       boot_clock_ms() - ((t_next - t_load) - timed_ms));
    return true;
}

static bool boot_repair_cursor_tx_begin(struct node_db *ndb, bool *open)
{
    *open = false;
    if (!ndb->open)
        return true;
    if (ndb->tx_open || !node_db_begin(ndb)) {
        LOG_ERROR("boot", "block index repair cursor transaction could not "
                  "begin; refusing repair");
        return false;
    }
    *open = true;
    return true;
}

static bool boot_repair_cursor_tx_end(struct node_db *ndb, bool open, bool commit)
{
    if (!open)
        return true;
    if (commit && node_db_commit(ndb))
        return true;
    if (commit)
        LOG_ERROR("boot", "block index repair cursor commit failed: %s",
                  ndb->db ? sqlite3_errmsg(ndb->db) : "db unavailable");
    if (!node_db_rollback(ndb))
        LOG_ERROR("boot", "block index repair cursor rollback failed");
    return false;
}

static int boot_repair_height_cursor(struct main_state *ms, struct node_db *ndb)
{
    if (ms->map_block_index.size <= 100)
        return 0;
    return boot_cursor_repair_heights(ms, ndb);
}

/* Bulk height + pprev repair after a legacy import. */
bool boot_blkidx_repair_block_index(struct app_context *ctx, struct main_state *ms,
                                    struct node_db *ndb, const char *body_datadir,
                                    int *index_repaired_out)
{
    if (!body_datadir || !body_datadir[0]) {
        LOG_ERROR("boot", "block index repair: network block directory unavailable");
        return false;
    }
    int index_repaired = 0;
    bool repair_tx = false;
    if (!boot_repair_cursor_tx_begin(ndb, &repair_tx))
        return false;
    /* Log block index memory usage */
    boot_block_index_memory_log_loaded(ms->map_block_index.size,
                                       ms->map_block_index.capacity);
    /* Bulk height repair: fix scrambled nHeight values from LDB import.
     * This must run AFTER block index is loaded but BEFORE header sync.
     * Without this, header processing fixes heights 160-at-a-time which
     * is far too slow for 3M+ entries with wrong heights. */
    index_repaired += boot_repair_height_cursor(ms, ndb);
    if (index_repaired < 0) {
        LOG_ERROR("boot", "block index height repair allocation failed; "
                  "refusing to continue with unverified chainwork");
        (void)boot_repair_cursor_tx_end(ndb, repair_tx, false);
        return false;
    }
    /* pprev chain repair: fix corrupted pprev pointers from LDB import (reads
     * hashPrevBlock from disk; must run after height repair). Cursor-gated on
     * `pprev_repaired_height`: only rescan blocks above the verified cursor and
     * re-stamp it, so a consistent index (e.g. right after --importblockindex)
     * skips the O(chain) disk walk. A fresh datadir has no cursor (-1) and does
     * the full walk once. */
    if (ms->map_block_index.size > 100) {
        int64_t pprev_done = -1;
        if (ndb->open)
            node_db_state_get_int(ndb, "pprev_repaired_height",
                                  &pprev_done);
        int pprev_max = -1;
        int pprev_fixed = block_index_repair_pprev(ms, body_datadir,
                                                   (int)pprev_done, &pprev_max);
        if (pprev_fixed < 0) {
            LOG_ERROR("boot", "block index pprev repair failed; "
                      "refusing to continue with unverified chainwork");
            (void)boot_repair_cursor_tx_end(ndb, repair_tx, false);
            return false;
        }
        if (pprev_fixed > 0) {
            index_repaired += pprev_fixed;
            int height_fixed = block_index_repair_heights(ms);
            if (height_fixed < 0) {
                LOG_ERROR("boot", "block index post-pprev height repair failed");
                (void)boot_repair_cursor_tx_end(ndb, repair_tx, false);
                return false;
            }
            index_repaired += height_fixed;
        }
        if (ndb->open && pprev_max > (int)pprev_done)
            node_db_state_set_int(ndb, "pprev_repaired_height",
                                  pprev_max);
    }
    if (!boot_repair_cursor_tx_end(ndb, repair_tx, true))
        return false;
    if (index_repaired > 0) {
        block_index_flat_cold_span_mark_scan_dirty(ms, NULL);
        if (ms->map_block_index.size > 1000) {
            printf("Block index repaired: saving canonical flat file "
                   "(%d repairs)\n", index_repaired);
            save_block_index_flat(ctx->datadir, ms);
        }
    }
    *index_repaired_out = index_repaired;
    return true;
}
