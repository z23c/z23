/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit test for block_index_projection_topup_with() — the normal-boot
 * projection top-up that restores connect-time index state (kept only in
 * memory + the projection) that a stale flat file lacks.
 *
 * What it proves
 * --------------
 *   1. RAISE-ONLY MERGE: a header-only in-memory entry (no HAVE_DATA,
 *      nTx=0 — exactly what the stale flat file yields for a window
 *      block) gains HAVE_DATA + nFile/nDataPos + nTx + a raised
 *      BLOCK_VALID level from its projection row.
 *   2. NEVER LOWERS: an entry already carrying nonzero nTx and its own
 *      positions keeps them, whatever the row says.
 *   3. NEVER COPIES FAILED: a row carrying BLOCK_FAILED_VALID applies
 *      its data bits without resurrecting the failure.
 *   4. HEIGHT-CONFLICT REFUSAL: a row whose recorded height disagrees
 *      with the loaded entry's height is refused wholesale.
 *   5. INSERT MISSING: a row the loaders never saw is inserted, pprev
 *      linked via the carried hashPrev, and its nChainWork computed on
 *      top of the parent's.
 *   6. nTx DISK RECOVERY: an entry with a verified on-disk body but
 *      nTx=0 recovers its tx count from the block file, hash-bound.
 *   7. IDEMPOTENT: a second top-up changes nothing.
 *
 * Scratch files live under ./test-tmp/topup_<pid>/ per the project's
 * no-/tmp convention.
 */

#include "test/test_core.h"
#include "base/safe_alloc.h"
#include "config/boot.h"
#include "config/boot_blkidx_ladder.h"

#include "services/block_index_loader.h"
#include "util/boot_phase.h"
#include "storage/block_index_projection.h"
#include "storage/disk_block_io.h"
#include "storage/event_log.h"
#include "storage/event_log_payloads.h"
#include "validation/main_state.h"
#include "validation/chainstate.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "core/uint256.h"
#include "core/arith_uint256.h"
#include "primitives/block.h"
#include "core/amount.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TOPUP_CHECK(name, expr) do { \
    printf("block_index_topup: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

int run_block_index_topup_cold(void);

/* Synthetic, unique block hash for height `h` (the projection keys rows
 * on the event's explicit hash field; nothing recomputes it here). */
static void topup_hash_for(int h, struct uint256 *out)
{
    memset(out->data, 0, 32);
    out->data[0] = (uint8_t)(h & 0xFF);
    out->data[1] = (uint8_t)((h >> 8) & 0xFF);
    out->data[2] = 0x77;  /* low bytes only: the hash must meet its target */
}

/* Append one EV_BLOCK_HEADER event for the projection to fold. */
static bool topup_emit_row(event_log_t *log, const struct uint256 *hash,
                           const struct uint256 *prev, int height,
                           uint32_t status, int file, uint32_t data_pos,
                           uint32_t ntx)
{
    struct ev_block_header ev;
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.hash, hash->data, 32);
    if (prev)
        memcpy(ev.hashPrev, prev->data, 32);
    ev.height = height;
    ev.nStatus = status;
    ev.nFile = file;
    ev.nDataPos = data_pos;
    ev.nTime = 1700000000u + (uint32_t)height;
    ev.nBits = 0x2000ffffu;
    ev.nVersion = 4;
    ev.nTx = ntx;
    ev.nSolutionSize = 0;

    uint8_t buf[512];
    size_t written = 0;
    if (!ev_block_header_serialize(&ev, NULL, buf, sizeof(buf), &written))
        return false;
    return event_log_append(log, EV_BLOCK_HEADER, buf, written)
           != UINT64_MAX;
}

/* Same row, but carrying undo metadata. */
static bool topup_emit_row_undo(event_log_t *log, const struct uint256 *hash,
                                const struct uint256 *prev, int height,
                                uint32_t status, int file, uint32_t data_pos,
                                uint32_t undo_pos, uint32_t ntx)
{
    struct ev_block_header ev;
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.hash, hash->data, 32);
    if (prev)
        memcpy(ev.hashPrev, prev->data, 32);
    ev.height = height;
    ev.nStatus = status;
    ev.nFile = file;
    ev.nDataPos = data_pos;
    ev.nUndoPos = undo_pos;
    ev.nTime = 1700000000u + (uint32_t)height;
    ev.nBits = 0x2000ffffu;
    ev.nVersion = 4;
    ev.nTx = ntx;
    ev.nSolutionSize = 0;

    uint8_t buf[512];
    size_t written = 0;
    if (!ev_block_header_serialize(&ev, NULL, buf, sizeof(buf), &written))
        return false;
    return event_log_append(log, EV_BLOCK_HEADER, buf, written)
           != UINT64_MAX;
}

static bool topup_emit_status(event_log_t *log, const struct uint256 *hash,
                              uint32_t status, int file, uint32_t data_pos,
                              uint32_t ntx)
{
    if (!log || !hash)
        return false;
    struct ev_block_status ev = {
        .nStatus = status, .nFile = file, .nDataPos = data_pos, .nTx = ntx,
    };
    memcpy(ev.hash, hash->data, 32);
    uint8_t wire[EV_BLOCK_STATUS_WIRE_LEN];
    return ev_block_status_serialize(&ev, wire) &&
           event_log_append(log, EV_BLOCK_STATUS, wire, sizeof(wire)) !=
               UINT64_MAX;
}

/* Insert a header-only in-memory entry (the stale-flat-file shape). */
static struct block_index *topup_insert_entry(struct main_state *ms,
                                              const struct uint256 *hash,
                                              int height)
{
    struct block_index *bi = chainstate_insert_block_index(
        (struct chainstate *)ms, hash);
    if (!bi)
        return NULL;
    bi->nHeight = height;
    bi->nBits = 0x2000ffffu;
    bi->nTime = 1700000000u + (uint32_t)height;
    bi->nVersion = 4;
    bi->nStatus = BLOCK_VALID_TREE;
    bi->nTx = 0;
    bi->nFile = -1;
    bi->nDataPos = 0;
    return bi;
}

/* An entry in the header-only-snapshot-import shape: HAVE_DATA with real
 * positions, and `undo_pos` (0 meaning no HAVE_UNDO at all). */
static struct block_index *topup_undo_entry(struct main_state *ms,
                                            const struct uint256 *hash,
                                            int height,
                                            unsigned int data_pos,
                                            unsigned int undo_pos)
{
    struct block_index *bi = topup_insert_entry(ms, hash, height);
    if (!bi)
        return NULL;
    bi->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    bi->nTx = 4;
    bi->nFile = 3;
    bi->nDataPos = data_pos;
    if (undo_pos) {
        bi->nUndoPos = undo_pos;
        bi->nStatus |= BLOCK_HAVE_UNDO;
    }
    return bi;
}

/* An entry that has NOT got its body address yet (no HAVE_DATA, so the
 * top-up's data branch will adopt the row's nFile) but DOES already claim
 * HAVE_UNDO at `undo_pos` against block file 3. (nFile, nUndoPos) is one
 * address, so once the data branch replaces nFile the recorded position no
 * longer belongs to the entry. */
static struct block_index *topup_stale_undo_entry(struct main_state *ms,
                                                  const struct uint256 *hash,
                                                  int height,
                                                  unsigned int undo_pos)
{
    struct block_index *bi = topup_insert_entry(ms, hash, height);
    if (!bi)
        return NULL;
    bi->nStatus = BLOCK_VALID_TREE | BLOCK_HAVE_UNDO;
    bi->nTx = 4;
    bi->nFile = 3;
    bi->nUndoPos = undo_pos;
    return bi;
}

static int topup_undo_assert(const struct block_index *e106,
                             const struct block_index *e107)
{
    int failures = 0;
    TOPUP_CHECK("undo: HAVE_DATA entry gained HAVE_UNDO",
                e106 && (e106->nStatus & BLOCK_HAVE_UNDO) &&
                e106->nUndoPos == 777);
    TOPUP_CHECK("undo: data position untouched",
                e106 && e106->nFile == 3 && e106->nDataPos == 600);
    TOPUP_CHECK("undo: existing HAVE_UNDO not overwritten",
                e107 && (e107->nStatus & BLOCK_HAVE_UNDO) &&
                e107->nUndoPos == 111);
    return failures;
}

/* Undo top-up: an entry that already carries HAVE_DATA but no HAVE_UNDO, whose
 * row still names an undo position, must gain it so the background validator
 * can recover spent outputs. */
static int run_undo_topup_cases(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "topup", "undo");
    char log_path[320], db_path[320];
    snprintf(log_path, sizeof(log_path), "%s/events", dir);
    snprintf(db_path, sizeof(db_path), "%s/projection.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *bip = log
        ? block_index_projection_open(db_path, log) : NULL;
    struct main_state ms;
    main_state_init(&ms);
    struct uint256 h106, h107;
    topup_hash_for(106, &h106);
    topup_hash_for(107, &h107);
    /* e106 lacks undo entirely; e107 already has its own position. */
    struct block_index *e106 = topup_undo_entry(&ms, &h106, 106, 600, 0);
    struct block_index *e107 = topup_undo_entry(&ms, &h107, 107, 700, 111);
    const uint32_t row_status = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA |
                                BLOCK_HAVE_UNDO;
    bool ready = log && bip && e106 && e107 &&
        topup_emit_row_undo(log, &h106, NULL, 106, row_status,
                            3, 600, 777, 4) &&
        topup_emit_row_undo(log, &h107, &h106, 107, row_status,
                            3, 700, 999, 4);
    TOPUP_CHECK("undo: fixture ready", ready);
    TOPUP_CHECK("undo: topup returns ok",
                ready && block_index_projection_topup_with(bip, &ms, dir));
    failures += topup_undo_assert(e106, e107);
    if (bip) block_index_projection_close(bip);
    if (log) event_log_close(log);
    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int topup_changed_file_assert(const struct block_index *e108,
                                     const struct block_index *e109)
{
    int failures = 0;
    TOPUP_CHECK("undo: adopted row file brings the row's undo position",
                e108 && e108->nFile == 5 &&
                (e108->nStatus & BLOCK_HAVE_UNDO) && e108->nUndoPos == 888);
    TOPUP_CHECK("undo: adopted row file without row undo drops the stale pos",
                e109 && e109->nFile == 5 &&
                !(e109->nStatus & BLOCK_HAVE_UNDO) && e109->nUndoPos == 0);
    return failures;
}

/* (nFile, nUndoPos) is ONE address. When the data branch adopts the row's
 * nFile, an undo position recorded against the old file would point into the
 * wrong rev file. Both entries lack HAVE_DATA and claim HAVE_UNDO against file
 * 3, while the rows live in file 5:
 *   108 — the row carries a coherent undo pair, so it is adopted whole.
 *   109 — the row claims no undo, so HAVE_UNDO and the stale position are
 *         dropped. */
static int run_undo_changed_file_cases(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "topup", "undofile");
    char log_path[320], db_path[320];
    snprintf(log_path, sizeof(log_path), "%s/events", dir);
    snprintf(db_path, sizeof(db_path), "%s/projection.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *bip = log
        ? block_index_projection_open(db_path, log) : NULL;
    struct main_state ms;
    main_state_init(&ms);
    struct uint256 h108, h109;
    topup_hash_for(108, &h108);
    topup_hash_for(109, &h109);
    struct block_index *e108 = topup_stale_undo_entry(&ms, &h108, 108, 111);
    struct block_index *e109 = topup_stale_undo_entry(&ms, &h109, 109, 222);
    bool ready = log && bip && e108 && e109 &&
        topup_emit_row_undo(log, &h108, NULL, 108,
                            BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA |
                            BLOCK_HAVE_UNDO, 5, 800, 888, 4) &&
        topup_emit_row_undo(log, &h109, &h108, 109,
                            BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                            5, 900, 0, 4);
    TOPUP_CHECK("undo: changed-file fixture ready", ready);
    TOPUP_CHECK("undo: changed-file topup returns ok",
                ready && block_index_projection_topup_with(bip, &ms, dir));
    failures += topup_changed_file_assert(e108, e109);
    if (bip) block_index_projection_close(bip);
    if (log) event_log_close(log);
    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int topup_insert_seal_assert(const struct block_index *e110,
                                    const struct block_index *e111)
{
    int failures = 0;
    TOPUP_CHECK("undo: fresh insert refuses HAVE_UNDO at position 0",
                e110 && e110->nHeight == 110 &&
                (e110->nStatus & BLOCK_HAVE_DATA) &&
                !(e110->nStatus & BLOCK_HAVE_UNDO) && e110->nUndoPos == 0);
    TOPUP_CHECK("undo: stub hydration refuses HAVE_UNDO at position 0",
                e111 && e111->nHeight == 111 &&
                (e111->nStatus & BLOCK_HAVE_DATA) &&
                !(e111->nStatus & BLOCK_HAVE_UNDO) && e111->nUndoPos == 0);
    return failures;
}

/* Both branches that copy a row's nStatus verbatim (fresh insert and
 * contentless-stub hydration) must seal the undo bit: a row claiming
 * HAVE_UNDO with n_undo_pos 0 must not publish (nFile, 0) as a rev address.
 *   110 — no in-memory entry at all, so the row is inserted whole.
 *   111 — a contentless stub (height 0, nBits 0) the row hydrates whole. */
static int run_undo_insert_seal_cases(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "topup", "undoseal");
    char log_path[320], db_path[320];
    snprintf(log_path, sizeof(log_path), "%s/events", dir);
    snprintf(db_path, sizeof(db_path), "%s/projection.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *bip = log
        ? block_index_projection_open(db_path, log) : NULL;
    struct main_state ms;
    main_state_init(&ms);
    struct uint256 h110, h111;
    topup_hash_for(110, &h110);
    topup_hash_for(111, &h111);

    /* No entry for 110 at all. 111 is the corrupt-flat-load stub shape. */
    struct block_index *stub = topup_insert_entry(&ms, &h111, 0);
    if (stub) {
        stub->nBits = 0;
        stub->nStatus = 0;
        stub->nTx = 0;
    }
    const uint32_t row_status = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA |
                                BLOCK_HAVE_UNDO;
    bool ready = log && bip && stub &&
        topup_emit_row_undo(log, &h110, NULL, 110, row_status,
                            5, 1000, 0, 4) &&
        topup_emit_row_undo(log, &h111, &h110, 111, row_status,
                            5, 1100, 0, 4);
    TOPUP_CHECK("undo: insert-seal fixture ready", ready);
    TOPUP_CHECK("undo: insert-seal topup returns ok",
                ready && block_index_projection_topup_with(bip, &ms, dir));
    failures += topup_insert_seal_assert(
        block_map_find(&ms.map_block_index, &h110),
        block_map_find(&ms.map_block_index, &h111));
    if (bip) block_index_projection_close(bip);
    if (log) event_log_close(log);
    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* A projection row whose hash exceeds its own PoW target is refused by the
 * same gate the flat loader applies (block_index_row_admit): it is not
 * inserted, the flat-row quarantine counter moves, and a good row in the same
 * top-up still goes in. */
static int run_admission_gate_cases(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "topup", "gate");
    char log_path[320], db_path[320];
    snprintf(log_path, sizeof(log_path), "%s/events", dir);
    snprintf(db_path, sizeof(db_path), "%s/projection.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *bip = log
        ? block_index_projection_open(db_path, log) : NULL;
    struct main_state ms;
    main_state_init(&ms);
    struct uint256 good, bad;
    memset(&good, 0, sizeof(good));
    memset(&bad, 0, sizeof(bad));
    good.data[0] = 0x21;
    bad.data[0] = 0x22;
    bad.data[31] = 0xFF;  /* far above the 0x2000ffff target */
    const uint32_t st = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    bool ready = log && bip &&
        topup_emit_row(log, &good, NULL, 120, st, 2, 100, 1) &&
        topup_emit_row(log, &bad, NULL, 121, st, 2, 200, 1);
    TOPUP_CHECK("gate: fixture ready", ready);
    int64_t q0 = block_index_flat_row_quarantined();
    size_t n0 = block_map_count(&ms.map_block_index);
    TOPUP_CHECK("gate: topup returns ok",
                ready && block_index_projection_topup_with(bip, &ms, dir));
    TOPUP_CHECK("gate: good row inserted",
                block_map_find(&ms.map_block_index, &good) != NULL);
    TOPUP_CHECK("gate: over-target row NOT inserted",
                block_map_find(&ms.map_block_index, &bad) == NULL);
    TOPUP_CHECK("gate: map grew by the good row only",
                block_map_count(&ms.map_block_index) == n0 + 1);
    TOPUP_CHECK("gate: quarantine counter incremented once",
                block_index_flat_row_quarantined() - q0 == 1);
    if (bip) block_index_projection_close(bip);
    if (log) event_log_close(log);
    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* Emit a new dirty tip row and report whether the bound path covers it. */
static bool bindgate_tip_is_bound(event_log_t *log,
                                  block_index_projection_t *bip,
                                  const char *dir, const struct uint256 *tip,
                                  const struct uint256 *prev, uint32_t st)
{
    return topup_emit_row(log, tip, prev, 132, st, 2, 300, 1) &&
           block_index_projection_catch_up(bip) != UINT64_MAX &&
           block_index_projection_bound_covers_tip(bip, dir, tip->data, 132);
}

/* The projection holds a row the admission gate refuses (high hash). The flat
 * snapshot correctly excludes it, so the shutdown bind must still succeed and
 * the next top-up must stay on the bound-delta path; a missing ADMITTABLE row
 * must still refuse the bind. */
static int run_bind_excludes_refused_row_case(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "topup", "bindgate");
    char log_path[320], db_path[320];
    snprintf(log_path, sizeof(log_path), "%s/events", dir);
    snprintf(db_path, sizeof(db_path), "%s/projection.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *bip = log
        ? block_index_projection_open(db_path, log) : NULL;
    struct main_state source;
    main_state_init(&source);
    struct uint256 good = {0}, bad = {0}, tip = {0};
    good.data[0] = 0x31;
    bad.data[0] = 0x32;
    bad.data[31] = 0xFF;  /* far above the 0x2000ffff target */
    tip.data[0] = 0x34;
    const uint32_t st = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    struct uint256 extra = {0};
    extra.data[0] = 0x30;  /* flat-only row: flat count >= projection count */
    struct block_index *sx = topup_insert_entry(&source, &extra, 129);
    struct block_index *sg = topup_insert_entry(&source, &good, 130);
    if (sg) { sg->nStatus = st; sg->nFile = 2; sg->nDataPos = 100; sg->nTx = 1; }
    bool emitted = log && bip && sg && sx &&
        topup_emit_row(log, &good, NULL, 130, st, 2, 100, 1) &&
        topup_emit_row(log, &bad, NULL, 131, st, 2, 200, 1) &&
        block_index_projection_catch_up(bip) != UINT64_MAX;
    TOPUP_CHECK("bindgate: fixture ready", emitted);
    struct block_index_flat_identity identity;
    bool saved = emitted && save_block_index_flat_identity(
        dir, &source, &identity).ok;
    TOPUP_CHECK("bindgate: flat saved without the refused row", saved);
    int64_t q0 = block_index_flat_row_quarantined();
    TOPUP_CHECK("bindgate: bind succeeds despite the refused row",
                saved && block_index_projection_bind_saved_flat_state(
                    bip, &identity, &source));
    TOPUP_CHECK("bindgate: the coverage proof leaves the quarantine counter",
                block_index_flat_row_quarantined() == q0);
    TOPUP_CHECK("bindgate: next topup is bound-delta",
                saved && bindgate_tip_is_bound(log, bip, dir, &tip, &good, st));
    /* An admittable row the flat state lacks still refuses the bind. */
    TOPUP_CHECK("bindgate: missing admittable row still refuses",
                saved && !block_index_projection_bind_saved_flat_state(
                    bip, &identity, &source));
    if (bip) block_index_projection_close(bip);
    if (log) event_log_close(log);
    main_state_free(&source);
    test_cleanup_tmpdir(dir);
    return failures;
}

struct bindorder_fx {
    char dir[256];
    event_log_t *log;
    block_index_projection_t *bip;
    struct main_state src;
    bool ready;
};

static void bindorder_open(struct bindorder_fx *fx)
{
    memset(fx, 0, sizeof(*fx));
    test_make_tmpdir(fx->dir, sizeof(fx->dir), "topup", "bindorder");
    char log_path[320], db_path[320];
    snprintf(log_path, sizeof(log_path), "%s/events", fx->dir);
    snprintf(db_path, sizeof(db_path), "%s/projection.db", fx->dir);
    fx->log = event_log_open(log_path);
    fx->bip = fx->log ? block_index_projection_open(db_path, fx->log) : NULL;
    main_state_init(&fx->src);
    /* Flat-only rows: flat count must be >= projection count. */
    for (int i = 0; i < 3; i++) {
        struct uint256 pad = {0};
        pad.data[0] = (uint8_t)(0x50 + i);
        (void)topup_insert_entry(&fx->src, &pad, 120 + i);
    }
    fx->ready = fx->bip != NULL;
}

static void bindorder_close(struct bindorder_fx *fx)
{
    if (fx->bip) block_index_projection_close(fx->bip);
    if (fx->log) event_log_close(fx->log);
    main_state_free(&fx->src);
    test_cleanup_tmpdir(fx->dir);
}

static bool bindorder_try(struct bindorder_fx *fx)
{
    struct block_index_flat_identity identity;
    return block_index_projection_catch_up(fx->bip) != UINT64_MAX &&
           save_block_index_flat_identity(fx->dir, &fx->src, &identity).ok &&
           block_index_projection_bind_saved_flat_state(fx->bip, &identity,
                                                        &fx->src);
}

/* Emit a projection row and (optionally) a map entry for it. */
static struct block_index *bindorder_row(struct bindorder_fx *fx, uint8_t tag,
                                         bool high_hash, int row_height,
                                         int map_height)
{
    const uint32_t st = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    struct uint256 h = {0};
    h.data[0] = tag;
    if (high_hash)
        h.data[31] = 0xFF;  /* far above the 0x2000ffff target */
    struct block_index *bi = map_height >= 0
        ? topup_insert_entry(&fx->src, &h, map_height) : NULL;
    if (bi) { bi->nStatus = st; bi->nFile = 2; bi->nDataPos = 100; bi->nTx = 1; }
    fx->ready = fx->ready && (map_height < 0 || bi) &&
        topup_emit_row(fx->log, &h, NULL, row_height, st, 2, 100, 1);
    return bi;
}

/* The coverage predicate is "row inadmissible OR row matched by the map".
 * The match is evaluated first now; the verdict must not depend on the
 * order. Rows the map accepts: matched, and inadmissible (high hash) both
 * absent from the map and present at a mismatching height (where only the
 * inadmissibility term can accept it). */
static int run_bind_term_order_accepts(void)
{
    int failures = 0;
    struct bindorder_fx fx;
    bindorder_open(&fx);
    (void)bindorder_row(&fx, 0x41, false, 140, 140);
    TOPUP_CHECK("bindorder: matched row binds", fx.ready && bindorder_try(&fx));
    (void)bindorder_row(&fx, 0x42, true, 141, -1);
    TOPUP_CHECK("bindorder: inadmissible row absent from the map binds",
                fx.ready && bindorder_try(&fx));
    (void)bindorder_row(&fx, 0x43, true, 142, 99);
    TOPUP_CHECK("bindorder: inadmissible row present at another height binds",
                fx.ready && bindorder_try(&fx));
    bindorder_close(&fx);
    return failures;
}

/* Admissible rows the map does not cover must still refuse the bind:
 * mismatched height, validity behind the row, and absent. */
static int run_bind_term_order_refuses(void)
{
    int failures = 0;
    struct bindorder_fx fx;
    bindorder_open(&fx);
    struct block_index *mm = bindorder_row(&fx, 0x44, false, 143, 150);
    TOPUP_CHECK("bindorder: admissible height mismatch refuses",
                fx.ready && mm && !bindorder_try(&fx));
    if (mm) mm->nHeight = 143;
    if (mm) mm->nStatus = BLOCK_VALID_TREE | BLOCK_HAVE_DATA;
    TOPUP_CHECK("bindorder: admissible validity behind the row refuses",
                fx.ready && mm && !bindorder_try(&fx));
    if (mm) mm->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    TOPUP_CHECK("bindorder: corrected mismatch row binds",
                fx.ready && mm && bindorder_try(&fx));
    (void)bindorder_row(&fx, 0x45, false, 144, -1);
    TOPUP_CHECK("bindorder: admissible row missing from the map refuses",
                fx.ready && !bindorder_try(&fx));
    bindorder_close(&fx);
    return failures;
}

struct boundtop_fx {
    char dir[256];
    char db_path[320];
    event_log_t *log;
    block_index_projection_t *bip;
    struct main_state source, loaded;
    struct uint256 h10, h11, h12;
    struct block_index *s10;
    struct block_index *l10, *l11;
    bool emitted;
    bool saved;
    struct block_index_flat_identity identity;
};

static int boundtop_setup(struct boundtop_fx *fx)
{
    int failures = 0;
    test_make_tmpdir(fx->dir, sizeof(fx->dir), "topup", "bound");
    char log_path[320];
    snprintf(log_path, sizeof(log_path), "%s/events", fx->dir);
    snprintf(fx->db_path, sizeof(fx->db_path), "%s/projection.db", fx->dir);
    fx->log = event_log_open(log_path);
    fx->bip = fx->log
        ? block_index_projection_open(fx->db_path, fx->log) : NULL;
    main_state_init(&fx->source);
    main_state_init(&fx->loaded);
    struct uint256 h9 = {0};
    h9.data[0] = 9;
    fx->h10.data[0] = 10; fx->h11.data[0] = 11; fx->h12.data[0] = 12;
    struct block_index *s9 = topup_insert_entry(&fx->source, &h9, 9);
    struct block_index *s10 = topup_insert_entry(&fx->source, &fx->h10, 10);
    struct block_index *s11 = topup_insert_entry(&fx->source, &fx->h11, 11);
    fx->s10 = s10;
    if (s9) s9->nBits = 0x1f07ffffu;
    if (s10) s10->nBits = 0x1f07ffffu;
    if (s11) s11->nBits = 0x1f07ffffu;
    if (s11) s11->pprev = s10;
    fx->emitted = fx->log && fx->bip && s9 && s10 && s11 &&
        topup_emit_row(fx->log, &fx->h10, NULL, 10, BLOCK_VALID_TREE,
                       -1, 0, 0) &&
        topup_emit_row(fx->log, &fx->h11, &fx->h10, 11, BLOCK_VALID_TREE,
                       -1, 0, 0) &&
        block_index_projection_catch_up(fx->bip) != UINT64_MAX;
    TOPUP_CHECK("bound: exact projection setup", fx->emitted);
    return failures;
}

static int boundtop_flat_bind(struct boundtop_fx *fx)
{
    int failures = 0;
    struct block_index *s10 = fx->s10;
    fx->saved = fx->emitted && save_block_index_flat_identity(
        fx->dir, &fx->source, &fx->identity).ok;
    TOPUP_CHECK("bound: verified flat saved", fx->saved);
    TOPUP_CHECK("bound: strict row equality refuses a flat superset",
                fx->saved && !block_index_projection_bind_saved_flat(
                    fx->bip, &fx->identity));
    if (s10) s10->nStatus = 0;
    TOPUP_CHECK("bound: uncovered projection state refuses subset bind",
                fx->saved && !block_index_projection_bind_saved_flat_state(
                    fx->bip, &fx->identity, &fx->source));
    if (s10) s10->nStatus = BLOCK_VALID_TREE;
    TOPUP_CHECK("bound: verified projection subset binds to flat superset",
                fx->saved && block_index_projection_bind_saved_flat_state(
                    fx->bip, &fx->identity, &fx->source));
    TOPUP_CHECK("bound: verified flat loads",
                fx->saved && load_block_index_flat(fx->dir, &fx->loaded).ok);
    return failures;
}

static int boundtop_clean_topup(struct boundtop_fx *fx)
{
    int failures = 0;
    /* Install a valid projection-only probe without dirty membership. The
     * bound clean path must visit zero rows and therefore leave it inert. */
    struct ev_block_header probe = {0};
    memcpy(probe.hash, fx->h10.data, 32);
    probe.height = 10; probe.nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    probe.nFile = 4; probe.nDataPos = 444; probe.nTime = 1700000010u;
    probe.nBits = 0x2000ffffu; probe.nVersion = 4; probe.nTx = 9;
    uint8_t blob[512]; size_t blob_len = 0;
    bool probe_ok = ev_block_header_serialize(
        &probe, NULL, blob, sizeof(blob), &blob_len);
    sqlite3 *raw = NULL; sqlite3_stmt *stmt = NULL;
    if (probe_ok && sqlite3_open_v2(fx->db_path, &raw, SQLITE_OPEN_READWRITE,
                                    NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(raw, "UPDATE block_index SET n_status=?,blob=? "
                           "WHERE hash=?", -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, probe.nStatus);
        sqlite3_bind_blob(stmt, 2, blob, (int)blob_len, SQLITE_TRANSIENT);
        sqlite3_bind_blob(stmt, 3, fx->h10.data, 32, SQLITE_TRANSIENT);
        probe_ok = sqlite3_step(stmt) == SQLITE_DONE; // raw-sql-ok:test-fixture-corruption
    } else {
        probe_ok = false;
    }
    sqlite3_finalize(stmt); if (raw) sqlite3_close(raw);
    fx->l10 = block_map_find(&fx->loaded.map_block_index, &fx->h10);
    fx->l11 = block_map_find(&fx->loaded.map_block_index, &fx->h11);
    TOPUP_CHECK("bound: clean topup succeeds",
                probe_ok && block_index_projection_topup_with(
                    fx->bip, &fx->loaded, fx->dir));
    TOPUP_CHECK("bound: clean topup consumed zero rows",
                fx->l10 && fx->l10->nTx == 0 &&
                !(fx->l10->nStatus & BLOCK_HAVE_DATA));
    return failures;
}

static int boundtop_dirty_topup(struct boundtop_fx *fx)
{
    int failures = 0;
    TOPUP_CHECK("bound: status delta emitted",
                topup_emit_status(fx->log, &fx->h11,
                    BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA, 5, 555, 7));
    TOPUP_CHECK("bound: dirty-only topup succeeds",
                block_index_projection_topup_with(
                    fx->bip, &fx->loaded, fx->dir));
    TOPUP_CHECK("bound: only dirty status hash applied",
                fx->l10 && fx->l10->nTx == 0 && fx->l11 &&
                fx->l11->nTx == 7 && fx->l11->nFile == 5);
    return failures;
}

static int boundtop_tip_delta(struct boundtop_fx *fx)
{
    int failures = 0;
    bool tip_delta = topup_emit_row(
        fx->log, &fx->h12, &fx->h11, 12, BLOCK_VALID_TREE, -1, 0, 0) &&
        block_index_projection_catch_up(fx->bip) != UINT64_MAX;
    TOPUP_CHECK("bound: projection row absent from flat refuses subset bind",
                tip_delta && !block_index_projection_bind_saved_flat_state(
                    fx->bip, &fx->identity, &fx->source));
    TOPUP_CHECK("bound: stale flat tip is covered by exact dirty row",
                tip_delta && block_index_projection_bound_covers_tip(
                    fx->bip, fx->dir, fx->h12.data, 12));
    TOPUP_CHECK("bound: wrong-height dirty tip is not covered",
                !block_index_projection_bound_covers_tip(
                    fx->bip, fx->dir, fx->h12.data, 13));
    TOPUP_CHECK("bound: covered stale tip topup succeeds",
                block_index_projection_topup_with(
                    fx->bip, &fx->loaded, fx->dir));
    struct block_index *l12 = block_map_find(&fx->loaded.map_block_index,
                                             &fx->h12);
    TOPUP_CHECK("bound: covered stale tip inserted from delta",
                l12 && l12->nHeight == 12 && l12->pprev == fx->l11);
    return failures;
}

static int boundtop_replaced_identity(struct boundtop_fx *fx)
{
    int failures = 0;
    struct block_index *s10 = fx->s10;
    if (s10) s10->nTx = 1; /* publish a different, deliberately unbound SHA3 */
    TOPUP_CHECK("bound: replacement flat identity saved",
                save_block_index_flat_identity(fx->dir, &fx->source,
                                               NULL).ok);
    TOPUP_CHECK("bound: mismatched identity falls through full scan",
                block_index_projection_topup_with(fx->bip, &fx->loaded,
                                                  fx->dir) &&
                fx->l10 && fx->l10->nTx == 9 && fx->l10->nFile == 4);
    return failures;
}

static void boundtop_close(struct boundtop_fx *fx)
{
    if (fx->bip) block_index_projection_close(fx->bip);
    if (fx->log) event_log_close(fx->log);
    main_state_free(&fx->loaded); main_state_free(&fx->source);
    test_cleanup_tmpdir(fx->dir);
}

static int run_bound_topup_integration(void)
{
    int failures = 0;
    struct boundtop_fx fx = {0};
    failures += boundtop_setup(&fx);
    failures += boundtop_flat_bind(&fx);
    failures += boundtop_clean_topup(&fx);
    failures += boundtop_dirty_topup(&fx);
    failures += boundtop_tip_delta(&fx);
    failures += boundtop_replaced_identity(&fx);
    boundtop_close(&fx);
    return failures;
}


/* ---- Parallel flat bind: the verdict does not depend on the worker count -- */

#define BINDPAR_ROWS 4000u

struct bindpar_ctx {
    uint8_t refuse[32];
    bool use_refuse;
};

static bool bindpar_cb(const uint8_t hash[32],
                       const struct disk_block_index *idx, void *user)
{
    const struct bindpar_ctx *c = user;
    (void)idx;
    return !(c->use_refuse && memcmp(hash, c->refuse, 32) == 0);
}

/* Spread hashes over the whole first-byte space so every range has rows. */
static void bindpar_hash(unsigned i, struct uint256 *out)
{
    uint64_t x = (uint64_t)i * 0x9E3779B97F4A7C15ULL + 12345u;
    memset(out, 0, sizeof(*out));
    for (size_t b = 0; b < 32; b++) {
        x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ULL; x ^= x >> 32;
        out->data[b] = (uint8_t)x;
    }
}

static bool bindpar_sql(const char *path, const char *sql)
{
    sqlite3 *raw = NULL;
    bool ok = sqlite3_open_v2(path, &raw, SQLITE_OPEN_READWRITE, NULL) ==
              SQLITE_OK &&
              sqlite3_exec(raw, sql, NULL, NULL, NULL) == SQLITE_OK;
    if (raw) sqlite3_close(raw);
    return ok;
}

static int64_t bindpar_scalar(const char *path, const char *sql)
{
    sqlite3 *raw = NULL;
    sqlite3_stmt *stmt = NULL;
    int64_t v = -1;
    if (sqlite3_open_v2(path, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(raw, sql, -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW) // raw-sql-ok:test-fixture-read
        v = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    if (raw) sqlite3_close(raw);
    return v;
}

/* Meta fingerprint: the four flat_* keys joined, plus the dirty row count. */
static int64_t bindpar_meta_sum(const char *path)
{
    return bindpar_scalar(path,
        "SELECT (SELECT COUNT(*) FROM projection_meta WHERE k LIKE 'flat_%')"
        "*1000000 + (SELECT COUNT(*) FROM block_index_dirty)");
}

static bool bindpar_meta_text(const char *path, char *out, size_t cap)
{
    sqlite3 *raw = NULL;
    sqlite3_stmt *stmt = NULL;
    bool ok = false;
    if (sqlite3_open_v2(path, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(raw, "SELECT group_concat(k||'='||v,';') FROM "
            "(SELECT k,v FROM projection_meta WHERE k LIKE 'flat_%' "
            "ORDER BY k)", -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW) { // raw-sql-ok:test-fixture-read
        const unsigned char *t = sqlite3_column_text(stmt, 0);
        ok = t && snprintf(out, cap, "%s", (const char *)t) < (int)cap;
    }
    sqlite3_finalize(stmt);
    if (raw) sqlite3_close(raw);
    return ok;
}

static bool bindpar_fixture(block_index_projection_t *bip, event_log_t *log,
                            struct uint256 *first, struct uint256 *mid,
                            struct uint256 *last)
{
    struct uint256 lo, hi, h;
    memset(&lo, 0xFF, sizeof(lo));
    memset(&hi, 0, sizeof(hi));
    /* The 4000 appends are fixture setup: batch them into one fdatasync
     * (production deferred mode, same on-disk records) instead of two
     * fsyncs per row. Flushed before the projection reads the log. */
    event_log_set_deferred_sync(log, true);
    for (unsigned i = 0; i < BINDPAR_ROWS; i++) {
        bindpar_hash(i, &h);
        if (!topup_emit_row(log, &h, NULL, (int)i + 1, BLOCK_VALID_SCRIPTS,
                            0, 0, 1))
            return false;
        if (memcmp(h.data, lo.data, 32) < 0) lo = h;
        if (memcmp(h.data, hi.data, 32) > 0) hi = h;
    }
    *first = lo; *last = hi;
    bindpar_hash(BINDPAR_ROWS / 2, mid);
    bool flushed = event_log_flush(log);
    event_log_set_deferred_sync(log, false);
    return flushed && block_index_projection_catch_up(bip) != UINT64_MAX;
}

/* Refuse one row in a given range with several workers: the bind must fail
 * and leave projection_meta and block_index_dirty as they were. */
static int bindpar_refuse_case(block_index_projection_t *bip,
                               const char *db_path, const uint8_t digest[32],
                               const struct uint256 *row, const char *name)
{
    int failures = 0;
    char before[512] = "", after[512] = "";
    int64_t sum0 = bindpar_meta_sum(db_path);
    bool got0 = bindpar_meta_text(db_path, before, sizeof(before));
    struct bindpar_ctx c = { .use_refuse = true };
    memcpy(c.refuse, row->data, 32);
    block_index_projection_bind_workers_for_test(8);
    bool bound = block_index_projection_bind_flat_if_covered(
        bip, digest, 777, BINDPAR_ROWS, bindpar_cb, &c);
    block_index_projection_bind_workers_for_test(0);
    bool got1 = bindpar_meta_text(db_path, after, sizeof(after));
    TOPUP_CHECK(name, !bound && got0 && got1 && strcmp(before, after) == 0 &&
                bindpar_meta_sum(db_path) == sum0 && sum0 % 1000000 > 0);
    return failures;
}

/* A key no range can see (an INTEGER sorts below every blob) makes the rows
 * verified fall short of COUNT(*): the bind must refuse on the sum check, with
 * the flat row count raised so the pre-scan gate passes, and leave the meta
 * unchanged. */
static int bindpar_mismatch_case(block_index_projection_t *bip,
                                 const char *db_path, const uint8_t digest[32])
{
    int failures = 0;
    char before[512] = "", after[512] = "";
    bool got0 = bindpar_meta_text(db_path, before, sizeof(before));
    bool added = bindpar_sql(db_path, "INSERT INTO block_index(hash,height,"
        "n_status,n_file,n_data_pos,n_undo_pos,n_time,n_bits,n_version,n_tx,"
        "blob) VALUES(42,0,0,0,0,0,0,0,0,0,x'00')");
    struct bindpar_ctx all = { .use_refuse = false };
    const unsigned workers[] = {1, 8};
    for (size_t i = 0; i < 2; i++) {
        block_index_projection_bind_workers_for_test(workers[i]);
        bool bound = block_index_projection_bind_flat_if_covered(
            bip, digest, 777, BINDPAR_ROWS + 1, bindpar_cb, &all);
        block_index_projection_bind_workers_for_test(0);
        bool got1 = bindpar_meta_text(db_path, after, sizeof(after));
        TOPUP_CHECK("bindpar: rows verified short of COUNT(*) refuses with "
                    "1 and 8 workers, meta unchanged",
                    added && !bound && got0 && got1 &&
                    strcmp(before, after) == 0);
    }
    TOPUP_CHECK("bindpar: mismatch fixture row removed",
                bindpar_sql(db_path,
                            "DELETE FROM block_index WHERE hash=42"));
    return failures;
}

/* Commit with 1, 3 and 8 workers; the meta must be identical each time. */
static int bindpar_commit_cases(block_index_projection_t *bip,
                                const char *db_path, const uint8_t digest[32],
                                char want[512])
{
    int failures = 0;
    const unsigned workers[] = {1, 3, 8};
    char got[512] = "";
    struct bindpar_ctx all = { .use_refuse = false };
    for (size_t i = 0; i < 3; i++) {
        /* A dirty row so the clear is observable. */
        bool dirty = bindpar_sql(db_path, "INSERT OR IGNORE INTO "
            "block_index_dirty(hash) VALUES(x'01')");
        block_index_projection_bind_workers_for_test(workers[i]);
        bool bound = block_index_projection_bind_flat_if_covered(
            bip, digest, 777, BINDPAR_ROWS, bindpar_cb, &all);
        block_index_projection_bind_workers_for_test(0);
        bool meta = bindpar_meta_text(db_path, i == 0 ? want : got, 512);
        TOPUP_CHECK("bindpar: bind commits with 1, 3 and 8 workers",
                    dirty && bound && meta &&
                    block_index_projection_last_bind_threads(bip) ==
                        workers[i] &&
                    bindpar_scalar(db_path,
                        "SELECT COUNT(*) FROM block_index_dirty") == 0 &&
                    (i == 0 || strcmp(want, got) == 0));
    }
    return failures;
}

static int run_bind_parallel_cases(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "topup", "bindpar");
    char log_path[320], db_path[320];
    snprintf(log_path, sizeof(log_path), "%s/events", dir);
    snprintf(db_path, sizeof(db_path), "%s/projection.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *bip = log
        ? block_index_projection_open(db_path, log) : NULL;
    struct uint256 first, mid, last;
    bool ready = bip && bindpar_fixture(bip, log, &first, &mid, &last) &&
        bindpar_scalar(db_path, "SELECT COUNT(*) FROM block_index") ==
            (int64_t)BINDPAR_ROWS;
    TOPUP_CHECK("bindpar: fixture ready", ready);
    uint8_t digest[32], other[32];
    memset(digest, 0x6b, sizeof(digest));
    memset(other, 0x7c, sizeof(other));
    char want[512] = "";
    if (ready)
        failures += bindpar_commit_cases(bip, db_path, digest, want);
    TOPUP_CHECK("bindpar: committed meta carries the flat identity",
                ready && strstr(want, "flat_row_count=4000") != NULL &&
                strstr(want, "flat_payload_size=777") != NULL);
    if (ready) {
        (void)bindpar_sql(db_path, "INSERT OR IGNORE INTO "
            "block_index_dirty(hash) VALUES(x'02')");
        failures += bindpar_refuse_case(bip, db_path, other, &first,
        "bindpar: uncovered row in the first range refuses, meta unchanged");
        failures += bindpar_refuse_case(bip, db_path, other, &mid,
        "bindpar: uncovered row in a middle range refuses, meta unchanged");
        failures += bindpar_refuse_case(bip, db_path, other, &last,
        "bindpar: uncovered row in the last range refuses, meta unchanged");
    }
    struct bindpar_ctx all = { .use_refuse = false };
    block_index_projection_bind_workers_for_test(3);
    TOPUP_CHECK("bindpar: a flat row count below the projection refuses",
                ready && !block_index_projection_bind_flat_if_covered(
                    bip, other, 777, BINDPAR_ROWS - 1, bindpar_cb, &all));
    block_index_projection_bind_workers_for_test(0);
    if (ready)
        failures += bindpar_mismatch_case(bip, db_path, other);
    if (bip) block_index_projection_close(bip);
    if (log) event_log_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
}

struct topup_fx {
    char dir[256];
    char el_path[320];
    char bip_path[320];
    struct uint256 h100, h101, h102, h103, h104, h105, h106;
    struct main_state ms;
    struct block_index *e100, *e101, *e102, *e103, *e104, *e105, *e106;
    struct block_index *edisk;
    event_log_t *log;
    block_index_projection_t *bip;
};

static void topup_fixture_paths(struct topup_fx *fx)
{
    snprintf(fx->dir, sizeof(fx->dir), "./test-tmp/topup_%d", (int)getpid());
    mkdir("./test-tmp", 0755);
    mkdir(fx->dir, 0755);
    char blocks_dir[320];
    snprintf(blocks_dir, sizeof(blocks_dir), "%s/blocks", fx->dir);
    mkdir(blocks_dir, 0755);

    snprintf(fx->el_path, sizeof(fx->el_path), "%s/event_log.dat", fx->dir);
    snprintf(fx->bip_path, sizeof(fx->bip_path), "%s/bip.db", fx->dir);

    /* Unique hashes for heights 100..106 + disk block. */
    topup_hash_for(100, &fx->h100);
    topup_hash_for(101, &fx->h101);
    topup_hash_for(102, &fx->h102);
    topup_hash_for(103, &fx->h103);
    topup_hash_for(104, &fx->h104);
    topup_hash_for(105, &fx->h105);
    topup_hash_for(106, &fx->h106);
}

static int topup_fixture_entries(struct topup_fx *fx)
{
    int failures = 0;
    main_state_init(&fx->ms);

    /* e100: the "old extent" — full state the top-up must never lower. */
    struct block_index *e100 = topup_insert_entry(&fx->ms, &fx->h100, 100);
    if (e100) {
        e100->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        e100->nTx = 5;
        e100->nFile = 1;
        e100->nDataPos = 500;
    }
    /* e101/e102/e103: header-only window entries. */
    struct block_index *e101 = topup_insert_entry(&fx->ms, &fx->h101, 101);
    struct block_index *e102 = topup_insert_entry(&fx->ms, &fx->h102, 102);
    struct block_index *e103 = topup_insert_entry(&fx->ms, &fx->h103, 103);
    if (e103) {
        /* Parent work for the inserted-child chainwork assertion. */
        memset(&e103->nChainWork, 0, sizeof(e103->nChainWork));
        e103->nChainWork.pn[0] = 0x1000;
    }
    /* e105: a CONTENTLESS STUB at the wrong height (height 0, nBits 0, no
     * HAVE_DATA, nTx 0); the top-up must hydrate it, not refuse a label
     * conflict. */
    struct block_index *e105 = topup_insert_entry(&fx->ms, &fx->h105, 0);
    if (e105) {
        e105->nBits = 0;
        e105->nStatus = 0;
        e105->nTx = 0;
    }
    struct block_index *e106 = topup_insert_entry(&fx->ms, &fx->h106, 106);
    if (e106) {
        e106->pprev = e105;
        memset(&e106->nChainWork, 0, sizeof(e106->nChainWork));
    }
    TOPUP_CHECK("setup: entries inserted",
                e100 && e101 && e102 && e103 && e105 && e106);
    fx->e100 = e100;
    fx->e101 = e101;
    fx->e102 = e102;
    fx->e103 = e103;
    fx->e105 = e105;
    fx->e106 = e106;
    return failures;
}

static int topup_fixture_disk_entry(struct topup_fx *fx)
{
    int failures = 0;
    /* Disk-recovery entry: a REAL block on disk, nTx=0 in the entry. */
    struct block_index *edisk = NULL;
    {
        struct block b;
        block_init(&b);
        b.header.nVersion = 4;
        b.header.nTime = 1700009999u;
        b.header.nBits = 0x2000ffffu;
        b.num_vtx = 3;
        b.vtx = calloc(3, sizeof(struct transaction)); // raw-alloc-ok:test-fixture
        for (int i = 0; i < 3; i++) {
            transaction_init(&b.vtx[i]);
            transaction_alloc(&b.vtx[i], 1, 1);
            b.vtx[i].vin[0].sequence = 0xffffffff;
            b.vtx[i].vout[0].value = (i + 1) * COIN;
        }
        struct uint256 bh;
        block_get_hash(&b, &bh);
        struct disk_block_pos pos;
        disk_block_pos_init(&pos);
        unsigned char msg_start[4] = {0x24, 0xe9, 0x27, 0x64};
        bool wrote = write_block_to_disk(&b, &pos, fx->dir, msg_start);
        block_free(&b);
        TOPUP_CHECK("setup: disk block written", wrote);
        if (wrote) {
            edisk = topup_insert_entry(&fx->ms, &bh, 200);
            if (edisk) {
                edisk->nStatus |= BLOCK_HAVE_DATA;
                edisk->nFile = pos.nFile;
                edisk->nDataPos = pos.nPos;
                edisk->nTx = 0;  /* the legacy n_tx=0 emit shape */
            }
        }
        TOPUP_CHECK("setup: disk entry inserted", edisk != NULL);
    }
    fx->edisk = edisk;
    return failures;
}

static int topup_open_stores(struct topup_fx *fx)
{
    int failures = 0;
    /* Projection rows. */
    fx->log = event_log_open(fx->el_path);
    TOPUP_CHECK("setup: event log opens", fx->log != NULL);
    fx->bip = fx->log
        ? block_index_projection_open(fx->bip_path, fx->log) : NULL;
    TOPUP_CHECK("setup: projection opens", fx->bip != NULL);
    return failures;
}

static int topup_emit_rows(struct topup_fx *fx)
{
    int failures = 0;
    bool rows_ok = true;
    /* r101: the canonical merge row. */
    rows_ok &= topup_emit_row(fx->log, &fx->h101, &fx->h100, 101,
                              BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                              2, 1234, 7);
    /* r102: data + a FAILED bit that must NOT be copied. */
    rows_ok &= topup_emit_row(fx->log, &fx->h102, &fx->h101, 102,
                              BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA |
                              BLOCK_FAILED_VALID,
                              2, 2345, 3);
    /* r103: HEIGHT CONFLICT — same hash as e103, recorded height 999. */
    rows_ok &= topup_emit_row(fx->log, &fx->h103, &fx->h102, 999,
                              BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                              2, 3456, 9);
    /* r104: missing from the map → insert, parent = e103. */
    rows_ok &= topup_emit_row(fx->log, &fx->h104, &fx->h103, 104,
                              BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                              2, 4567, 4);
    /* r100: tries to overwrite the full entry — must be a no-op. */
    rows_ok &= topup_emit_row(fx->log, &fx->h100, NULL, 100,
                              BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                              9, 9999, 999);
    /* r105: the real record for the contentless stub e105 — height 105,
     * real nBits (topup_emit_row stamps 0x2000ffff), data-backed. */
    rows_ok &= topup_emit_row(fx->log, &fx->h105, &fx->h104, 105,
                              BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                              2, 5678, 6);
    TOPUP_CHECK("setup: rows emitted", rows_ok);
    return failures;
}

static int topup_check_full_topup(struct topup_fx *fx)
{
    int failures = 0;
    /* ── Run the top-up. ─────────────────────────────────────────── */
    uint64_t progress_before = boot_progress_marker();
    struct app_context app = {.datadir = fx->dir};
    struct boot_blkidx_load_ctx boot = {.ctx = &app, .st = &fx->ms};
    block_index_projection_set_singleton(fx->bip);
    zcl_alloc_fault_fail_next("topup.forward_pass");
    bool refused = boot_blkidx_run_topups(&boot, false, 0);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    block_index_projection_set_singleton(NULL);
    TOPUP_CHECK("topup allocation failure refuses continued boot", !refused && fired);
    struct block_index *stub = fx->e105;
    stub->nHeight = 0;
    stub->nBits = 0;
    stub->nStatus = 0;
    stub->nTx = 0;
    stub->nFile = -1;
    stub->nDataPos = 0;
    stub->pprev = NULL;
    memset(&stub->nChainWork, 0, sizeof(stub->nChainWork));
    memset(&fx->e106->nChainWork, 0, sizeof(fx->e106->nChainWork));
    fx->e106->pprev = stub;
    bool ran = block_index_projection_topup_with(fx->bip, &fx->ms, fx->dir);
    TOPUP_CHECK("topup returns ok", ran);
    TOPUP_CHECK("topup ticks boot_progress (born-red: silent nTx/iterate)",
                boot_progress_marker() > progress_before);
    return failures;
}

static int topup_check_raise_merge(struct topup_fx *fx)
{
    int failures = 0;
    struct block_index *e101 = fx->e101;
    /* 1. raise-only merge on e101. */
    TOPUP_CHECK("e101 gained HAVE_DATA",
                e101 && (e101->nStatus & BLOCK_HAVE_DATA));
    TOPUP_CHECK("e101 gained positions",
                e101 && e101->nFile == 2 && e101->nDataPos == 1234);
    TOPUP_CHECK("e101 gained nTx", e101 && e101->nTx == 7);
    TOPUP_CHECK("e101 validity raised to SCRIPTS",
                e101 && (e101->nStatus & BLOCK_VALID_MASK)
                            == BLOCK_VALID_SCRIPTS);
    return failures;
}

static int topup_check_refused_rows(struct topup_fx *fx)
{
    int failures = 0;
    struct block_index *e102 = fx->e102;
    struct block_index *e103 = fx->e103;
    /* 3. FAILED bit not copied onto e102. */
    TOPUP_CHECK("e102 gained HAVE_DATA",
                e102 && (e102->nStatus & BLOCK_HAVE_DATA));
    TOPUP_CHECK("e102 carries no FAILED bits",
                e102 && !(e102->nStatus & BLOCK_FAILED_MASK));

    /* 4. height conflict refused on e103. */
    TOPUP_CHECK("e103 kept its height", e103 && e103->nHeight == 103);
    TOPUP_CHECK("e103 gained nothing",
                e103 && e103->nTx == 0 &&
                !(e103->nStatus & BLOCK_HAVE_DATA));
    return failures;
}

static int topup_check_insert_missing(struct topup_fx *fx)
{
    int failures = 0;
    struct block_index *e103 = fx->e103;
    /* 5. insert-missing for h104. */
    struct block_index *e104 =
        block_map_find(&fx->ms.map_block_index, &fx->h104);
    fx->e104 = e104;
    TOPUP_CHECK("h104 inserted", e104 != NULL);
    TOPUP_CHECK("h104 height + nTx from the row",
                e104 && e104->nHeight == 104 && e104->nTx == 4);
    TOPUP_CHECK("h104 pprev linked to e103",
                e104 && e104->pprev == e103);
    TOPUP_CHECK("h104 chainwork above parent's",
                e104 && e103 &&
                arith_uint256_compare(&e104->nChainWork,
                                      &e103->nChainWork) > 0);
    return failures;
}

static int topup_check_never_lowers(struct topup_fx *fx)
{
    int failures = 0;
    struct block_index *e100 = fx->e100;
    /* 2. e100 never lowered/overwritten. */
    TOPUP_CHECK("e100 kept nTx", e100 && e100->nTx == 5);
    TOPUP_CHECK("e100 kept positions",
                e100 && e100->nFile == 1 && e100->nDataPos == 500);
    return failures;
}

static int topup_check_hydrated_stub(struct topup_fx *fx)
{
    int failures = 0;
    struct block_index *e104 = fx->e104;
    struct block_index *e105 = fx->e105;
    /* 5b. contentless stub HYDRATED from the projection row: height
     * re-labelled, header fields + data availability adopted, pprev re-linked,
     * chainwork recomputed. A real entry at a conflicting height (e103) still
     * refuses. */
    TOPUP_CHECK("e105 stub re-heighted from the row",
                e105 && e105->nHeight == 105);
    TOPUP_CHECK("e105 gained real nBits", e105 && e105->nBits != 0);
    TOPUP_CHECK("e105 gained HAVE_DATA + positions",
                e105 && (e105->nStatus & BLOCK_HAVE_DATA) &&
                e105->nFile == 2 && e105->nDataPos == 5678);
    TOPUP_CHECK("e105 gained nTx", e105 && e105->nTx == 6);
    TOPUP_CHECK("e105 pprev linked to h104",
                e105 && e104 && e105->pprev == e104);
    TOPUP_CHECK("e105 chainwork above parent's",
                e105 && e104 &&
                arith_uint256_compare(&e105->nChainWork,
                                      &e104->nChainWork) > 0);
    struct block_index *e106 = fx->e106;
    TOPUP_CHECK("e106 descendant chainwork re-derived above hydrated parent",
                e106 && e106->pprev == e105 &&
                arith_uint256_compare(&e106->nChainWork,
                                      &e105->nChainWork) > 0);
    return failures;
}

static int topup_check_disk_recovery(struct topup_fx *fx)
{
    int failures = 0;
    /* 6. nTx recovered from disk for the legacy-emit entry. */
    TOPUP_CHECK("edisk nTx recovered from the block file",
                fx->edisk && fx->edisk->nTx == 3);
    return failures;
}

static int topup_check_idempotent_rerun(struct topup_fx *fx)
{
    int failures = 0;
    struct block_index *e100 = fx->e100;
    struct block_index *e101 = fx->e101;
    struct block_index *e103 = fx->e103;
    /* 7. idempotent second run. */
    bool ran2 = block_index_projection_topup_with(fx->bip, &fx->ms, fx->dir);
    TOPUP_CHECK("second topup returns ok", ran2);
    TOPUP_CHECK("second topup changed nothing",
                e101 && e101->nTx == 7 && e101->nFile == 2 &&
                e100 && e100->nTx == 5 &&
                e103 && e103->nTx == 0 &&
                fx->edisk && fx->edisk->nTx == 3);
    return failures;
}

static int topup_check_sort_fallbacks(void)
{
    int failures = 0;
    struct block_index rows[3];
    for (int i = 0; i < 3; i++) {
        block_index_init(&rows[i]);
        rows[i].nHeight = i;
    }
    struct block_index *sorted[3] = {&rows[2], &rows[1], &rows[0]};
    block_index_sort_forward_pass_input(sorted, 3);
    TOPUP_CHECK("dense counting sort restores height order",
                sorted[0] == &rows[0] && sorted[1] == &rows[1] &&
                sorted[2] == &rows[2]);

    sorted[0] = &rows[2]; sorted[1] = &rows[1]; sorted[2] = &rows[0];
    zcl_alloc_fault_fail_next("flat save sort counts");
    block_index_sort_forward_pass_input(sorted, 3);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    TOPUP_CHECK("counting-sort allocation failure falls back to qsort",
                fired && sorted[0] == &rows[0] && sorted[1] == &rows[1] &&
                sorted[2] == &rows[2]);

    rows[1].nHeight = 10000;
    sorted[0] = &rows[1]; sorted[1] = &rows[2]; sorted[2] = &rows[0];
    zcl_alloc_fault_fail_next("flat save sort counts");
    block_index_sort_forward_pass_input(sorted, 3);
    bool sparse_skipped = zcl_alloc_fault_armed_label() != NULL;
    zcl_alloc_fault_clear();
    TOPUP_CHECK("sparse heights skip counting sort and use qsort",
                sparse_skipped && sorted[0] == &rows[0] &&
                sorted[1] == &rows[2] && sorted[2] == &rows[1]);
    return failures;
}

static int topup_check_sort_duplicates(void)
{
    int failures = 0;
    struct block_index rows[3];
    for (int i = 0; i < 3; i++) {
        block_index_init(&rows[i]);
        rows[i].nHeight = i < 2 ? 1 : 2;
    }
    rows[0].nHeight = 2;
    struct block_index *sorted[3] = {&rows[0], &rows[1], &rows[2]};
    block_index_sort_forward_pass_input(sorted, 3);
    TOPUP_CHECK("equal heights retain input order",
                sorted[0] == &rows[1] && sorted[1] == &rows[0] &&
                sorted[2] == &rows[2]);
    return failures;
}

static int topup_check_sort_output_oom(void)
{
    int failures = 0;
    struct block_index rows[3];
    for (int i = 0; i < 3; i++) {
        block_index_init(&rows[i]);
        rows[i].nHeight = i;
    }
    struct block_index *sorted[3] = {&rows[2], &rows[1], &rows[0]};
    zcl_alloc_fault_fail_next("flat save sort");
    block_index_sort_forward_pass_input(sorted, 3);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    TOPUP_CHECK("output allocation failure falls back to qsort",
                fired && sorted[0] == &rows[0] && sorted[1] == &rows[1] &&
                sorted[2] == &rows[2]);
    return failures;
}

static int topup_check_sort_extremes(void)
{
    int failures = 0;
    struct block_index rows[3];
    for (int i = 0; i < 3; i++) {
        block_index_init(&rows[i]);
        rows[i].nHeight = i;
    }
    rows[1].nHeight = -1;
    struct block_index *sorted[3] = {&rows[2], &rows[0], &rows[1]};
    block_index_sort_forward_pass_input(sorted, 3);
    TOPUP_CHECK("negative height uses qsort",
                sorted[0] == &rows[1] && sorted[1] == &rows[0] &&
                sorted[2] == &rows[2]);

    TOPUP_CHECK("upper-bound eligibility is independent of sparsity",
                !block_index_sort_counting_allowed_for_test(INT32_MAX, 3) &&
                block_index_sort_counting_allowed_for_test(INT32_MAX - 1,
                                                           UINT32_MAX));
    rows[1].nHeight = INT32_MAX;
    sorted[0] = &rows[1]; sorted[1] = &rows[2]; sorted[2] = &rows[0];
    zcl_alloc_fault_fail_next("flat save sort counts");
    block_index_sort_forward_pass_input(sorted, 3);
    bool skipped = zcl_alloc_fault_armed_label() != NULL;
    zcl_alloc_fault_clear();
    TOPUP_CHECK("INT32_MAX avoids signed overflow via qsort",
                skipped && sorted[0] == &rows[0] && sorted[1] == &rows[2] &&
                sorted[2] == &rows[1]);
    return failures;
}

static int topup_check_null_projection(struct topup_fx *fx)
{
    int failures = 0;
    /* NULL projection is a no-op success. */
    TOPUP_CHECK("NULL projection no-op",
                block_index_projection_topup_with(NULL, &fx->ms, fx->dir));
    return failures;
}

static void topup_close_stores(struct topup_fx *fx)
{
    block_index_projection_close(fx->bip);
    event_log_close(fx->log);
    main_state_free(&fx->ms);
}

int test_block_index_topup(void)
{
    int failures = 0;
    /* Rows pass the shared PoW gate: regtest params admit the 0x2000ffff
     * fixture bits. Restored on every return. */
    chain_params_select(CHAIN_REGTEST);

    struct topup_fx fx = {0};
    topup_fixture_paths(&fx);
    failures += topup_fixture_entries(&fx);
    failures += topup_fixture_disk_entry(&fx);
    failures += topup_open_stores(&fx);
    if (!fx.log || !fx.bip) {
        if (fx.bip) block_index_projection_close(fx.bip);
        if (fx.log) event_log_close(fx.log);
        main_state_free(&fx.ms);
        chain_params_select(CHAIN_MAIN);
        return failures + 1;
    }

    failures += topup_emit_rows(&fx);
    failures += topup_check_full_topup(&fx);
    failures += topup_check_raise_merge(&fx);
    failures += topup_check_refused_rows(&fx);
    failures += topup_check_insert_missing(&fx);
    failures += topup_check_never_lowers(&fx);
    failures += topup_check_hydrated_stub(&fx);
    failures += topup_check_disk_recovery(&fx);
    failures += topup_check_idempotent_rerun(&fx);
    failures += topup_check_sort_fallbacks();
    failures += topup_check_sort_duplicates();
    failures += topup_check_sort_output_oom();
    failures += topup_check_sort_extremes();
    failures += topup_check_null_projection(&fx);
    topup_close_stores(&fx);
    failures += run_bound_topup_integration() + run_undo_topup_cases()
                + run_undo_changed_file_cases() + run_undo_insert_seal_cases()
                + run_admission_gate_cases() + run_bind_excludes_refused_row_case()
                + run_bind_term_order_accepts() + run_bind_term_order_refuses()
                + run_bind_parallel_cases() + run_block_index_topup_cold();
    chain_params_select(CHAIN_MAIN);
    return failures;
}
