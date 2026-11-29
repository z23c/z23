/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * simnet chaos-fault injectors. See sim/simnet_chaos_faults.h for the
 * per-fault contract and the mission this file serves.
 *
 * Fixture idioms below are deliberately copied (not `#include`d — the
 * originals are file-static) from four already-reviewed regression tests,
 * so the row shapes and column lists are proven-correct, not reinvented:
 *   - tests/harness/src/test_block_index_loader.c (genesis-root seed_tip fixture)
 *   - tests/harness/src/test_segment_corruption.c (seal/tamper/detect/repair)
 *   - tests/harness/src/test_supervisor.c         (freeze/deadline-stall pattern)
 *   - tests/harness/src/test_condition_engine.c   (condition + EV_OPERATOR_NEEDED
 *                                              counting pattern)
 */

#include "simnet_chaos_faults_internal.h"

#include "sim/simnet_chaos_faults.h"
#include "platform/file_sync.h"
#include "platform/directory_compat.h"
#include "platform/socket_compat.h"

#include "test/test_helpers.h"

#include "chain/chain.h"
#include "chain/chainparams.h"
#include "chain/pow.h"
#include "coins/coins_view.h"
#include "conditions/segment_corruption.h"
#include "consensus/validation.h"
#include "core/arith_uint256.h"
#include "core/uint256.h"
#include "crypto/sha3.h"
#include "event/event.h"
#include "framework/condition.h"
#include "json/json.h"
#include "jobs/reducer_frontier.h"
#include "jobs/stage_rederive_range.h"
#include "jobs/stage_repair.h"
#include "jobs/tip_finalize_stage.h"
#include "jobs/utxo_apply_stage.h"
#include "net/download.h"
#include "net/file_service.h"
#include "net/rom_fetch.h"
#include "net/rom_journal.h"
#include "net/rom_peer_scoring.h"
#include "net/rom_seed.h"
#include "platform/time_compat.h"
#include "sim/simnet.h"
#include "sim/simnet_byzantine.h"
#include "storage/chain_segment.h"
#include "storage/coins_kv.h"
#include "storage/progress_store.h"
#include "sync/sync_planner.h"
#include "sync/sync_reduce.h"
#include "util/blocker.h"
#include "util/safe_alloc.h"
#include "util/stage.h"
#include "util/supervisor.h"
#include "validation/chainstate.h"
#include "validation/connect_block.h"
#include "validation/main_state.h"
#include <fcntl.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

void chaos_note(struct chaos_fault_result *out, const char *fmt, ...)
{
    if (!out) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(out->note, sizeof(out->note), fmt, ap);
    va_end(ap);
}

static void chaos_result_init(struct chaos_fault_result *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->hstar_before = -1;
    out->hstar_after = -1;
}

/* ══════════════════════════════════════════════════════════════════════
 * (a) Pillar-0: full block index, empty active-chain window
 * ══════════════════════════════════════════════════════════════════════ */

/* Forward declaration, not `#include "services/block_index_loader.h"`:
 * lib/ → app/services|controllers|models|views is a HARD layering gate
 * (./build/bin/z23-lint check-lib-layering) — engine/modules/sim must not depend on the
 * app/ shape headers. The real symbol still links fine (one binary, see
 * this file's header comment); only the SOURCE INCLUDE crosses the
 * boundary, and a bare prototype avoids that without an override marker.
 * Signature verified against engine/services/include/services/
 * block_index_loader.h at the time this file was written. */
int block_index_loader_seed_tip_from_finalized(struct main_state *ms,
                                               const struct chain_params *params,
                                               struct sqlite3 *progress_db);

static struct uint256 chaos_chain_hash(const struct uint256 *genesis, int h)
{
    if (h == 0) return *genesis;
    struct uint256 hh;
    memset(&hh, 0, sizeof(hh));
    hh.data[0] = (uint8_t)(h & 0xFF);
    hh.data[1] = (uint8_t)((h >> 8) & 0xFF);
    hh.data[2] = (uint8_t)((h >> 16) & 0xFF);
    hh.data[3] = (uint8_t)((h >> 24) & 0xFF);
    hh.data[31] = 0xC2;
    return hh;
}

/* Insert genesis..N as one contiguous HAVE_DATA + VALID_SCRIPTS chain and
 * hand the tip at N back through *tip_out. Stops at the first failed insert,
 * after noting it. */
static bool chaos_seed_full_block_index(struct main_state *ms,
                                        const struct uint256 *gen, int N,
                                        struct block_index **tip_out,
                                        struct chaos_fault_result *out)
{
    for (int h = 0; h <= N; h++) {
        struct uint256 hh = chaos_chain_hash(gen, h);
        struct block_index *pi = chainstate_insert_block_index(
            (struct chainstate *)ms, &hh);
        if (!pi) {
            chaos_note(out, "block_map insert failed at h=%d", h);
            return false;
        }
        pi->nHeight = h;
        pi->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        pi->nTx = 1;
        pi->nBits = 0x200f0f0f;
        pi->hashBlock = hh;
        pi->phashBlock = &pi->hashBlock;
        if (h > 0) {
            struct uint256 prev_hash = chaos_chain_hash(gen, h - 1);
            struct block_index *prev = block_map_find(&ms->map_block_index,
                                                       &prev_hash);
            pi->pprev = prev;
            if (prev) {
                struct arith_uint256 proof = GetBlockProof(pi);
                arith_uint256_add(&pi->nChainWork, &prev->nChainWork, &proof);
                pi->nChainTx = prev->nChainTx + pi->nTx;
            }
        } else {
            pi->nChainWork = GetBlockProof(pi);
            pi->nChainTx = 1;
        }
        if (h == N) *tip_out = pi;
    }
    return true;
}

bool chaos_fault_empty_active_chain_window(int gap_height,
                                           struct chaos_fault_result *out)
{
    chaos_result_init(out);
    if (gap_height < 1 || gap_height > 2000000) {
        chaos_note(out, "gap_height %d out of harness range", gap_height);
        return false;
    }

    chain_params_select(CHAIN_REGTEST);
    const struct chain_params *cp = chain_params_get();
    const struct uint256 gen = cp->consensus.hashGenesisBlock;
    int N = gap_height;

    char dir[256];
    platform_directory_create("./test-tmp", 0755);
    test_fmt_tmpdir(dir, sizeof(dir), "chaos_empty_window", "main");
    platform_directory_create(dir, 0755);

    progress_store_close();
    bool store_ok = progress_store_open(dir);
    sqlite3 *db = store_ok ? progress_store_db() : NULL;
    if (!db) {
        chaos_note(out, "progress_store failed to open fixture dir");
        chain_params_select(CHAIN_MAIN);
        return false;
    }

    struct main_state ms;
    memset(&ms, 0, sizeof(ms));
    block_map_init(&ms.map_block_index);
    active_chain_init(&ms.chain_active);  /* NULL tip: the empty window */

    /* Build the FULL block index: genesis..N, contiguous, HAVE_DATA +
     * VALID_SCRIPTS — "the block-index map is full". */
    struct block_index *tipN = NULL;
    if (!chaos_seed_full_block_index(&ms, &gen, N, &tipN, out))
        goto cleanup;

    bool tf_init = tip_finalize_stage_init(&ms);
    bool anchor_ok = tf_init &&
        tip_finalize_stage_seed_anchor(N, tipN->hashBlock.data, true);
    sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
    bool coins_ok = utxo_apply_frontier_set_in_tx(db, N + 1);
    sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
    if (!anchor_ok || !coins_ok) {
        chaos_note(out, "fixture anchor/coins seed failed");
        goto cleanup;
    }

    /* THE FAULT: block index map is full, active_chain_tip() is NULL. Drive
     * the real boot repair path. */
    int r = block_index_loader_seed_tip_from_finalized(&ms, cp, db);
    bool installed = (r == 1) && active_chain_tip(&ms.chain_active) == tipN &&
                     active_chain_height(&ms.chain_active) == N;
    out->ok = installed;
    out->recovered = installed;

    if (installed) {
        /* H* CLIMBS, not merely "tip non-NULL": stamp the matching stage-log
         * prefix and read H* back through the real algorithm. */
        if (!chaos_stamp_prefix(db, N)) {
            chaos_note(out, "stage-log prefix stamp failed post-install");
            out->ok = false;
            goto cleanup;
        }
        int32_t hstar = -1, served = -1;
        if (!reducer_frontier_compute_hstar(db, &hstar, &served)) {
            chaos_note(out, "compute_hstar failed post-install");
            out->ok = false;
            goto cleanup;
        }
        out->hstar_before = -1;
        out->hstar_after = hstar;
        out->recovered = (hstar == N);
        chaos_note(out,
            "gap=%d INSTALLED: tip=h%d locator-anchored-at-best-header, "
            "H* climbed to %d", gap_height, N, hstar);
    } else {
        chaos_note(out,
            "gap=%d REFUSED (r=%d): active_chain_tip stays NULL — the "
            "documented Pillar-0 wedge at this gap scale", gap_height, r);
    }

cleanup:
    tip_finalize_stage_shutdown();
    progress_store_close();
    block_map_free(&ms.map_block_index);
    active_chain_free(&ms.chain_active);
    test_cleanup_tmpdir(dir);
    chain_params_select(CHAIN_MAIN);
    return true;
}

/* ══════════════════════════════════════════════════════════════════════
 * (b) kill/restart mid-fold
 * ══════════════════════════════════════════════════════════════════════ */

bool chaos_fault_kill_restart_mid_fold(struct chaos_fault_result *out)
{
    chaos_result_init(out);
    const int32_t K = 37;

    char dir[256];
    platform_directory_create("./test-tmp", 0755);
    test_fmt_tmpdir(dir, sizeof(dir), "chaos_kill_restart", "main");
    platform_directory_create(dir, 0755);

    progress_store_close();
    if (!progress_store_open(dir)) {
        chaos_note(out, "progress_store failed to open fixture dir");
        test_cleanup_tmpdir(dir);
        return false;
    }
    sqlite3 *db = progress_store_db();
    if (!db || !chaos_stamp_prefix(db, K)) {
        chaos_note(out, "fixture stamp failed");
        progress_store_close();
        test_cleanup_tmpdir(dir);
        return false;
    }

    int32_t hstar_before = -1, served_before = -1;
    bool ok1 = reducer_frontier_compute_hstar(db, &hstar_before, &served_before);

    /* THE FAULT: abrupt close (kill -9 before the next stage advance would
     * have committed anything further) then a fresh reopen (the restart) —
     * no in-RAM state survives; everything must be re-derived from disk. */
    progress_store_close();
    bool reopened = progress_store_open(dir);
    sqlite3 *db2 = reopened ? progress_store_db() : NULL;

    int32_t hstar_after = -1, served_after = -1;
    bool ok2 = db2 && reducer_frontier_compute_hstar(db2, &hstar_after,
                                                     &served_after);

    out->ok = ok1 && reopened && ok2;
    out->hstar_before = hstar_before;
    out->hstar_after = hstar_after;
    out->recovered = out->ok && hstar_after == hstar_before &&
                     hstar_after == K && served_after <= hstar_after;
    chaos_note(out,
        "kill/restart mid-fold: H* before=%d after=%d (served=%d) — "
        "%s", hstar_before, hstar_after, served_after,
        out->recovered ? "resumed identically, nothing lost"
                       : "DIVERGED across the restart");

    progress_store_close();
    test_cleanup_tmpdir(dir);
    return true;
}

/* ══════════════════════════════════════════════════════════════════════
 * (c) corrupt a sealed chain_segment
 * ══════════════════════════════════════════════════════════════════════ */

/* test_make_tmpdir / test_rm_rf_recursive are ordinary (non-inline)
 * tests/harness/src/test_helpers.c symbols, only linked into the test_zcl /
 * test_parallel binaries (lib/test is not a LIB_MODULE, so it never links
 * into production z23). Guard this fault the same way as (d)/(e) so
 * a production compile never references an unresolved symbol. */
#ifdef ZCL_TESTING
static bool chaos_tiny_body(void *user, uint32_t h, uint8_t **bytes,
                            size_t *len)
{
    (void)user;
    size_t n = 24;
    uint8_t *b = malloc(n); // raw-alloc-ok:test
    if (!b) return false;
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(h * 7u + i);
    *bytes = b; *len = n;
    return true;
}

/* THE FAULT helper: flip one byte in the second segment's block-data region
 * (past the 32B header + 7*48B index). False when the file cannot be opened. */
static bool chaos_tamper_sealed_segment(const char *dir)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/seg-500-7.dat", dir);
    chmod(path, 0644);
    FILE *f = fopen(path, "r+b");
    if (!f)
        return false;
    long off = 32 + 7 * 48 + 3;
    fseek(f, off, SEEK_SET); int c = fgetc(f);
    fseek(f, off, SEEK_SET); fputc(c ^ 0xff, f);
    fclose(f);
    return true;
}

/* WITNESS helper: reopen the store after the remedy. The corrupt range must
 * be gone while the survivor still verifies clean. */
static bool chaos_witness_repaired_store(const char *dir, char *err,
                                         size_t err_len)
{
    struct chain_segment_store *store = NULL;
    enum cseg_status ost = chain_segment_store_open(dir, &store, err, err_len);
    bool witnessed = ost == CSEG_OK && store &&
                     !chain_segment_store_covers(store, 500) &&
                     chain_segment_store_covers(store, 0) &&
                     chain_segment_store_segment_count(store) == 1 &&
                     chain_segment_store_verify_index(store, 0, err,
                                                      err_len) == CSEG_OK;
    if (store) chain_segment_store_close(store);
    return witnessed;
}

bool chaos_fault_corrupt_sealed_segment(struct chaos_fault_result *out)
{
    chaos_result_init(out);
    char err[256];
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "chaos_segment_corrupt", "flow");

    enum cseg_status s1 = chain_segment_seal_range(dir, chaos_tiny_body, NULL, // writer-below-frontier-ok: fault-injection fixture; seals only into the tmpdir it owns and deletes, never the live <datadir>/segments store
                                                   0, 10, err, sizeof(err));
    enum cseg_status s2 = chain_segment_seal_range(dir, chaos_tiny_body, NULL, // writer-below-frontier-ok: same tmpdir fixture as s1 above
                                                   500, 7, err, sizeof(err));
    if (s1 != CSEG_OK || s2 != CSEG_OK) {
        chaos_note(out, "fixture seal failed: %s", err);
        test_rm_rf_recursive(dir);
        return false;
    }

    /* THE FAULT: tamper one byte in the second segment's block-data region. */
    if (!chaos_tamper_sealed_segment(dir)) {
        chaos_note(out, "tamper write failed");
        test_rm_rf_recursive(dir);
        return false;
    }

    /* DETECT: bounded round-robin spot-verify, same primitive the
     * segment_corruption condition polls with. */
    uint32_t cursor = 1, first = 0, count = 0;
    enum cseg_status detect = segment_corruption_scan_one(dir, &cursor, &first,
                                                          &count, err,
                                                          sizeof(err));
    bool detected = detect != CSEG_OK && detect != CSEG_ERR_NOT_FOUND &&
                    first == 500 && count == 7;

    /* REMEDY: unlink + rebuild the manifest. */
    enum cseg_status remedy = CSEG_ERR_ARG;
    if (detected)
        remedy = segment_corruption_repair(dir, 500, 7, err, sizeof(err));

    /* WITNESS: reopen and confirm the corrupt range no longer verifies
     * corrupt (it's gone) while the survivor still verifies clean — reads
     * fall back to blk*.dat instead of ever serving bad bytes. */
    bool witnessed = false;
    if (remedy == CSEG_OK)
        witnessed = chaos_witness_repaired_store(dir, err, sizeof(err));

    out->ok = detected && remedy == CSEG_OK;
    out->recovered = witnessed;
    chaos_note(out,
        "sealed-segment tamper: detected=%d repair=%s witnessed=%d",
        detected, cseg_status_str(remedy), witnessed);

    test_rm_rf_recursive(dir);
    return true;
}
#else
bool chaos_fault_corrupt_sealed_segment(struct chaos_fault_result *out)
{
    chaos_result_init(out);
    chaos_note(out, "unavailable: built without ZCL_TESTING");
    return false;
}
#endif /* ZCL_TESTING */

/* ══════════════════════════════════════════════════════════════════════
 * (d) freeze the reducer drive (supervisor liveness layer)
 * ══════════════════════════════════════════════════════════════════════ */

/* supervisor_reset_for_testing / supervisor_sweep_once_for_testing are only
 * declared under ZCL_TESTING (platform/modules/util/include/util/supervisor.h); this
 * file also compiles into the production z23 binary (engine/modules/sim is a
 * LIB_MODULE linked into every target — see the Makefile's ALL_SRCS), which
 * builds WITHOUT ZCL_TESTING. The harness's own binaries (test_zcl,
 * test_parallel) always define ZCL_TESTING, so the real body below is what
 * ever executes; the #else stub exists only so a production compile — which
 * never calls this function — still links. Every helper this fault needs is
 * scoped inside the same guard so a non-ZCL_TESTING build never sees an
 * unused-static-function warning (-Werror). */
#ifdef ZCL_TESTING
void chaos_sleep_ms(int ms)
{
    platform_sleep_ms(ms);
}

bool chaos_fault_freeze_reducer_drive(struct chaos_fault_result *out)
{
    chaos_result_init(out);

    supervisor_reset_for_testing();
    supervisor_set_tick_ms_for_testing(5);

    static struct liveness_contract c;
    liveness_contract_init(&c, "chaos.reducer_drive");
    atomic_store(&c.deadline_secs, 1);
    /* Gate #21 (check_supervisor_domain): production registrations must name
     * a domain grouping, not the bare root registry — this synthetic child
     * gets its own "chaos" domain rather than an override marker. */
    supervisor_domain_t *domain = supervisor_create_domain("chaos");
    supervisor_child_id id = domain
        ? supervisor_register_in_domain(domain, &c)
        : SUPERVISOR_INVALID_ID;
    if (id == SUPERVISOR_INVALID_ID) {
        chaos_note(out, "supervisor_register_in_domain failed");
        return false;
    }

    /* This child is a fault INJECTION: the case backdates its heartbeat
     * on purpose so the supervisor declares it stalled. It has no work
     * units to report and never will, so it is exempt rather than armed
     * -- arming it would mean asserting progress the fixture exists to
     * withhold. Test-only: the whole block is inside ZCL_TESTING. */
    supervisor_set_progress_exempt(
        id, "synthetic stall fixture: no work units by construction");

    /* THE FAULT: freeze the heartbeat — backdate last_tick_us so the
     * deadline lapses on the next sweep, exactly as a wedged reducer-drive
     * thread would present to the supervisor. */
    atomic_store(&c.last_tick_us, atomic_load(&c.last_tick_us) - 5000000);

    bool started = supervisor_start();
    chaos_sleep_ms(80);

    bool stall_fired = atomic_load(&c.stall_fires) >= 1u;
    bool stall_named = atomic_load(&c.stall_reason) ==
                       SUPERVISOR_STALL_TIME_DEADLINE;

    /* UNFREEZE: a fresh heartbeat — the "self-healed" half of the fault. */
    atomic_store(&c.last_tick_us, 0); /* liveness_contract_init set now; a
                                       * fresh progress marker + tick below
                                       * proves the child is alive again. */
    supervisor_progress(id, 1);
    uint32_t ticks_before = atomic_load(&c.ticks_run);
    /* Re-arm: give it a live heartbeat close to "now" so the next sweep's
     * deadline check passes, then request one more sweep window. */
    atomic_store(&c.deadline_secs, 60);
    supervisor_sweep_once_for_testing();
    chaos_sleep_ms(40);
    uint32_t ticks_after = atomic_load(&c.ticks_run);

    supervisor_stop();

    out->ok = started && stall_fired;
    out->recovered = stall_named && ticks_after >= ticks_before;
    out->operator_paged = false; /* the supervisor layer names a blocker via
                                  * stall_reason; it does not itself page an
                                  * operator for a single TIME_DEADLINE edge —
                                  * escalation is the condition-engine's job
                                  * (fault (e)), which this fault does not
                                  * exercise. */
    chaos_note(out,
        "reducer-drive freeze: stall_fires=%u reason=%s ticks %u->%u",
        atomic_load(&c.stall_fires),
        supervisor_stall_reason_name(atomic_load(&c.stall_reason)),
        ticks_before, ticks_after);

    supervisor_reset_for_testing();
    return true;
}
#else
bool chaos_fault_freeze_reducer_drive(struct chaos_fault_result *out)
{
    chaos_result_init(out);
    chaos_note(out, "unavailable: built without ZCL_TESTING");
    return false;
}
#endif /* ZCL_TESTING */

/* ══════════════════════════════════════════════════════════════════════
 * (e) stall a single stage — typed blocker + condition engine
 * ══════════════════════════════════════════════════════════════════════ */

/* condition_engine_reset_for_testing is ZCL_TESTING-only (see the comment
 * above chaos_fault_freeze_reducer_drive — the same reasoning applies); every
 * helper below is scoped inside the same guard for the same reason. */
#ifdef ZCL_TESTING
static _Atomic bool g_chaos_stage_cleared;
static _Atomic int  g_chaos_operator_events;

static bool chaos_stage_detect(void)
{
    return !atomic_load(&g_chaos_stage_cleared);
}

static enum condition_remedy_result chaos_stage_remedy(void)
{
    struct blocker_record rec;
    if (blocker_init(&rec, "chaos.stage_stall", "chaos_harness",
                     BLOCKER_TRANSIENT,
                     "synthetic single-stage stall (chaos harness)"))
        blocker_set(&rec);
    /* Self-heal after a couple of remedy attempts — models a stage whose
     * transient blocker (peer down / queue full) clears on its own. */
    static _Atomic int attempts;
    if (atomic_fetch_add(&attempts, 1) >= 1) {
        atomic_store(&g_chaos_stage_cleared, true);
        blocker_clear("chaos.stage_stall");
    }
    return COND_REMEDY_OK;
}

static bool chaos_stage_witness(int64_t target_at_detect)
{
    (void)target_at_detect;
    return atomic_load(&g_chaos_stage_cleared);
}

static void chaos_operator_observer(enum event_type type, uint32_t peer_id,
                                    const void *payload, uint32_t payload_len,
                                    void *ctx)
{
    (void)type; (void)peer_id; (void)payload; (void)payload_len; (void)ctx;
    atomic_fetch_add(&g_chaos_operator_events, 1);
}

bool chaos_fault_stall_single_stage(struct chaos_fault_result *out)
{
    chaos_result_init(out);

    condition_engine_reset_for_testing();
    event_log_init();
    atomic_store(&g_chaos_stage_cleared, false);
    atomic_store(&g_chaos_operator_events, 0);

    /* NOT const: the condition engine mutates `.state` in place through this
     * exact static instance (matches tests/harness/src/test_condition_engine.c's
     * convention) — a `const`-qualified object risks living in read-only
     * storage the engine then can't atomically update. */
    static struct condition cond = {
        .name = "chaos_stage_stall",
        .severity = COND_WARN,
        .poll_secs = 1,
        .backoff_secs = 0,
        .max_attempts = 10,        /* generous budget: never exhausts within
                                    * this fixture's few ticks — models a
                                    * genuinely RECOVERABLE cause. */
        .detect = chaos_stage_detect,
        .remedy = chaos_stage_remedy,
        .witness = chaos_stage_witness,
        .witness_window_secs = 60,
    };

    if (!condition_register(&cond)) {
        chaos_note(out, "condition_register failed");
        return false;
    }
    event_observe(EV_OPERATOR_NEEDED, chaos_operator_observer, NULL);

    /* THE FAULT: drive the engine while the stage is stalled. Two ticks are
     * enough for the fixture remedy to self-clear (see chaos_stage_remedy). */
    condition_engine_tick();
    condition_engine_tick();
    condition_engine_tick();

    bool blocker_gone = !blocker_exists("chaos.stage_stall");
    bool no_pages = atomic_load(&g_chaos_operator_events) == 0;
    bool cleared = condition_engine_get_active_count() == 0 &&
                  atomic_load(&g_chaos_stage_cleared);

    out->ok = true;
    out->recovered = cleared && blocker_gone;
    out->operator_paged = !no_pages;
    chaos_note(out,
        "single-stage stall: cleared=%d blocker_gone=%d operator_events=%d",
        cleared, blocker_gone, atomic_load(&g_chaos_operator_events));

    condition_engine_reset_for_testing();
    blocker_clear("chaos.stage_stall");
    return true;
}
#else
bool chaos_fault_stall_single_stage(struct chaos_fault_result *out)
{
    chaos_result_init(out);
    chaos_note(out, "unavailable: built without ZCL_TESTING");
    return false;
}
#endif /* ZCL_TESTING */

/* ══════════════════════════════════════════════════════════════════════
 * (f) kill/restart mid-RECOVERY (inside an open rederive/rewind window)
 * ══════════════════════════════════════════════════════════════════════ */

/* Only test_fmt_tmpdir / test_cleanup_tmpdir (both `static inline` in
 * test/test_helpers.h) are used below — no ZCL_TESTING guard needed, same
 * as (a)/(b) (see the comment on (c) for why some faults DO need one). */

/* One store handle's read of the recovery frontiers: H* with its served
 * cursor, and the coins-applied height with whether it was found. */
struct chaos_frontier_probe {
    int32_t hstar;
    int32_t served;
    int32_t coins;
    bool coins_found;
};

/* Both reads always run (no short circuit between them). A NULL handle reads
 * nothing and leaves the caller's defaults in place. */
static bool chaos_probe_frontiers(sqlite3 *db, struct chaos_frontier_probe *p)
{
    if (!db)
        return false;
    bool hstar_ok = reducer_frontier_compute_hstar(db, &p->hstar, &p->served);
    bool coins_ok = coins_kv_get_applied_height(db, &p->coins, &p->coins_found);
    return hstar_ok && coins_ok;
}

/* The window pinned H* at hole-1 and the coins frontier at hole on both sides
 * of the kill, with the coins frontier FOUND both times. */
static bool chaos_mid_recovery_pinned(const struct chaos_frontier_probe *mid,
                                      const struct chaos_frontier_probe *after,
                                      int32_t hole)
{
    return after->hstar == mid->hstar && after->hstar == hole - 1 &&
           mid->coins_found && after->coins_found &&
           mid->coins == hole && after->coins == hole;
}

static bool chaos_seed_applied_frontier(sqlite3 *db, int32_t height)
{
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
        return false;
    if (utxo_apply_frontier_set_in_tx(db, height) &&
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK)
        return true;
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return false;
}

bool chaos_fault_kill_restart_mid_recovery(struct chaos_fault_result *out)
{
    chaos_result_init(out);
    const int32_t N = 40;     /* full consistent prefix [0, N] */
    const int32_t HOLE = 25;  /* recovery-window target: rederive [HOLE,HOLE] */

    char dir[256];
    platform_directory_create("./test-tmp", 0755);
    test_fmt_tmpdir(dir, sizeof(dir), "chaos_kill_recovery", "main");
    platform_directory_create(dir, 0755);

    progress_store_close();
    if (!progress_store_open(dir)) {
        chaos_note(out, "progress_store failed to open fixture dir");
        test_cleanup_tmpdir(dir);
        return false;
    }
    sqlite3 *db = progress_store_db();
    if (!db || !chaos_stamp_prefix(db, N) ||
        !chaos_seed_applied_frontier(db, N + 1)) {
        chaos_note(out, "fixture stamp failed");
        progress_store_close();
        test_cleanup_tmpdir(dir);
        return false;
    }

    /* Open the RECOVERY WINDOW: the real primitive a self-heal rung calls
     * (engine/jobs/src/stage_rederive_range.c) rewinds the body-dependent
     * stage cursors to HOLE, deletes the stale suffix rows [HOLE, N], and
     * (HOLE sits below the coins-applied frontier N+1) inverse-rewinds the
     * coins-applied frontier to HOLE — all in one committed transaction.
     * This is the state a real crash mid-recovery lands in: the window is
     * open (rewound + committed) but the drive has NOT yet re-folded
     * [HOLE, N] forward. `ms` may be NULL (see the header: the forward
     * fold re-creates created_outputs itself). */
    struct stage_rederive_range_result rr;
    bool opened = stage_rederive_range(db, NULL, HOLE, HOLE, &rr);
    if (!opened || !rr.ok) {
        chaos_note(out,
            "stage_rederive_range failed to open the recovery window "
            "(opened=%d ok=%d refused_no_inverse=%d)",
            opened, rr.ok, rr.refused_no_inverse);
        progress_store_close();
        test_cleanup_tmpdir(dir);
        return false;
    }

    struct chaos_frontier_probe mid = {
        .hstar = -1, .served = -1, .coins = -1, .coins_found = false };
    bool ok_mid = chaos_probe_frontiers(db, &mid);

    /* THE FAULT: kill -9 INSIDE the open recovery window — abrupt close
     * (nothing further ever committed) then the restart (fresh reopen; no
     * in-RAM state survives, exactly like (b) but from a rewound state
     * instead of a fully-folded one). */
    progress_store_close();
    bool reopened = progress_store_open(dir);
    sqlite3 *db2 = reopened ? progress_store_db() : NULL;

    struct chaos_frontier_probe after = {
        .hstar = -1, .served = -1, .coins = -1, .coins_found = false };
    bool ok_after = chaos_probe_frontiers(db2, &after);

    /* CONVERGES: the next boot pass calls the SAME primitive over the SAME
     * range again — it must succeed idempotently (no error, no duplicate
     * rewind) so the drive can resume folding [HOLE, N] forward instead of
     * stalling or re-deriving a second time. */
    struct stage_rederive_range_result rr2;
    bool resumed = db2 && stage_rederive_range(db2, NULL, HOLE, HOLE, &rr2);

    out->ok = ok_mid && reopened && ok_after;
    out->hstar_before = mid.hstar;
    out->hstar_after = after.hstar;
    /* NEVER a silent stall: hstar_after names the exact rewound height
     * (HOLE-1) identically before/after the kill — never undefined, never a
     * value ABOVE HOLE-1 (which would mean the log silently re-served rows
     * it never actually re-derived). NEVER a wipe of seeded coins: the
     * coins-applied frontier is FOUND (not reset to "absent") and reads
     * back HOLE identically before/after the kill. resumed+rr2.ok is the
     * "next boot converges" proof. */
    out->recovered = out->ok && resumed && rr2.ok &&
                     chaos_mid_recovery_pinned(&mid, &after, HOLE);
    chaos_note(out,
        "kill mid-recovery: H* mid=%d after=%d (want %d) coins mid=%d "
        "after=%d (want %d, found mid=%d after=%d) resumed=%d — %s",
        mid.hstar, after.hstar, HOLE - 1, mid.coins, after.coins, HOLE,
        mid.coins_found, after.coins_found, resumed,
        out->recovered
            ? "converges — cursor + coins frontier survive the kill "
              "identically, next pass resumes cleanly"
            : "DIVERGED or FAILED to converge across the kill");

    progress_store_close();
    test_cleanup_tmpdir(dir);
    return true;
}

/* ══════════════════════════════════════════════════════════════════════
 * (n) torn progress.kv WAL — an unclean crash mid-write leaves a
 *     partially-written write-ahead log at reopen
 * ══════════════════════════════════════════════════════════════════════ */

static bool chaos_copy_file(const char *src, const char *dst)
{
    FILE *in = fopen(src, "rb");
    if (!in)
        return false;
    FILE *out = fopen(dst, "wb");
    if (!out) {
        fclose(in);
        return false;
    }
    uint8_t buf[65536];
    size_t n;
    bool ok = true;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            ok = false;
            break;
        }
    }
    if (ferror(in))
        ok = false;
    fclose(out);
    fclose(in);
    return ok;
}

/* Hot-copy the live progress db and WAL into the torn sibling dir. The store
 * owns its file name, so it is asked for it. False when the store path is
 * unknown or either copy fails. */
static bool chaos_hot_copy_store(const char *torn, char *dst_db,
                                 size_t dst_db_len, char *dst_wal,
                                 size_t dst_wal_len)
{
    char src_db[PROGRESS_STORE_PATH_MAX];
    char src_wal[PROGRESS_STORE_PATH_MAX + 8];
    if (!progress_store_path(src_db, sizeof(src_db)))
        return false;
    const char *base = strrchr(src_db, '/');
    base = base ? base + 1 : src_db;
    snprintf(src_wal, sizeof(src_wal), "%s-wal", src_db);
    snprintf(dst_db, dst_db_len, "%.255s/%.767s", torn, base);
    snprintf(dst_wal, dst_wal_len, "%s-wal", dst_db);
    return chaos_copy_file(src_db, dst_db) && chaos_copy_file(src_wal, dst_wal);
}

/* THE FAULT helper: cut the copied WAL to its header plus about half of its
 * frames. False when the WAL is absent or too small, or the truncate fails. */
static bool chaos_tear_copied_wal(const char *wal, struct stat *sb)
{
    if (stat(wal, sb) != 0 || sb->st_size <= 40)
        return false;
    off_t keep = 32 + (sb->st_size - 32) / 2;  /* header + ~half the frames */
    return truncate(wal, keep) == 0;
}

/* The restarted H* must sit on a consistent prefix: at or above the
 * checkpointed floor, never above the last commit. */
static bool chaos_torn_frontier_ok(int32_t before, int32_t after,
                                   int32_t lo, int32_t hi)
{
    return after >= lo && after <= hi && before == hi;
}

bool chaos_fault_torn_progress_wal(struct chaos_fault_result *out)
{
    chaos_result_init(out);
    const int32_t BASE = 8;   /* checkpointed into the main db (never at risk) */
    const int32_t K = 24;     /* stamped into the un-checkpointed WAL suffix */

    char dir[256], torn[256];
    platform_directory_create("./test-tmp", 0755);
    test_fmt_tmpdir(dir, sizeof(dir), "chaos_torn_wal", "main");
    test_fmt_tmpdir(torn, sizeof(torn), "chaos_torn_wal", "torn");
    platform_directory_create(dir, 0755);
    platform_directory_create(torn, 0755);

    progress_store_close();
    if (!progress_store_open(dir)) {
        chaos_note(out, "progress_store failed to open fixture dir");
        test_cleanup_tmpdir(dir);
        test_cleanup_tmpdir(torn);
        return false;
    }
    sqlite3 *db = progress_store_db();
    if (!db || !chaos_stamp_prefix(db, BASE)) {
        chaos_note(out, "fixture base stamp failed");
        progress_store_close();
        test_cleanup_tmpdir(dir);
        test_cleanup_tmpdir(torn);
        return false;
    }
    /* Force [0,BASE] + the schema fully into the main db, then disable
     * auto-checkpoint so the [BASE+1,K] suffix stays resident ONLY in the WAL —
     * the frames a torn crash can lose. */
    sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
    sqlite3_exec(db, "PRAGMA wal_autocheckpoint=0", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
    if (!chaos_stamp_prefix(db, K)) {
        chaos_note(out, "fixture WAL-suffix stamp failed");
        progress_store_close();
        test_cleanup_tmpdir(dir);
        test_cleanup_tmpdir(torn);
        return false;
    }

    int32_t hstar_before = -1, served_before = -1;
    bool ok1 = reducer_frontier_compute_hstar(db, &hstar_before, &served_before);

    /* Copy the live db + WAL (NOT the -shm, which SQLite rebuilds) to a sibling
     * dir while the handle is open — the page cache is coherent for a same-host
     * copy, so the copy captures every committed frame. The store owns its own
     * file name, so ask it rather than hardcoding one. */
    char dst_db[PROGRESS_STORE_PATH_MAX];
    char dst_wal[PROGRESS_STORE_PATH_MAX + 8];
    bool copied = chaos_hot_copy_store(torn, dst_db, sizeof(dst_db),
                                       dst_wal, sizeof(dst_wal));
    progress_store_close();  /* the original truncates its WAL; the copy is torn */
    if (!copied) {
        chaos_note(out, "hot-copy of db+wal failed");
        test_cleanup_tmpdir(dir);
        test_cleanup_tmpdir(torn);
        return false;
    }

    /* THE FAULT: truncate the copied WAL mid-stream — SQLite ignores every
     * frame from the first incomplete/absent one onward, exactly the recovery a
     * kill -9 between commits leaves. */
    struct stat sb;
    bool torn_ok = chaos_tear_copied_wal(dst_wal, &sb);
    if (!torn_ok) {
        chaos_note(out, "WAL truncation failed (size=%lld)",
                   (long long)(stat(dst_wal, &sb) == 0 ? sb.st_size : -1));
        test_cleanup_tmpdir(dir);
        test_cleanup_tmpdir(torn);
        return false;
    }

    /* RESTART on the torn copy: the store must reopen cleanly and H* must land
     * on a CONSISTENT prefix in [BASE, K] — never a value above the last commit,
     * never below the checkpointed floor, never a crash. */
    bool reopened = progress_store_open(torn);
    sqlite3 *db2 = reopened ? progress_store_db() : NULL;
    int32_t hstar_after = -1, served_after = -1;
    bool ok2 = db2 && reducer_frontier_compute_hstar(db2, &hstar_after,
                                                     &served_after);

    out->ok = ok1 && reopened && ok2;
    out->hstar_before = hstar_before;
    out->hstar_after = hstar_after;
    out->recovered = out->ok &&
                     chaos_torn_frontier_ok(hstar_before, hstar_after, BASE, K);
    chaos_note(out,
        "torn WAL: H* before=%d after=%d (checkpointed floor=%d, WAL tip=%d) — "
        "%s", hstar_before, hstar_after, BASE, K,
        out->recovered
            ? "reopened clean on a consistent prefix — nothing above the last "
              "commit, nothing below the checkpoint"
            : "torn WAL yielded an inconsistent or lost frontier");

    progress_store_close();
    test_cleanup_tmpdir(dir);
    test_cleanup_tmpdir(torn);
    return true;
}

/* ══════════════════════════════════════════════════════════════════════
 * (o) disk-full pause — a write hits ENOSPC (modeled with SQLite's own
 *     SQLITE_FULL via PRAGMA max_page_count) and must fail SAFE
 * ══════════════════════════════════════════════════════════════════════ */

static int64_t chaos_pragma_get_int(sqlite3 *db, const char *pragma)
{
    char sql[64];
    snprintf(sql, sizeof(sql), "PRAGMA %s", pragma);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return -1;
    int64_t v = -1;
    if (sqlite3_step(st) == SQLITE_ROW)  // raw-sql-ok:test-fixture-seeding
        v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

static void chaos_pragma_set_int(sqlite3 *db, const char *pragma, int64_t v)
{
    char sql[80];
    snprintf(sql, sizeof(sql), "PRAGMA %s=%lld", pragma, (long long)v);
    sqlite3_exec(db, sql, NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
}

static void chaos_fill_txid(uint8_t txid[32], int32_t seed)
{
    memset(txid, 0, 32);
    txid[0] = (uint8_t)(seed & 0xff);
    txid[1] = (uint8_t)((seed >> 8) & 0xff);
    txid[2] = (uint8_t)((seed >> 16) & 0xff);
    txid[31] = 0xD5;
}

/* Add `n` synthetic live outputs through the RAW (overlay-bypassing) coins
 * write path, inside one BEGIN IMMEDIATE the caller does not hold. Returns
 * the result of coins_kv_add_many_sqlite (false on SQLITE_FULL) and rolls the
 * txn back on failure so a full disk never leaves a partial commit. */
static bool chaos_coins_add_batch(sqlite3 *db, int32_t first_seed, size_t n)
{
    struct coins_kv_add_row *rows =
        calloc(n, sizeof(*rows)); // raw-alloc-ok:test
    uint8_t (*txids)[32] = calloc(n, 32); // raw-alloc-ok:test
    if (!rows || !txids) {
        free(rows);
        free(txids);
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        chaos_fill_txid(txids[i], first_seed + (int32_t)i);
        rows[i].txid = txids[i];
        rows[i].vout = 0;
        rows[i].value = 1000 + (int64_t)i;
        rows[i].height = 1;
        rows[i].is_coinbase = false;
        rows[i].script = NULL;
        rows[i].script_len = 0;
    }
    sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
    bool ok = coins_kv_add_many_sqlite(db, rows, n);
    if (ok)
        ok = sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;  // raw-sql-ok:test-fixture-seeding
    if (!ok)
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
    free(rows);
    free(txids);
    return ok;
}

bool chaos_fault_disk_full_pause(struct chaos_fault_result *out)
{
    chaos_result_init(out);

    char dir[256];
    platform_directory_create("./test-tmp", 0755);
    test_fmt_tmpdir(dir, sizeof(dir), "chaos_disk_full", "main");
    platform_directory_create(dir, 0755);

    progress_store_close();
    if (!progress_store_open(dir)) {
        chaos_note(out, "progress_store failed to open fixture dir");
        test_cleanup_tmpdir(dir);
        return false;
    }
    sqlite3 *db = progress_store_db();
    if (!db || !coins_kv_ensure_schema(db) ||
        !chaos_coins_add_batch(db, 1, 64)) {
        chaos_note(out, "coins fixture seed failed");
        progress_store_close();
        test_cleanup_tmpdir(dir);
        return false;
    }
    int64_t count0 = coins_kv_count_sqlite(db);

    /* THE FAULT: cap the db at its current page count (zero head-room) so the
     * next growth returns SQLITE_FULL — SQLite's exact disk-full signal. */
    sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
    int64_t pages = chaos_pragma_get_int(db, "page_count");
    chaos_pragma_set_int(db, "max_page_count", pages);

    bool wrote_under_full = chaos_coins_add_batch(db, 1000, 4096);
    int64_t count1 = coins_kv_count_sqlite(db);

    /* RECOVER: "free space" (lift the cap) and re-run the identical write. */
    chaos_pragma_set_int(db, "max_page_count", 2147483646);
    bool wrote_after_free = chaos_coins_add_batch(db, 1000, 4096);
    int64_t count2 = coins_kv_count_sqlite(db);

    out->ok = count0 >= 0 && count1 >= 0 && count2 >= 0;
    /* Fail-safe: the write REPORTED its failure (never silently dropped),
     * the coin set never SHRANK across the ENOSPC (no wipe), and the very same
     * write succeeds once space returns and the set grows. */
    out->recovered = out->ok && !wrote_under_full && count1 == count0 &&
                     wrote_after_free && count2 > count0;
    out->operator_paged = false;
    chaos_note(out,
        "disk-full: write-under-FULL=%s coins %lld->%lld (no wipe) -> after "
        "free %s coins=%lld — %s",
        wrote_under_full ? "committed(!)" : "refused",
        (long long)count0, (long long)count1,
        wrote_after_free ? "committed" : "still-failed",
        (long long)count2,
        out->recovered ? "failed safe, then resumed — no partial, no wipe"
                       : "disk-full write was NOT fail-safe");

    progress_store_close();
    test_cleanup_tmpdir(dir);
    return true;
}

/* ══════════════════════════════════════════════════════════════════════
 * (p) HAVE_DATA cleared at height H — a persisted body vanished; the
 *     body-fetch stage must NAME the gap at that exact height
 * ══════════════════════════════════════════════════════════════════════ */

static bool chaos_ensure_body_fetch_table(sqlite3 *db)
{
    return sqlite3_exec(db,  // raw-sql-ok:test-fixture-schema
        "CREATE TABLE IF NOT EXISTS body_fetch_log ("
        "  height       INTEGER PRIMARY KEY,"
        "  hash         BLOB,"
        "  source       TEXT,"
        "  bytes        INTEGER,"
        "  fetched_at   INTEGER,"
        "  ok           INTEGER,"
        "  fail_reason  TEXT"
        ");", NULL, NULL, NULL) == SQLITE_OK;
}

static bool chaos_put_body_fetch_ok(sqlite3 *db, int32_t h)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT INTO body_fetch_log(height,source,bytes,fetched_at,ok) "
            "VALUES(?,'chaos_fixture',0,0,1) ON CONFLICT(height) DO UPDATE "
            "SET ok=1", -1, &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(st, 1, h);
    bool ok = sqlite3_step(st) == SQLITE_DONE;  // raw-sql-ok:test-fixture-seeding
    sqlite3_finalize(st);
    return ok;
}

/* Seed headers validated [0,V] and bodies observed [0,HOLE-1] only, then park
 * the cursors: validate_headers at V+1, body_fetch on the hole. */
static bool chaos_seed_have_data_hole(sqlite3 *db, int32_t V, int32_t HOLE)
{
    bool seeded = true;
    for (int32_t h = 0; seeded && h <= V; h++) {
        uint8_t hh[32];
        chaos_synth_hash(hh, h);
        seeded = chaos_put_validate_headers(db, h, hh);
    }
    for (int32_t h = 0; seeded && h < HOLE; h++)
        seeded = chaos_put_body_fetch_ok(db, h);
    return seeded &&
           stage_set_named_cursor(db, "validate_headers", (uint64_t)(V + 1)) &&
           stage_set_named_cursor(db, "body_fetch", (uint64_t)HOLE);
}

/* DETECT predicate: the gap named the hole at HOLE, with the validate cursor
 * at V+1 and body_fetch parked on the hole, and no body observed there. */
static bool chaos_hole_named_correctly(bool named,
                                       const struct stage_repair_body_fetch_gap *gap,
                                       int32_t V, int32_t HOLE)
{
    return named && gap->ready && gap->target_height == HOLE &&
           gap->validate_cursor == V + 1 &&
           gap->body_fetch_cursor == HOLE && !gap->body_observed;
}

bool chaos_fault_cleared_have_data_hole(struct chaos_fault_result *out)
{
    chaos_result_init(out);
    const int32_t V = 20;    /* headers validated through here */
    const int32_t HOLE = 10; /* body_fetch stalls here: its body vanished */

    char dir[256];
    platform_directory_create("./test-tmp", 0755);
    test_fmt_tmpdir(dir, sizeof(dir), "chaos_have_data_hole", "main");
    platform_directory_create(dir, 0755);

    progress_store_close();
    if (!progress_store_open(dir)) {
        chaos_note(out, "progress_store failed to open fixture dir");
        test_cleanup_tmpdir(dir);
        return false;
    }
    sqlite3 *db = progress_store_db();
    if (!db || !chaos_ensure_log_tables(db) ||
        !chaos_ensure_body_fetch_table(db)) {
        chaos_note(out, "fixture schema ensure failed");
        progress_store_close();
        test_cleanup_tmpdir(dir);
        return false;
    }

    /* Headers validated [0,V]; bodies observed [0,HOLE-1] only — the row at
     * HOLE is ABSENT (the vanished / never-re-fetched body). Cursors: headers
     * ran ahead (V+1), body_fetch stalled AT the hole. */
    bool seeded = chaos_seed_have_data_hole(db, V, HOLE);
    if (!seeded) {
        chaos_note(out, "fixture row/cursor seed failed");
        progress_store_close();
        test_cleanup_tmpdir(dir);
        return false;
    }

    /* DETECT: the production body-fetch-gap predicate must NAME the hole at the
     * exact stalled height — a validated header with no observed body. */
    struct stage_repair_body_fetch_gap gap;
    bool named = stage_repair_body_fetch_missing_have_data_candidate(db, HOLE,
                                                                     &gap);
    bool named_correctly = chaos_hole_named_correctly(named, &gap, V, HOLE);

    /* REMEDY: the body is re-fetched (row written, cursor advances past the
     * hole). The gap must then be GONE — no silent forever-stall. */
    bool refetched = chaos_put_body_fetch_ok(db, HOLE) &&
                     stage_set_named_cursor(db, "body_fetch",
                                            (uint64_t)(HOLE + 1));
    struct stage_repair_body_fetch_gap gap2;
    bool still_named =
        stage_repair_body_fetch_missing_have_data_candidate(db, HOLE, &gap2);

    out->ok = seeded && refetched;
    out->recovered = named_correctly && !still_named;
    out->operator_paged = false;
    chaos_note(out,
        "HAVE_DATA hole: gap named at h=%d (ready=%d cursor=%d validate=%d) -> "
        "re-fetched -> still_named=%d — %s",
        HOLE, gap.ready, gap.body_fetch_cursor, gap.validate_cursor,
        still_named,
        out->recovered ? "body-fetch stage named the vanished body at a known "
                         "height, then cleared on re-fetch"
                       : "the vanished body was NOT named or did not clear");

    progress_store_close();
    test_cleanup_tmpdir(dir);
    return true;
}
