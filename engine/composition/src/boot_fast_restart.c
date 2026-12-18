/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "config/boot_fast_restart.h"
#include <errno.h>

#include "config/boot_shutdown_marker.h"
#include "models/database.h"
#include "util/thread_registry.h"
#include "util/storage_pacing.h"
#include "util/safe_alloc.h"
#include "event/event.h"
#include "platform/time_compat.h"
#include "validation/main_state.h"
#include "validation/chainstate.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "core/uint256.h"
#include "jobs/node_pace.h"
#include "jobs/reducer_frontier.h"
#include "jobs/tip_finalize_stage.h"
#include "storage/event_log.h"
#include "storage/event_log_singleton.h"
#include "storage/progress_store.h"
#include "services/block_index_loader.h"
#include "services/chain_restore_repair.h"
#include "services/chain_restore_boot_snapshot.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void boot_fast_restart_evaluate(const struct shutdown_clean_binding *binding,
                                const struct boot_fast_restart_facts *cur,
                                struct boot_fast_restart_verdict *out)
{
    if (!out)
        return;
    out->fast_restart = false;

    if (!binding || !binding->fr_valid) {
        snprintf(out->reason, sizeof(out->reason),
                 "no_fast_restart_binding");
        return;
    }
    if (!cur) {
        snprintf(out->reason, sizeof(out->reason), "no_current_facts");
        return;
    }

    /* node.db byte-consistency (P1). If quick_check actually ran this boot, the
     * DB was NOT proven byte-identical to shutdown — refuse to trust the rest. */
    if (!cur->node_db_clean) {
        snprintf(out->reason, sizeof(out->reason), "node_db_not_clean");
        return;
    }
    if (cur->block_index_count != binding->fr_block_index_count) {
        snprintf(out->reason, sizeof(out->reason),
                 "block_index_count %lld!=%lld",
                 (long long)cur->block_index_count,
                 (long long)binding->fr_block_index_count);
        return;
    }
    if (!cur->tip_hash_found) {
        snprintf(out->reason, sizeof(out->reason), "tip_hash_absent");
        return;
    }
    if (cur->tip_height != binding->fr_tip_height) {
        snprintf(out->reason, sizeof(out->reason),
                 "tip_height %lld!=%lld",
                 (long long)cur->tip_height,
                 (long long)binding->fr_tip_height);
        return;
    }
    if (!cur->coins_best_found) {
        snprintf(out->reason, sizeof(out->reason), "coins_best_absent");
        return;
    }
    if (cur->coins_best_height != binding->fr_coins_best_height) {
        snprintf(out->reason, sizeof(out->reason),
                 "coins_best_height %lld!=%lld",
                 (long long)cur->coins_best_height,
                 (long long)binding->fr_coins_best_height);
        return;
    }
    if (memcmp(cur->coins_best_hash, binding->fr_coins_best_hash, 32) != 0) {
        snprintf(out->reason, sizeof(out->reason), "coins_best_hash_mismatch");
        return;
    }

    out->fast_restart = true;
    snprintf(out->reason, sizeof(out->reason), "all-bindings-verified");
}

bool boot_fast_restart_try(struct main_state *ms,
                           struct block_index **out_tip)
{
    if (out_tip)
        *out_tip = NULL;
    if (!ms)
        return false;

    struct shutdown_clean_binding fr_b;
    if (!boot_shutdown_marker_peek_fast_restart_binding(&fr_b))
        return false;

    struct boot_fast_restart_facts facts;
    memset(&facts, 0, sizeof(facts));
    facts.node_db_clean = boot_shutdown_marker_quick_check_was_skipped();
    facts.block_index_count = (int64_t)ms->map_block_index.size;

    struct uint256 tip_hash_u;
    memcpy(tip_hash_u.data, fr_b.fr_tip_hash, 32);
    struct block_index *fr_tip = block_map_find(&ms->map_block_index,
                                                &tip_hash_u);
    if (fr_tip) {
        facts.tip_hash_found = true;
        facts.tip_height = fr_tip->nHeight;
    }

    int32_t cb_h = -1;
    bool cb_found = false;
    if (reducer_frontier_derive_coins_best_now(&cb_h, facts.coins_best_hash,
                                               &cb_found)) {
        facts.coins_best_found = cb_found;
        facts.coins_best_height = cb_h;
    }

    struct boot_fast_restart_verdict v;
    boot_fast_restart_evaluate(&fr_b, &facts, &v);
    chain_restore_record_fast_restart(v.fast_restart, facts.tip_height,
                                      v.reason);

    if (!v.fast_restart || !fr_tip) {
        printf("[boot] fast_restart NOT taken (%s) — full boot path\n",
               v.reason);
        return false;
    }

    chain_restore_set_trust_index_fastpath(true);
    int pop = chain_restore_rebuild_active_chain(ms, fr_tip, NULL);
    const struct chain_params *cp = chain_params_get();
    if (cp)
        chain_restore_note_fast_restart_publish(
            ms, fr_tip, &tip_hash_u, &cp->consensus.hashGenesisBlock, pop);
    printf("[boot] fast_restart TAKEN (%s): installed tip h=%d in-memory "
           "(active_chain populated=%d); skipping disk chain-restore + "
           "finalize rebuild\n", v.reason, fr_tip->nHeight, pop);
    event_emitf(EV_BOOT_ACTIVATE, 0, "fast_restart=1 tip=%d populated=%d",
                fr_tip->nHeight, pop);
    if (out_tip)
        *out_tip = fr_tip;
    return true;
}

bool boot_fast_restart_tip_matches_container(
    const struct block_index *container_tip,
    const struct block_index *durable_tip)
{
    if (!container_tip || !durable_tip)
        return false;
    if (container_tip == durable_tip)
        return true;
    bool container_ahead = container_tip->nHeight > durable_tip->nHeight;
    const struct block_index *hi = container_ahead ? container_tip : durable_tip;
    const struct block_index *lo = container_ahead ? durable_tip : container_tip;
    int gap = hi->nHeight - lo->nHeight;
    if (gap <= 0 || gap > BOOT_FR_CONTAINER_GAP_MAX ||
        lo->nHeight < BOOT_FR_CONTAINER_GAP_MAX)
        return false;
    const struct block_index *p = hi;
    for (int i = 0; i < gap; i++) {
        if (!p->pprev || p->pprev->nHeight != p->nHeight - 1)
            return false;
        p = p->pprev;
    }
    return p == lo;
}

/* The refusal reason when the container tip and the durable tip cannot both
 * name one chain position, else NULL. */
static const char *boot_fr_tip_refusal(const struct boot_fr_capture_inputs *in)
{
    const struct block_index *ctip = in->container_tip;
    if (!ctip || !ctip->phashBlock || ctip->nHeight < 0)
        return "no_container_tip";
    if (!in->durable_found || in->durable_height <= 0)
        return "no_durable_tip";
    const struct block_index *dtip = in->durable_block;
    if (!dtip || dtip->nHeight != in->durable_height ||
        !boot_fast_restart_tip_matches_container(ctip, dtip))
        return "container_tip_lags_durable_tip";
    return NULL;
}

/* Decide whether shutdown may record a fast-restart binding and fill `fr`.
 * Returns NULL when a binding was filled, else the reason none may be
 * recorded. The binding names the DURABLE tip (what progress.kv and the coins
 * frontier hold); the container tip only has to be that block or lie within
 * BOOT_FR_CONTAINER_GAP_MAX blocks of it on one pprev chain. Every other
 * disagreement refuses. */
const char *boot_fast_restart_decide_facts(
    const struct boot_fr_capture_inputs *in,
    struct fast_restart_shutdown_facts *fr)
{
    const char *why = boot_fr_tip_refusal(in);
    if (why)
        return why;
    bool exact = in->container_tip == in->durable_block;
    bool cb_present = in->coins_derived && in->coins_found;
    bool cb_durable = cb_present && in->coins_height == in->durable_height &&
                      memcmp(in->coins_hash, in->durable_hash, 32) == 0;
    /* Off the exact tip, only a coins frontier AT the durable tip proves
     * that the block above it never reached the stores. */
    if (!exact && !cb_durable)
        return "coins_best_not_durable_tip";
    fr->valid = true;
    fr->tip_height = in->durable_height;
    memcpy(fr->tip_hash, in->durable_hash, 32);
    /* Prefer the durable coins-best frontier; on a healthy at-tip node it
     * equals the tip, so fall back to the tip when the derive is unavailable
     * at teardown (a boot-side mismatch just declines). */
    fr->coins_best_height = cb_present ? in->coins_height : in->durable_height;
    memcpy(fr->coins_best_hash, cb_present ? in->coins_hash : in->durable_hash,
           32);
    fr->block_index_count = in->block_index_count;
    return NULL;
}

/* Gather the live inputs for boot_fast_restart_decide_facts. Raw container
 * tip (active_chain_cached_tip): the tip authority may already be stopped at
 * teardown. */
static const char *boot_fast_restart_fill_facts(
    struct main_state *ms, struct fast_restart_shutdown_facts *fr)
{
    struct boot_fr_capture_inputs in;
    memset(&in, 0, sizeof(in));
    in.container_tip = active_chain_cached_tip(&ms->chain_active);
    in.durable_found = tip_finalize_stage_resolve_durable_tip(
        progress_store_db(), &in.durable_height, in.durable_hash);
    if (in.durable_found) {
        struct uint256 dkey;
        memcpy(dkey.data, in.durable_hash, 32);
        in.durable_block = block_map_find(&ms->map_block_index, &dkey);
    }
    in.coins_derived = reducer_frontier_derive_coins_best_now(
        &in.coins_height, in.coins_hash, &in.coins_found);
    in.block_index_count = (int64_t)ms->map_block_index.size;
    const char *why = boot_fast_restart_decide_facts(&in, fr);
    if (why && in.container_tip && in.durable_found)
        printf("[shutdown] container tip h=%d, durable tip h=%d (%s)\n",
               in.container_tip->nHeight, in.durable_height,
               in.durable_block ? "durable block in index"
                                : "durable block absent");
    else if (!why && in.container_tip != in.durable_block)
        printf("[shutdown] container tip h=%d is within %d blocks of durable "
               "tip h=%d on one chain; binding the durable tip\n",
               in.container_tip->nHeight, BOOT_FR_CONTAINER_GAP_MAX,
               in.durable_height);
    return why;
}

void boot_fast_restart_capture_shutdown_facts(struct main_state *ms)
{
    struct fast_restart_shutdown_facts fr;
    memset(&fr, 0, sizeof(fr));
    const char *why = ms ? boot_fast_restart_fill_facts(ms, &fr) : "no_state";
    if (!why)
        printf("[shutdown] fast-restart binding: tip_h=%lld coins_best_h=%lld"
               " block_index=%zu\n", (long long)fr.tip_height,
               (long long)fr.coins_best_height, ms->map_block_index.size);
    else
        printf("[shutdown] fast-restart binding NOT recorded (%s) — next boot "
               "takes the full path\n", why);
    boot_shutdown_marker_set_fast_restart_facts(fr.valid ? &fr : NULL);
}

void boot_fast_restart_arm_quick_check_skip_probe(void)
{
    /* Let node_db_open skip PRAGMA quick_check when the previous shutdown wrote
     * a matching content binding (consumed from the cache detect_unclean
     * populated). Must run BEFORE node.db opens. */
    node_db_set_quick_check_skip_probe(boot_shutdown_marker_quick_check_probe);
    /* Same single-use verified-clean binding, for consensus.db (the 1.6 GB
     * store whose full quick_check dominated warm boots). */
    progress_store_set_quick_check_skip_probe(
        boot_shutdown_marker_consensus_quick_check_probe);
}

int64_t boot_bg_quick_check_pace_gap_ms(enum platform_storage_class klass)
{
    struct storage_pacing p = storage_pacing_for_class(klass);
    return p.serialize_maintenance ? p.maintenance_gap_ms : 0;
}

void boot_bg_quick_check_pace_init(struct boot_bg_quick_check_pace *pace,
                                   enum platform_storage_class klass)
{
    if (!pace)
        return;
    memset(pace, 0, sizeof(*pace));
    if (boot_bg_quick_check_pace_gap_ms(klass) <= 0)
        return; /* this class does not serialise maintenance: unpaced scan */

    /* Take the gap from the RUNNING policy, not from the class table: the
     * sleep the token performs reads the override-applied number, so the
     * slice has to be derived from that same number or ZCL_MAINTENANCE_GAP_MS
     * would move the idle without moving the work. A gap overridden to 0 is
     * an operator saying "do not pace", and leaves the scan unpaced. */
    pace->gap_ms = storage_pacing()->maintenance_gap_ms;
    /* Two gaps of work per gap of idle: the scan keeps the head for twice as
     * long as it gives it away, so a paced scan costs at most 1.5x the
     * unpaced one in wall time and the reducer never waits a whole scan. */
    pace->slice_ms = 2 * pace->gap_ms;
}

/* Give the spindle back. Safe on a pace that holds nothing, so every exit
 * path can call it. */
static void boot_bg_quick_check_pace_release(
    struct boot_bg_quick_check_pace *pace)
{
    if (!pace || !pace->token_held)
        return;
    pace->token_held = false;
    storage_pacing_maintenance_end();
}

/* One operator line per finished slice, throttled to this interval.
 * Unthrottled it would be two lines a second for the whole scan (a 250 ms
 * class gap makes a 500 ms slice), which on the multi-hour scan this pacing
 * exists for is tens of thousands of lines. Throttled, a scan that is
 * working still says so often enough to tell from one that has stopped. */
#define BG_QUICK_CHECK_SLICE_LOG_MS 5000

/* Narrate one finished slice. Called from the progress callback, so it does
 * nothing that can block on the device the scan is reading. */
static void boot_bg_quick_check_pace_note_slice(
    struct boot_bg_quick_check_pace *pace)
{
    if (!pace)
        return;
    pace->slices++;
    int64_t now = platform_time_monotonic_ms();
    if (now < pace->next_log_ms)
        return;
    pace->next_log_ms = now + BG_QUICK_CHECK_SLICE_LOG_MS;
    printf("[boot] bg_quick_check scanning target=%s slices=%llu calls=%llu "
           "gap_ms=%lld\n",
           pace->label ? pace->label : "(unnamed)",
           (unsigned long long)pace->slices,
           (unsigned long long)pace->calls, (long long)pace->gap_ms);
    fflush(stdout);
}

/* Longest one progress callback may sleep. A callback is the only place the
 * scan can observe a shutdown request, so no wait inside it may outlast the
 * shutdown budget — 50 ms holds whatever an operator does to
 * ZCL_MAINTENANCE_GAP_MS (which accepts up to 60 s). */
#define BG_QUICK_CHECK_MAX_CALLBACK_WAIT_MS 50

/* Host-requested pace (node_pace). PAUSE is a thermal emergency: the scan
 * holds nothing and waits in short steps until the pace leaves PAUSE. GENTLE
 * paces the scan like rotational storage. Neither shortens, skips or samples
 * the check; it still runs to completion once the phone has cooled. */
#define BG_QUICK_CHECK_THERMAL_STEP_MS 200
#define BG_QUICK_CHECK_THERMAL_NAP_STEP_MS 50

/* Wait out a PAUSE. Returns true when shutdown was requested meanwhile
 * (the caller then ends the scan as INCOMPLETE). `waited_ms` accumulates the
 * time spent paused. `pace` may be NULL; any token it holds is given back
 * first so a paused scan never blocks a maintenance writer. */
static bool boot_bg_quick_check_thermal_hold(
    struct boot_bg_quick_check_pace *pace, int64_t *waited_ms)
{
    node_pace_poll();
    if (node_pace_get() != NODE_PACE_PAUSE)
        return false;
    boot_bg_quick_check_pace_release(pace);
    int64_t t0 = platform_time_monotonic_ms();
    bool stop = thread_registry_shutdown_requested();
    while (!stop && node_pace_get() == NODE_PACE_PAUSE) {
        platform_sleep_ms(BG_QUICK_CHECK_THERMAL_STEP_MS);
        node_pace_poll();
        stop = thread_registry_shutdown_requested();
    }
    *waited_ms += platform_time_monotonic_ms() - t0;
    if (pace)
        pace->thermal_slice_started_ms = 0;
    return stop;
}

/* GENTLE on storage that is not rotational: after each slice of work, idle for
 * the rotational class's gap in bounded steps. Returns true on shutdown. */
#ifdef ZCL_TESTING
static bool g_audit_test_stop_on_nap;
void boot_event_log_audit_stop_on_nap_for_test(bool enabled)
{ g_audit_test_stop_on_nap = enabled; }
#endif

static bool boot_bg_quick_check_thermal_gentle(
    struct boot_bg_quick_check_pace *pace)
{
    int64_t gap = boot_bg_quick_check_pace_gap_ms(
        PLATFORM_STORAGE_CLASS_ROTATIONAL);
    int64_t now = platform_time_monotonic_ms();
    if (gap <= 0 || pace->thermal_slice_started_ms == 0) {
        pace->thermal_slice_started_ms = now;
        return false;
    }
    if (now - pace->thermal_slice_started_ms < 2 * gap)
        return false;
    pace->thermal_naps++;
#ifdef ZCL_TESTING
    if (g_audit_test_stop_on_nap) thread_registry_request_shutdown();
#endif
    for (int64_t idle = 0; idle < gap; idle += BG_QUICK_CHECK_THERMAL_NAP_STEP_MS) {
        if (thread_registry_shutdown_requested())
            return true;
        platform_sleep_ms(BG_QUICK_CHECK_THERMAL_NAP_STEP_MS);
        node_pace_poll();
        if (node_pace_get() != NODE_PACE_GENTLE)
            break;
    }
    pace->thermal_slice_started_ms = platform_time_monotonic_ms();
    return false;
}

/* True when the scan must stop (shutdown during the wait). */
static bool boot_bg_quick_check_thermal(struct boot_bg_quick_check_pace *pace)
{
    if (boot_bg_quick_check_thermal_hold(pace, &pace->thermal_wait_ms)) {
        pace->thermal = true;
        return true;
    }
    if (pace->thermal_wait_ms > 0)
        pace->thermal = true;
    if (node_pace_get() != NODE_PACE_GENTLE)
        return false;
    pace->thermal = true;
    /* Rotational storage is already sliced by the maintenance token. */
    return pace->gap_ms <= 0 && boot_bg_quick_check_thermal_gentle(pace);
}

/* SQLite's progress callback, every 100 VM ops. Three jobs, in this order:
 *
 *   1. cancellation. Tested FIRST and before any wait, so a shutdown request
 *      still interrupts the VM promptly — the property
 *      boot_fast_restart_bg_quick_check_cancel_for_test() pins.
 *   2. on solid state / unknown storage (gap_ms == 0) nothing else happens.
 *      The scan runs exactly as it did before pacing existed.
 *   3. on rotational storage the scan runs in slices, each one token
 *      acquisition long. The token is taken with the NON-BLOCKING form: the
 *      idle gap is waited out before the token is taken rather than while it
 *      is held, and a token another writer already owns is not queued for.
 *      So the scan's hold is exactly one slice (slice_ms, plus the up-to-100
 *      VM ops until the next callback notices the boundary), the token is
 *      free for at least gap_ms between slices, and a maintenance writer
 *      blocked in storage_pacing_maintenance_begin() takes the lock the
 *      moment a slice ends — the scan cannot barge back in, because it only
 *      tries again after its own gap has elapsed and only with a trylock.
 *      That matters because engine/services/src/storage_housekeeping.c has
 *      projection compaction, WAL truncation and log rotation waiting on
 *      this token, under a 600 s stall contract.
 */
static int boot_bg_quick_check_progress(void *arg)
{
    struct boot_bg_quick_check_pace *pace =
        (struct boot_bg_quick_check_pace *)arg;
    if (pace)
        pace->calls++;

    if (thread_registry_shutdown_requested()) {
        boot_bg_quick_check_pace_release(pace);
        return 1;  /* SQLite abort code: stop the VM now */
    }
    if (pace && boot_bg_quick_check_thermal(pace)) {
        boot_bg_quick_check_pace_release(pace);
        return 1;  /* shutdown while paused: INCOMPLETE, never FAILED */
    }
    if (!pace || pace->gap_ms <= 0)
        return 0;  /* SQLite continue code: unpaced, keep stepping */

    if (pace->token_held) {
        if (platform_time_monotonic_ms() - pace->slice_started_ms >=
            pace->slice_ms) {
            boot_bg_quick_check_pace_release(pace);
            boot_bg_quick_check_pace_note_slice(pace);
        }
        return 0;  /* SQLite continue code: still inside the slice */
    }

    /* False means the gap is not finished or another writer has the head;
     * either way this callback holds nothing and the next one asks again. */
    if (storage_pacing_maintenance_try_begin(
            BG_QUICK_CHECK_MAX_CALLBACK_WAIT_MS)) {
        pace->token_held = true;
        pace->slice_started_ms = platform_time_monotonic_ms();
    }
    return 0;  /* SQLite continue code: trickling through the gap */
}

/* quick_check names a damaged b-tree only by its root page number ("Tree
 * 25436 page 1919745: ..."). Operators had to open the database by hand to
 * learn which table or index that is; the read-only handle is already open,
 * so look each root up in sqlite_schema and say it in the alert. */
#define BG_QC_MAX_TREES 8
#define BG_QC_NAMES_CAP 256

/* Collect up to BG_QC_MAX_TREES distinct "Tree <N> page" roots from the
 * (possibly multi-line) result text. Returns the count. */
static bool boot_bg_quick_check_root(const char *p, sqlite3_int64 *root)
{
    if (*p < '0' || *p > '9') return false;
    char *end = NULL;
    errno = 0;
    long long value = strtoll(p, &end, 10);
    if (errno == ERANGE || !end || end == p || value <= 0) return false;
    if (strncmp(end, " page", 5) != 0) return false;
    *root = value;
    return true;
}

static int boot_bg_quick_check_parse_roots(const char *txt,
                                           sqlite3_int64 *roots)
{
    int n = 0;
    const char *p = txt;
    while (p && n < BG_QC_MAX_TREES && (p = strstr(p, "Tree ")) != NULL) {
        p += 5;
        sqlite3_int64 v = 0;
        if (!boot_bg_quick_check_root(p, &v)) continue;
        bool seen = false;
        for (int i = 0; i < n; i++)
            seen = seen || roots[i] == v;
        if (!seen)
            roots[n++] = v;
    }
    return n;
}

#ifdef ZCL_TESTING
int boot_bg_quick_check_roots_for_test(const char *text, sqlite3_int64 *roots);
int boot_bg_quick_check_roots_for_test(const char *text, sqlite3_int64 *roots)
{
    return boot_bg_quick_check_parse_roots(text, roots);
}
#endif

static void boot_bg_quick_check_append(char *dst, size_t cap, const char *s)
{
    size_t len = strlen(dst);
    if (len + 1 >= cap)
        return;
    snprintf(dst + len, cap - len, "%s%s", len ? "," : "", s);
}

/* One root: print its alert line and append to the event lists. A lookup
 * failure is printed and changes nothing else; the verdict is already FAILED. */
static void boot_bg_quick_check_name_root(sqlite3 *db, sqlite3_int64 root,
                                          char *trees, char *tables)
{
    sqlite3_stmt *q = NULL;
    int rc = sqlite3_prepare_v2(
        db, "SELECT type, name, tbl_name FROM sqlite_schema "
            "WHERE rootpage = ?", -1, &q, NULL);
    if (rc == SQLITE_OK && q)
        rc = sqlite3_bind_int64(q, 1, root);
    int step_rc = rc == SQLITE_OK
        ? sqlite3_step(q)  // raw-sql-ok:read-only-introspection
        : rc;
    char item[160];
    if (step_rc == SQLITE_ROW) {
        const char *type = (const char *)sqlite3_column_text(q, 0);
        const char *name = (const char *)sqlite3_column_text(q, 1);
        const char *tbl = (const char *)sqlite3_column_text(q, 2);
        fprintf(stderr,  // obs-ok:operator-surface-is-the-alert
                "[ALERT] bg_quick_check: tree %lld is %s %s on table %s\n",
                (long long)root, type ? type : "?", name ? name : "?",
                tbl ? tbl : "?");
        snprintf(item, sizeof(item), "%lld:%s", (long long)root,
                 name ? name : "?");
        boot_bg_quick_check_append(trees, BG_QC_NAMES_CAP, item);
        boot_bg_quick_check_append(tables, BG_QC_NAMES_CAP, tbl ? tbl : "?");
    } else if (step_rc == SQLITE_DONE) {
        fprintf(stderr,  // obs-ok:operator-surface-is-the-alert
                "[ALERT] bg_quick_check: tree %lld is not in sqlite_schema "
                "(freelist or orphan page)\n", (long long)root);
    } else {
        fprintf(stderr,  // obs-ok:operator-surface-is-the-alert
                "[ALERT] bg_quick_check: tree %lld: lookup failed (%s)\n",
                (long long)root, sqlite3_errstr(step_rc));
    }
    if (q)
        sqlite3_finalize(q);
}

/* Name every damaged tree in `txt`. Runs only on a failed row, after the scan
 * uninstalled its progress hook and gave the pacing token back, so the
 * lookups cannot disturb pacing state. Read-only, bounded. */
static void boot_bg_quick_check_name_trees(sqlite3 *db, const char *txt,
                                           char *trees, char *tables)
{
    sqlite3_int64 roots[BG_QC_MAX_TREES] = {0};
    int n = db && txt ? boot_bg_quick_check_parse_roots(txt, roots) : 0;
    for (int i = 0; i < n; i++)
        boot_bg_quick_check_name_root(db, roots[i], trees, tables);
}

/* Read one quick_check result row. True only for the literal "ok"; anything
 * else is raised LOUDLY via EV_DB_ERROR + EV_OPERATOR_NEEDED (the latter
 * latches DEGRADED in the health surface until an operator acts). */
static bool boot_bg_quick_check_row_ok(
    sqlite3_stmt *st, const struct boot_bg_quick_check_target *t)
{
    const unsigned char *txt = sqlite3_column_text(st, 0);
    if (txt && strcmp((const char *)txt, "ok") == 0)
        return true;

    const char *label = (t && t->label[0]) ? t->label : "node.db";
    const char *kind = (t && t->kind[0]) ? t->kind : "deferred recheck";
    fprintf(stderr,  // obs-ok:operator-surface-is-the-alert
            "[ALERT] bg_quick_check: %s integrity FAILED after a "
            "%s: %s\n",
            label, kind, txt ? (const char *)txt : "(no detail)");
    char trees[BG_QC_NAMES_CAP] = "";
    char tables[BG_QC_NAMES_CAP] = "";
    boot_bg_quick_check_name_trees(sqlite3_db_handle(st),
                                   (const char *)txt, trees, tables);
    char trees_f[BG_QC_NAMES_CAP + 16] = "";
    char tables_f[BG_QC_NAMES_CAP + 16] = "";
    if (trees[0])
        snprintf(trees_f, sizeof(trees_f), " trees=%s", trees);
    if (tables[0])
        snprintf(tables_f, sizeof(tables_f), " tables=%s", tables);
    event_emitf(EV_DB_ERROR, 0,
                "bg_quick_check failed target=%s result=%s%s",
                label, txt ? (const char *)txt : "unknown", trees_f);
    event_emitf(EV_OPERATOR_NEEDED, 0,
                "condition=bg_quick_check_failed detail=%s_integrity%s",
                label, tables_f);
    return false;
}

/* One quick_check over an already-open read-only handle, under the paced
 * progress hook. An intentionally cancelled background recheck is not an
 * integrity failure. */
static enum boot_bg_quick_check_outcome boot_bg_quick_check_scan(
    sqlite3 *db, struct boot_bg_quick_check_pace *pace,
    const struct boot_bg_quick_check_target *t)
{
    sqlite3_progress_handler(db, 100, boot_bg_quick_check_progress, pace);
    sqlite3_stmt *st = NULL;
    enum boot_bg_quick_check_outcome outcome = BOOT_BG_QUICK_CHECK_INCOMPLETE;
    int prepare_rc = sqlite3_prepare_v2(
        db, "PRAGMA quick_check(1)", -1, &st, NULL);
    int step_rc = prepare_rc == SQLITE_OK && st
        ? sqlite3_step(st)  // raw-sql-ok:read-only-introspection
        : prepare_rc;

    /* Order matters. Uninstall the hook FIRST: `pace` lives on the caller's
     * stack, and a callback fired from finalize would take the token with
     * nothing left to give it back. Then give the token back, before finalize
     * and close — both still touch the disk and the housekeeping writers are
     * waiting on it. */
    sqlite3_progress_handler(db, 0, NULL, NULL);
    boot_bg_quick_check_pace_release(pace);

    if (step_rc == SQLITE_ROW) {
        outcome = boot_bg_quick_check_row_ok(st, t)
            ? BOOT_BG_QUICK_CHECK_OK : BOOT_BG_QUICK_CHECK_FAILED;
    } else if (step_rc == SQLITE_INTERRUPT &&
               thread_registry_shutdown_requested()) {
        printf("[shutdown] bg_quick_check cancelled cooperatively\n");
    } else {
        event_emitf(EV_DB_ERROR, 0,
                    "bg_quick_check step failed rc=%d: %s",
                    step_rc, sqlite3_errmsg(db));
    }
    if (st)
        sqlite3_finalize(st);
    return outcome;
}

/* The exact word boot_bg_quick_check_entry()'s completion line prints for
 * each outcome. FAILED is the only one that is an integrity finding — the
 * same "not ok" row that already raised EV_DB_ERROR + EV_OPERATOR_NEEDED in
 * boot_bg_quick_check_row_ok(); OK and INCOMPLETE both mean no finding, but
 * an operator reading the log needs to tell "verified clean" from "never
 * got an answer" apart. */
static const char *boot_bg_quick_check_outcome_str(
    enum boot_bg_quick_check_outcome outcome)
{
    switch (outcome) {
    case BOOT_BG_QUICK_CHECK_OK:         return "ok";
    case BOOT_BG_QUICK_CHECK_FAILED:     return "FAILED";
    case BOOT_BG_QUICK_CHECK_INCOMPLETE: return "did not complete";
    }
    return "did not complete";
}

/* Hand the verdict back to whoever asked for the scan. ONLY a scan that
 * reached a row reports: an interrupted or never-answered scan must leave the
 * store's own "still unverified" state exactly as it found it. */
static void boot_bg_quick_check_report(
    const struct boot_bg_quick_check_target *t,
    enum boot_bg_quick_check_outcome outcome)
{
    if (!t || !t->on_result)
        return;
    if (outcome == BOOT_BG_QUICK_CHECK_OK)
        t->on_result(true, t->ctx);
    else if (outcome == BOOT_BG_QUICK_CHECK_FAILED)
        t->on_result(false, t->ctx);
}

/* Runs one quick_check on a fresh read-only connection (no contention with the
 * live write handle), paced for the datadir's storage class. */
static void *boot_bg_quick_check_entry(void *arg)
{
    struct boot_bg_quick_check_target *t =
        (struct boot_bg_quick_check_target *)arg;
    if (!t)
        return NULL;

    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(t->path, &db,
                             SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, NULL);
    if (rc != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        /* Could not even open read-only — surface it, but do not escalate to
         * OPERATOR_NEEDED (the live write handle owns the authoritative view)
         * and do NOT report a verdict: an unopenable file is not a finding. */
        event_emitf(EV_DB_ERROR, 0,
                    "bg_quick_check open failed rc=%d path=%s", rc, t->path);
        free(t);
        return NULL;
    }

    sqlite3_busy_timeout(db, 5000);

    /* Read the class ONCE: it is resolved at boot and never changes, and the
     * hook runs every 100 VM ops. */
    struct boot_bg_quick_check_pace pace;
    boot_bg_quick_check_pace_init(&pace, storage_pacing_class());
    pace.label = t->label;

    enum boot_bg_quick_check_outcome outcome =
        boot_bg_quick_check_scan(db, &pace, t);
    sqlite3_close(db);

    /* Unconditional: the pacing evidence is most wanted on the runs that did
     * NOT answer ok — a cancelled or failed scan is exactly what an operator
     * comes here to read. */
    printf("[boot] bg_quick_check %s target=%s (%s) paced=%s gap_ms=%lld "
           "slices=%llu calls=%llu thermal_wait_ms=%lld\n",
           boot_bg_quick_check_outcome_str(outcome), t->label, t->kind,
           pace.thermal ? "thermal" : pace.gap_ms > 0 ? "yes" : "no",
           (long long)pace.gap_ms, (unsigned long long)pace.slices,
           (unsigned long long)pace.calls, (long long)pace.thermal_wait_ms);
    boot_bg_quick_check_report(t, outcome);
    free(t);
    return NULL;
}

bool boot_bg_quick_check_start(const struct boot_bg_quick_check_target *target)
{
    if (!target || !target->path[0])
        return false;
    struct boot_bg_quick_check_target *copy =
        zcl_malloc(sizeof(*copy), "bg_quick_check_target");
    if (!copy)
        return false;
    *copy = *target;
    if (thread_registry_spawn("bg_quick_check",  // thread-supervision-ok:bounded quick_check, shutdown-cancelled, registry-reaped
                              boot_bg_quick_check_entry, copy, NULL) != 0) {
        fprintf(stderr,
                "WARNING: Could not start the background database check "
                "for %s. Restart the node to try the check again.\n", copy->label);
        free(copy);
        return false;
    }
    return true;
}

/* The event log's open trusts the prefix its clean-close receipt vouches for
 * instead of re-reading it (storage/event_log.h, "Verified-prefix receipt").
 * This background pass re-proves that prefix, off the boot path, so a flipped
 * byte is still found — after READY instead of at boot. */
static _Thread_local struct boot_bg_quick_check_pace g_audit_pace;

/* Polled by the audit between chunks: holds through a PAUSE like the SQLite
 * scans do, and ends the audit as incomplete on shutdown. */
static bool boot_event_log_audit_should_stop(void)
{
    if (thread_registry_shutdown_requested())
        return true;
    return boot_bg_quick_check_thermal(&g_audit_pace);
}

static void *boot_event_log_audit_entry(void *arg)
{
    (void)arg;
    event_log_t *log = event_log_singleton();
    if (!log)
        return NULL;   /* not wired this boot: nothing to audit */

    uint64_t audited = 0;
    memset(&g_audit_pace, 0, sizeof(g_audit_pace));
    int64_t t0 = platform_time_monotonic_ms();
    int rc = event_log_audit_prefix(log, boot_event_log_audit_should_stop,
                                    &audited);
    if (rc < 0) {
        /* Same loud surface as a failed node.db quick_check; the audit has
         * already dropped the receipt so the next boot walks and truncates. */
        fprintf(stderr,  // obs-ok:operator-surface-is-the-alert
                "[ALERT] bg_quick_check: event_log integrity FAILED after a "
                "receipt-vouched prefix audit (%llu bytes verified)\n",
                (unsigned long long)audited);
        event_emitf(EV_DB_ERROR, 0,
                    "bg_quick_check failed target=event_log result=%s",
                    "prefix_audit_mismatch");
        event_emitf(EV_OPERATOR_NEEDED, 0,
                    "condition=bg_quick_check_failed detail=event_log_integrity");
    }
    printf("[boot] bg_quick_check %s target=event_log (receipt prefix audit) "
           "paced=%s bytes=%llu ms=%lld thermal_wait_ms=%lld\n",
           rc == 0 ? "ok" : rc < 0 ? "FAILED" : "did not complete",
           g_audit_pace.thermal ? "thermal" : "no",
           (unsigned long long)audited,
           (long long)(platform_time_monotonic_ms() - t0),
           (long long)g_audit_pace.thermal_wait_ms);
    return NULL;
}

void boot_fast_restart_start_bg_quick_check(const char *datadir)
{
    if (!datadir)
        return;
    /* The receipt audit is independent of whether node.db's quick_check was
     * skipped: it is the only place a receipt-skipped prefix is re-read. */
    // thread-supervision-ok:bounded one-shot prefix audit, shutdown-cancelled and joined by the registry
    if (thread_registry_spawn("event_log_audit", boot_event_log_audit_entry,
                              NULL, NULL) != 0)
        fprintf(stderr,
                "WARNING: failed to spawn event_log prefix audit thread\n");
    if (!boot_shutdown_marker_quick_check_was_skipped() &&
        !boot_shutdown_marker_quick_check_was_deferred())
        return;

    struct boot_bg_quick_check_target t;
    memset(&t, 0, sizeof(t));
    int n = snprintf(t.path, sizeof(t.path), "%s/node.db", datadir);
    if (n < 0 || (size_t)n >= sizeof(t.path))
        return;
    snprintf(t.label, sizeof(t.label), "node.db");
    snprintf(t.kind, sizeof(t.kind), "%s",
             boot_shutdown_marker_quick_check_was_skipped()
                 ? "verified-clean skip confirmed"
                 : "deferred unclean recheck");
    (void)boot_bg_quick_check_start(&t);
}

#ifdef ZCL_TESTING
bool boot_fast_restart_bg_quick_check_cancel_for_test(void)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    sqlite3_progress_handler(db, 1, boot_bg_quick_check_progress, NULL);
    int rc = sqlite3_prepare_v2(db,
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n "
        "WHERE x<1000000) SELECT sum(x) FROM n", -1, &st, NULL);
    if (rc == SQLITE_OK)
        rc = sqlite3_step(st); // raw-sql-ok:test-fixture-readonly
    sqlite3_finalize(st);
    sqlite3_close(db);
    return rc == SQLITE_INTERRUPT;
}

bool boot_event_log_audit_pace_for_test(struct boot_bg_quick_check_pace *pace)
{
    g_audit_pace = *pace;
    bool stopped = boot_event_log_audit_should_stop();
    *pace = g_audit_pace;
    return stopped;
}

int boot_bg_quick_check_progress_for_test(void *arg)
{
    return boot_bg_quick_check_progress(arg);
}

bool boot_fast_restart_bg_quick_check_scan_for_test(
    const char *path, struct boot_bg_quick_check_pace *pace)
{
    if (!path || !pace)
        return false;
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return false;
    }
    boot_bg_quick_check_pace_init(pace, storage_pacing_class());
    bool ok = boot_bg_quick_check_scan(db, pace, NULL) ==
              BOOT_BG_QUICK_CHECK_OK;
    sqlite3_close(db);
    return ok;
}

const char *boot_bg_quick_check_outcome_str_for_test(
    enum boot_bg_quick_check_outcome outcome)
{
    return boot_bg_quick_check_outcome_str(outcome);
}
#endif
