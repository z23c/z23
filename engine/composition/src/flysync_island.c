/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: FlySync island start: verify and seed the rung header window, hold
 * header sync until the rung bundle installs, and fall back loudly. See
 * config/flysync_island.h. */

#include "config/flysync_island.h"
#include "flysync_island_internal.h"

#include "chain/chain.h"
#include "config/boot.h"
#include "config/consensus_state_snapshot_install.h"
#include "consensus_state_snapshot_install_internal.h"
#include "platform/file_metadata.h"
#include "services/reducer_drain.h"
#include "config/boot_consensus_bundle_marker.h"
#include "config/boot_error.h"
#include "config/boot_internal.h"
#include "config/consensus_state_install_runtime.h"
#include "config/state_offer_store.h"
#include "controllers/agent_controller.h"
#include "core/uint256.h"
#include "net/msgprocessor.h"
#include "net/checkpoint_header_fetch.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "services/chain_tip_watchdog.h"
#include "services/island_anchor.h"
#include "services/sync_monitor.h"
#include "storage/progress_store.h"
#include "storage/block_index_projection.h"
#include "config/boot_datadir_lock.h"
#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/thread_registry.h"
#include "validation/main_state.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static _Atomic bool g_fsi_requested = false;
static _Atomic bool g_fsi_auto = false;
_Atomic bool g_fsi_recovering = false;
static _Atomic int g_fsi_phase = FLYSYNC_OFF;
/* The tick runs from two swarm call sites; g_tick_busy admits one at a time. */
static _Atomic int64_t g_fsi_phase_since_ms;
static _Atomic int g_fsi_walk_attempts;
static _Atomic bool g_fsi_tick_busy = false;
_Atomic uint64_t g_fsi_window_headers_seeded;

#ifdef ZCL_TESTING
static _Atomic int g_fsi_test_respawns = 0;
_Atomic(flysync_frozen_verify_fn) g_fsi_test_verify;
static _Atomic int64_t g_fsi_test_now_ms = -1;
struct rom_state_rung g_fsi_test_rung;
_Atomic bool g_fsi_test_rung_set = false;
#endif

const char *flysync_phase_name(enum flysync_phase p)
{
    static const char *const names[] = {
        "off", "wait", "walk", "seeded", "done", "fell_back",
    };
    return (p >= FLYSYNC_OFF && p <= FLYSYNC_FELL_BACK) ? names[p] : "unknown";
}

static int64_t fsi_now_ms(void)
{
#ifdef ZCL_TESTING
    int64_t t = atomic_load(&g_fsi_test_now_ms);
    if (t >= 0)
        return t;
#endif
    return platform_time_monotonic_ms();
}

static void fsi_set_phase(enum flysync_phase p)
{
    enum flysync_phase was = (enum flysync_phase)atomic_exchange(&g_fsi_phase, p);
    atomic_store(&g_fsi_phase_since_ms, fsi_now_ms());
    if (was != p)
        LOG_INFO(FSI_SUBSYS, "FlySync phase %s -> %s", flysync_phase_name(was),
                 flysync_phase_name(p));
}

void flysync_island_set_auto(bool on) { atomic_store(&g_fsi_auto, on); }
void flysync_island_set_requested(bool on) { atomic_store(&g_fsi_requested, on); }
bool flysync_island_requested(void) { return atomic_load(&g_fsi_requested); }
enum flysync_phase flysync_island_phase(void)
{
    return (enum flysync_phase)atomic_load(&g_fsi_phase);
}

bool flysync_island_holds_header_sync(void)
{
    int p = atomic_load(&g_fsi_phase);
    return p == FLYSYNC_WAIT || p == FLYSYNC_WALK || p == FLYSYNC_SEEDED;
}

/* Record a fall-back durably. The in-process fall-back stands either way; an
 * unrecorded one is logged with its reason (the next boot then sees the fact
 * as SEEDED and its reconcile decides again). */
static void fsi_note_fallback(const char *why)
{
    struct zcl_result r = island_anchor_note_fallback(progress_store_db(), why);
    if (!r.ok)
        LOG_ERROR(FSI_SUBSYS, "%s", r.message);
}

/* True only when the installed-bundle marker names exactly the fact's rung
 * height: INSTALLED is never undone, so it keys on the fact like every other
 * island exemption. A marker at another height is logged and ignored. */
static bool fsi_rung_installed(const char *datadir)
{
    int32_t h = -1;
    if (!datadir || !boot_consensus_bundle_marker_height(datadir, &h))
        return false;
    struct island_anchor a;
    bool found = false;
    if (!island_anchor_load(progress_store_db(), &a, &found).ok || !found) {
        LOG_WARN(FSI_SUBSYS, "bundle marker h=%d present but the island fact "
                 "is unreadable; the island is not marked installed", h);
        return false;
    }
    if (h == a.rung_height)
        return true;
    static _Atomic bool warned = false;   /* the seeded tick asks repeatedly */
    if (!atomic_exchange(&warned, true))
        LOG_WARN(FSI_SUBSYS, "bundle marker h=%d is not the island rung h=%d; "
                 "the island is not marked installed", h, a.rung_height);
    return false;
}

static bool fsi_note_installed(void)
{
    struct zcl_result r = island_anchor_note_installed(progress_store_db());
    if (!r.ok)
        LOG_ERROR(FSI_SUBSYS, "%s", r.message);
    return r.ok;
}

/* ── Boot ────────────────────────────────────────────────────────────────── */

static bool fsi_datadir_has_chain_state(struct main_state *ms)
{
    return ms && (active_chain_height(&ms->chain_active) > 0 ||
                  ms->map_block_index.size > 1);
}

/* The datadir the boot gate saw; the agent runtime's otherwise. */
static char g_datadir[1024];

const char *fsi_datadir(void)
{
    return g_datadir[0] ? g_datadir : agent_runtime_context_datadir();
}

static bool fsi_gate_fresh(sqlite3 *db, struct main_state *ms, char *why,
                           size_t why_cap);

/* Never infer the absence of an island from an unreadable state. */
static bool fsi_gate_unreadable(sqlite3 *db, char *why, size_t why_cap)
{
    (void)db;
    snprintf(why, why_cap, "FlySync island state is unreadable; recovery is required");
    return false;
}

bool flysync_island_boot_gate(const char *datadir, struct main_state *ms,
                              char *why, size_t why_cap)
{
    if (datadir)
        snprintf(g_datadir, sizeof(g_datadir), "%s", datadir);
    sqlite3 *db = progress_store_db();
    enum island_anchor_state st = island_anchor_state_load(db);
    if (st == ISLAND_ANCHOR_STATE_UNREADABLE)
        return fsi_gate_unreadable(db, why, why_cap);
    /* A seeded island continues with or without the flag: a respawn or an app
     * restart may drop -flysync from argv, and the island must still finish. */
    if (st == ISLAND_ANCHOR_STATE_SEEDED && fsi_rung_installed(datadir) &&
        fsi_note_installed())
        st = ISLAND_ANCHOR_STATE_INSTALLED;
    if (st == ISLAND_ANCHOR_STATE_INSTALLED ||
        st == ISLAND_ANCHOR_STATE_SEEDED) {
        fsi_set_phase(st == ISLAND_ANCHOR_STATE_INSTALLED ? FLYSYNC_DONE
                                                          : FLYSYNC_SEEDED);
        return true;
    }
    if (!atomic_load(&g_fsi_requested) && !atomic_load(&g_fsi_auto))
        return true;
    if (st == ISLAND_ANCHOR_STATE_FELL_BACK) {
        LOG_WARN(FSI_SUBSYS, "-flysync: this datadir fell back to normal sync "
                 "earlier; continuing with normal sync");
        fsi_set_phase(FLYSYNC_FELL_BACK);
        return true;
    }
    return fsi_gate_fresh(db, ms, why, why_cap);
}

/* -flysync on a datadir that never seeded: start the wait on an empty one;
 * one that FlySync already held (headers below the rung admitted while it
 * waited) falls back instead of being refused forever; refuse the rest. */
static bool fsi_gate_fresh(sqlite3 *db, struct main_state *ms, char *why,
                           size_t why_cap)
{
    bool held = false;
    struct zcl_result hr = island_anchor_hold_recorded(db, &held);
    if (!hr.ok) {
        snprintf(why, why_cap, "-flysync cannot tell whether FlySync held this "
                 "datadir before (%s), so it decides nothing; start again",
                 hr.message);
        return false;
    }
    if (fsi_datadir_has_chain_state(ms) && held) {
        LOG_WARN(FSI_SUBSYS, "-flysync: FlySync waited on this datadir before "
                 "and it now holds chain state below the rung; continuing "
                 "with normal sync");
        fsi_note_fallback("chain state admitted below the rung while waiting");
        fsi_set_phase(FLYSYNC_FELL_BACK);
        return true;
    }
    if (fsi_datadir_has_chain_state(ms) && atomic_load(&g_fsi_auto) &&
        !atomic_load(&g_fsi_requested)) {
        LOG_INFO(FSI_SUBSYS, "-flysync-auto: existing chain continues normal sync");
        return true;
    }
    if (fsi_datadir_has_chain_state(ms)) {
        snprintf(why, why_cap,
                 "-flysync applies only to a datadir with no chain state; this "
                 "one already holds %zu block index entries and is not a "
                 "FlySync island. Start without -flysync, or use a new datadir",
                 ms->map_block_index.size);
        return false;
    }
    fsi_set_phase(FLYSYNC_WAIT);
    return true;
}

/* ── Phase machine ───────────────────────────────────────────────────────── */

/* When FlySync skipped the boot keystone capture, fall-back re-arms it for
 * the same normal sync a node without -flysync would run. */
static _Atomic bool g_rearm_keystone_on_fall_back = false;

static struct main_state *fsi_main_state(void)
{
    return sync_monitor_main_state();
}

/* A fall-back in the running node ends in a restart: the boot that follows
 * sees FELL_BACK and runs as a node without -flysync (full-history service
 * bit, keystone capture, weld and header-seed import, a fresh offer wait),
 * detaching any island rows the loader brings back. Off systemd main()
 * re-execs; under systemd the unit restarts it. */
static void fsi_request_respawn(void)
{
    LOG_WARN(FSI_SUBSYS, "FlySync restarting to apply its durable state");
#ifdef ZCL_TESTING
    atomic_fetch_add(&g_fsi_test_respawns, 1);
#else
    chain_tip_watchdog_request_respawn();
    thread_registry_request_shutdown();
#endif
}

/* A fall-back deferred on an unreadable island state: the tick retries every
 * pass, so log one line per FSI_UNREADABLE_LOG_MS, not one per tick. */
#define FSI_UNREADABLE_LOG_MS INT64_C(60000)
static _Atomic int64_t g_deferred_logged_ms = 0;

static void fsi_log_deferred(const char *why)
{
    int64_t now = fsi_now_ms();
    int64_t last = atomic_load(&g_deferred_logged_ms);
    if (last != 0 && now - last < FSI_UNREADABLE_LOG_MS)
        return;
    atomic_store(&g_deferred_logged_ms, now);
    LOG_ERROR(FSI_SUBSYS, "fall-back deferred, the island state is unreadable "
              "(it may be installed): %s", why);
}

/* Durable FELL_BACK precedes detach and phase change; OOM keeps the hold. */
bool fsi_fall_back_at(struct main_state *ms, const char *why, bool respawn)
{
    enum island_anchor_state st = island_anchor_state_load(progress_store_db());
    if (st == ISLAND_ANCHOR_STATE_INSTALLED) {
        LOG_ERROR(FSI_SUBSYS, "fall-back refused, the rung bundle is "
                  "installed: %s", why);
        fsi_set_phase(FLYSYNC_DONE);
        return true;
    }
    if (st == ISLAND_ANCHOR_STATE_UNREADABLE) {
        /* Never decide on an unreadable state: stay held, the next tick (or
         * the next boot) reads it again. */
        fsi_log_deferred(why);
        return true;
    }
    struct island_anchor a;
    bool island = island_anchor_get(&a);
    checkpoint_header_fetch_disarm();
    fsi_note_fallback(why);
    if (island && ms && !fsi_detach_no_oom(ms, &a)) {
        LOG_ERROR(FSI_SUBSYS, "fallen-back detach allocation failed; keeping "
                  "the header-sync hold for retry");
        if (respawn)
            fsi_request_respawn();
        return false;
    }
    if (island && !ms)
        LOG_ERROR(FSI_SUBSYS, "fallen-back island not detached in process (no "
                  "main state); the next boot detaches it");
    fsi_set_phase(FLYSYNC_FELL_BACK);
    if (atomic_exchange(&g_rearm_keystone_on_fall_back, false))
        checkpoint_header_fetch_arm_compiled();
    if (respawn)
        fsi_request_respawn();
    return true;
}

static void fsi_fall_back(const char *why)
{
    (void)fsi_fall_back_at(fsi_main_state(), why, true);
}

/* The chosen offer's download progress: the verified-chunk count last seen and
 * when it last moved (this process's clock). 0 = no chosen offer seen yet. */
static _Atomic uint32_t g_fetch_chunks_seen = 0;
static _Atomic int64_t g_fetch_moved_ms = 0;
static _Atomic int64_t g_fetch_started_ms = 0;   /* first sighting: FETCH start */

/* Measure verified chunk stalls from the first offer seen this boot. */
static bool fsi_fetch_stalled(const struct state_offer_store_status *st,
                              int64_t now)
{
    if (atomic_load(&g_fetch_moved_ms) == 0)
        atomic_store(&g_fetch_started_ms, now);
    if (atomic_load(&g_fetch_moved_ms) == 0 ||
        st->fetch_chunks_done != atomic_load(&g_fetch_chunks_seen)) {
        atomic_store(&g_fetch_chunks_seen, st->fetch_chunks_done);
        atomic_store(&g_fetch_moved_ms, now);
        return false;
    }
    return now - atomic_load(&g_fetch_moved_ms) >= FLYSYNC_FETCH_STALL_MS;
}

/* Require the datadir lease and an absent sovereign marker. */
bool fsi_recovery_lease_and_marker(const char *datadir)
{
#if defined(_WIN32)
    (void)datadir; return false;
#else
    if (!datadir || !datadir[0]) return false;
    int fd = open(datadir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    bool owned = boot_datadir_lock_matches_fd(fd);
    close(fd);
    char marker[1200];
    int n = snprintf(marker, sizeof(marker), "%s/%s", datadir, BOOT_CONSENSUS_BUNDLE_MARKER_NAME);
    return owned && n > 0 && (size_t)n < sizeof(marker) &&
        platform_file_shape_read(marker) == PLATFORM_FILE_SHAPE_MISSING;
#endif
}

static bool fsi_recovery_candidate(const char *datadir)
{
    char *bundle = boot_autodetect_consensus_bundle(datadir);
    if (!bundle) return false;
    struct consensus_state_artifact_evidence *evidence = NULL;
    struct zcl_result opened = consensus_state_artifact_evidence_open(bundle, -1, &evidence);
    free(bundle);
    if (!opened.ok) return false;
    struct consensus_state_bundle_manifest manifest;
    struct consensus_state_activate_request request = {0};
    char why[192];
    bool valid = consensus_state_artifact_evidence_manifest_copy(evidence, &manifest) &&
        fsi_rung_at(manifest.height) &&
        consensus_state_activate_resolve_authority(evidence, -1, &manifest, &request, why, sizeof(why)) ==
            CONSENSUS_STATE_ACTIVATE_AUTHORITY_CHECKPOINT_ROM;
    bool closed = consensus_state_artifact_evidence_close(&evidence);
    return valid && closed;
}

/* Keep FELL_BACK durable until the verified window commits. */
enum flysync_recovery_result flysync_island_recover_staged(const char *datadir, struct main_state *ms)
{
    if (!ms || (!atomic_load(&g_fsi_auto) && !atomic_load(&g_fsi_requested)) ||
        !fsi_recovery_lease_and_marker(datadir) ||
        !island_anchor_recovery_fresh(progress_store_db()).ok)
        return FLYSYNC_RECOVERY_NOT_APPLICABLE;
    uint64_t boots = 0;
    if (!fsi_recovery_candidate(datadir) || !boot_ensure_event_log(datadir) ||
        !island_anchor_hold_boot(progress_store_db(), &boots).ok ||
        boots > FLYSYNC_HOLD_BOOTS || !reducer_startup_gate_arm())
        return FLYSYNC_RECOVERY_DEFER;
    atomic_store(&g_fsi_recovering, true);
    fsi_set_phase(FLYSYNC_WAIT);
    msg_processor_set_header_sync_hold(flysync_island_holds_header_sync);
    state_offer_store_set_height_filter(flysync_island_wants_offer_height);
    net_set_advertise_full_history(false);
    return FLYSYNC_RECOVERY_WAIT;
}

static void fsi_tick_wait_offers(int64_t now)
{
    struct state_offer_store_status st;
    state_offer_store_status_get(&st);
    if (st.last_decision == STATE_OFFER_DECIDE_FALL_BACK)
        fsi_fall_back("no acceptable rung offer inside the state-offer wait");
    else if (st.wait_armed && st.chosen_height == 0 &&
             now - st.wait_started_ms >= STATE_OFFER_WAIT_MS + 30000)
        fsi_fall_back("no rung offer chosen inside the state-offer wait");
    else if (st.chosen_height != 0 && fsi_fetch_stalled(&st, now))
        fsi_fall_back("the chosen rung offer's download stalled: no new "
                      "verified chunk within its bound");
    else if (st.chosen_height != 0 &&
             now - atomic_load(&g_fetch_started_ms) >= FLYSYNC_FETCH_CAP_MS)
        fsi_fall_back("the chosen rung offer was not fetched and staged "
                      "within the running-time cap");
}

static void fsi_tick_wait(int64_t now)
{
    const char *datadir = fsi_datadir();
    char *bundle = datadir ? boot_autodetect_consensus_bundle(datadir) : NULL;
    if (bundle) {
        int32_t h = -1;
        uint8_t hash[32];
        bool ok = boot_staged_bundle_wait_target(bundle, &h, hash);
        free(bundle);
        const struct rom_state_rung *rung = ok ? fsi_rung_at(h) : NULL;
        if (!rung || memcmp(hash, rung->cp.block_hash, 32) != 0) {
            fsi_fall_back("the staged bundle is not at a baked ladder rung "
                          "with the compiled rung hash");
            return;
        }
        struct uint256 top;   /* the walk starts from the compiled hash */
        memcpy(top.data, rung->cp.block_hash, 32);
        checkpoint_header_fetch_arm_window(h, &top, ISLAND_ANCHOR_WINDOW);
        atomic_fetch_add(&g_fsi_walk_attempts, 1);
        fsi_set_phase(FLYSYNC_WALK);
        return;
    }
    fsi_tick_wait_offers(now);
}

static void fsi_tick_walk(int64_t now)
{
    struct block_header w[CHECKPOINT_HEADER_FETCH_WINDOW_MAX];
    int32_t top_h = -1;
    int n = checkpoint_header_fetch_take_window(
        w, CHECKPOINT_HEADER_FETCH_WINDOW_MAX, &top_h);
    if (n > 0) {
        struct island_anchor a;
        char why[160];
        struct main_state *ms = fsi_main_state();
        if (flysync_island_verify_window(w, n, top_h, &a, why, sizeof(why))) {
            if (ms && flysync_island_seed(ms, w, n, &a)) {
                fsi_set_phase(FLYSYNC_SEEDED);
                if (atomic_load(&g_fsi_recovering)) {
                    LOG_INFO(FSI_SUBSYS, "verified recovery seeded; restarting");
                    fsi_request_respawn();
                }
            }
            else if (island_anchor_state_load(progress_store_db()) ==
                     ISLAND_ANCHOR_STATE_SEEDED) {
                LOG_ERROR(FSI_SUBSYS, "seed persisted but derived state failed; restarting for recovery");
                fsi_request_respawn();
            } else
                fsi_fall_back("the verified header window could not be seeded");
            return;
        }
        int attempts = atomic_load(&g_fsi_walk_attempts);
        LOG_WARN(FSI_SUBSYS, "header window refused (attempt %d/%d): %s",
                 attempts, FLYSYNC_WALK_ATTEMPTS, why);
        if (attempts >= FLYSYNC_WALK_ATTEMPTS)
            fsi_fall_back("the header window failed verification");
        else
            fsi_set_phase(FLYSYNC_WAIT);   /* re-arms from the staged bundle */
        return;
    }
    if (now - atomic_load(&g_fsi_phase_since_ms) >= FLYSYNC_WALK_TIMEOUT_MS)
        fsi_fall_back("the header window walk timed out (no peer served "
                      "the rung window)");
}

/* The install request's budget is spent. An unreadable request is logged and
 * not taken as spent (the install bound still applies). */
static bool fsi_install_budget_spent(const char *datadir)
{
    int err = 0;
    bool spent = datadir && boot_install_bundle_terminal(datadir, &err);
    if (err != 0)
        LOG_WARN(FSI_SUBSYS, "install request in %s unreadable (%s); its "
                 "budget is not treated as spent", datadir, strerror(err));
    return spent;
}

static void fsi_tick_seeded(int64_t now)
{
    const char *datadir = fsi_datadir();
    if (fsi_rung_installed(datadir)) {
        (void)fsi_note_installed();
        fsi_set_phase(FLYSYNC_DONE);
        LOG_WARN(FSI_SUBSYS, "FlySync: rung bundle installed; header sync "
                 "continues from the rung");
        return;
    }
    char *bundle = datadir ? boot_autodetect_consensus_bundle(datadir) : NULL;
    bool staged = bundle != NULL;
    free(bundle);
    if (fsi_install_budget_spent(datadir))
        fsi_fall_back("the rung bundle's bounded install budget is spent");
    else if (!staged)
        fsi_fall_back("the rung bundle is no longer installable (failed or "
                      "removed)");
    else if (now - atomic_load(&g_fsi_phase_since_ms) >= FLYSYNC_INSTALL_TIMEOUT_MS)
        fsi_fall_back("the rung bundle did not install within its bound");
}

bool flysync_island_wants_offer_height(int32_t height)
{
    int p = atomic_load(&g_fsi_phase);
    if (p == FLYSYNC_DONE)
        return false;      /* the rung bundle is installed: no second bundle */
    if (p != FLYSYNC_WAIT && p != FLYSYNC_WALK && p != FLYSYNC_SEEDED)
        return true;
    return fsi_rung_at(height) != NULL;
}

/* Count holding boots durably; past FLYSYNC_HOLD_BOOTS, fall back before
 * choosing the state source, without requesting a restart. */
static bool fsi_boot_count_hold(struct main_state *ms)
{
    uint64_t boots = 0;
    struct zcl_result r = island_anchor_hold_boot(progress_store_db(), &boots);
    if (!r.ok) {
        LOG_ERROR(FSI_SUBSYS, "%s; the per-boot bounds still apply",
                  r.message);
        return true;
    }
    if (boots <= FLYSYNC_HOLD_BOOTS)
        return true;
    char why[160];
    snprintf(why, sizeof(why), "header sync was held across %llu boots "
             "(bound %d)", (unsigned long long)boots, FLYSYNC_HOLD_BOOTS);
    return fsi_fall_back_at(ms, why, false);
}

static struct block_header g_boot_window[ISLAND_ANCHOR_WINDOW];
static bool g_boot_window_verified;

static bool fsi_rows_match_window(const struct island_anchor_rows *rows,
                                  const struct block_header *window)
{
    for (int i = 0; i < ISLAND_ANCHOR_WINDOW; ++i) {
        struct uint256 hash;
        block_header_get_hash(&window[i], &hash);
        if (!uint256_eq(&hash, &rows->hash[ISLAND_ANCHOR_WINDOW - 1 - i])) return false;
    }
    return true;
}

static bool fsi_legacy_window(const char *datadir, const struct island_anchor *a,
                              const struct island_anchor_rows *rows, struct block_header *window)
{
#if defined(_WIN32)
    (void)datadir; (void)a; (void)rows; (void)window;
    return false;
#else
    int fd = open(datadir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 || !boot_datadir_lock_matches_fd(fd)) { if (fd >= 0) close(fd); return false; }
    struct disk_block_index *disk = zcl_calloc(ISLAND_ANCHOR_WINDOW, sizeof(*disk), "island rows");
    bool ok = disk && block_index_projection_read_window_existing(fd,
        (const uint8_t (*)[32])rows->hash, ISLAND_ANCHOR_WINDOW, disk);
    close(fd);
    for (int i = 0; ok && i < ISLAND_ANCHOR_WINDOW; ++i) {
        int source = ISLAND_ANCHOR_WINDOW - 1 - i;
        ok = disk[source].nHeight == a->rung_height - i && fsi_disk_to_header(&disk[source], &window[i]);
    }
    free(disk);
    return ok;
#endif
}

static bool fsi_finish_proof_read(sqlite3 *db, bool ok)
{
    const char *end = ok ? "COMMIT" : "ROLLBACK";
    if (sqlite3_exec(db, end, NULL, NULL, NULL) == SQLITE_OK) return ok;
    LOG_ERROR(FSI_SUBSYS, "island proof %s failed: %s", end, sqlite3_errmsg(db));
    if (!sqlite3_get_autocommit(db) &&
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) != SQLITE_OK)
        LOG_ERROR(FSI_SUBSYS, "island proof rollback failed: %s", sqlite3_errmsg(db));
    if (!sqlite3_get_autocommit(db)) abort();
    return false;
}

static bool fsi_boot_proof(const char *datadir, struct island_anchor *fact,
                           struct block_header *window)
{
    sqlite3 *db = progress_store_db();
    struct island_anchor_rows rows; bool have_fact = false, have_rows = false, have_window = false;
    progress_store_tx_lock();
    bool begun = db && sqlite3_get_autocommit(db) && sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK;
    bool ok = begun && island_anchor_load(db, fact, &have_fact).ok && have_fact &&
        island_anchor_rows_load(db, &rows, &have_rows).ok && have_rows &&
        island_anchor_window_load(db, window, &have_window).ok;
    if (begun) ok = fsi_finish_proof_read(db, ok);
    progress_store_tx_unlock();
    if (!ok) return false;
    if (!have_window && !fsi_legacy_window(datadir, fact, &rows, window)) return false;
    struct island_anchor verified; char reason[192];
    return fsi_rows_match_window(&rows, window) &&
        flysync_island_verify_window(window, ISLAND_ANCHOR_WINDOW, fact->rung_height,
                                     &verified, reason, sizeof(reason)) &&
        fsi_anchor_equal(fact, &verified);
}

static bool fsi_no_orphaned_fact(sqlite3 *db)
{
    struct island_anchor fact;
    struct island_anchor_rows rows;
    struct block_header *window = zcl_calloc(ISLAND_ANCHOR_WINDOW, sizeof(*window), "island absence check");
    bool fact_found = false, rows_found = false, window_found = false;
    bool ok = window && island_anchor_load(db, &fact, &fact_found).ok &&
        island_anchor_rows_load(db, &rows, &rows_found).ok &&
        island_anchor_window_load(db, window, &window_found).ok &&
        !fact_found && !rows_found && !window_found;
    free(window);
    return ok;
}

bool flysync_island_boot_register(const char *datadir)
{
    g_boot_window_verified = false;
    enum island_anchor_state state = island_anchor_state_load(progress_store_db());
    if (state == ISLAND_ANCHOR_STATE_NONE) return fsi_no_orphaned_fact(progress_store_db());
    if (state == ISLAND_ANCHOR_STATE_FELL_BACK) return true;
    if (state == ISLAND_ANCHOR_STATE_UNREADABLE) {
        LOG_ERROR(FSI_SUBSYS, "island state unreadable; recovery required");
        return false;
    }
    struct island_anchor fact;
    if (!fsi_boot_proof(datadir, &fact, g_boot_window) || !island_anchor_register(&fact).ok) {
        LOG_ERROR(FSI_SUBSYS, "island header proof unavailable or invalid; recovery required");
        return false;
    }
    g_boot_window_verified = true;
    return true;
}

bool flysync_island_boot_loader_allowed(bool publish_tip)
{
    return !publish_tip || !island_anchor_registered();
}

bool flysync_island_boot_rehydrate(struct main_state *ms)
{
    if (!g_boot_window_verified) return !island_anchor_registered();
    struct island_anchor anchor;
    return ms && island_anchor_get(&anchor) &&
           fsi_rebuild_window_projection(g_boot_window, &anchor);
}

bool flysync_island_boot_materialize(struct main_state *ms)
{
    if (!g_boot_window_verified) return !island_anchor_registered();
    struct island_anchor anchor;
    if (!ms || !island_anchor_get(&anchor)) return false;
    const char *why = NULL;
    bool ok = fsi_materialize_boot_window(ms, &anchor, g_boot_window, &why);
    if (!ok) LOG_ERROR(FSI_SUBSYS, "island reconciliation failed: %s", why ? why : "rung work mismatch");
    return ok;
}

bool flysync_island_boot_after_index(struct app_context *ctx,
                                     struct main_state *ms)
{
    char why[320];
    why[0] = '\0';
    if (!flysync_island_boot_gate(ctx ? ctx->datadir : NULL, ms, why,
                                  sizeof(why))) {
        LOG_ERROR(FSI_SUBSYS, "-flysync refused: %s", why);
        static const struct boot_error_next next[] = {
            {"z23 -datadir=<new empty directory> -flysync",
             "FlySync starts only a datadir with no chain state"},
            {"z23 (the same command again)",
             "an unreadable island state is never decided; a transient read "
             "error clears on the next start"},
        };
        return boot_refuse_at_permanent_gate("flysync_datadir", why, next, 2,
                                             NULL);
    }
    if (!fsi_boot_reconcile_checked(ms))
        return false;
    if (!fsi_boot_detach_fallen_back(ms))
        return false;
    if (flysync_island_holds_header_sync() && !fsi_boot_count_hold(ms))
        return false;
    enum flysync_phase p = flysync_island_phase();
    if (p != FLYSYNC_OFF && p != FLYSYNC_FELL_BACK) {
        msg_processor_set_header_sync_hold(flysync_island_holds_header_sync);
        state_offer_store_set_height_filter(flysync_island_wants_offer_height);
        net_set_advertise_full_history(false);
        atomic_store(&g_rearm_keystone_on_fall_back,
                     ctx && !ctx->regtest && !ctx->testnet &&
                     !boot_consensus_bundle_marker_exists(ctx->datadir));
        LOG_WARN(FSI_SUBSYS, "FlySync phase %s: header sync %s; NODE_NETWORK "
                 "not advertised (no history below the rung)",
                 flysync_phase_name(p),
                 flysync_island_holds_header_sync() ? "held until the rung "
                 "bundle installs" : "runs from the rung");
    }
    return true;
}

void flysync_island_tick(void)
{
    if (atomic_load(&g_fsi_phase) == FLYSYNC_OFF)
        return;
    bool idle = false;
    if (!atomic_compare_exchange_strong(&g_fsi_tick_busy, &idle, true))
        return;   /* the other swarm call site is inside the tick */
    int64_t now = fsi_now_ms();
    switch ((enum flysync_phase)atomic_load(&g_fsi_phase)) {
    case FLYSYNC_WAIT:   fsi_tick_wait(now);   break;
    case FLYSYNC_WALK:   fsi_tick_walk(now);   break;
    case FLYSYNC_SEEDED: fsi_tick_seeded(now); break;
    default: break;
    }
    atomic_store(&g_fsi_tick_busy, false);
}

#ifdef ZCL_TESTING
void flysync_island_test_set_frozen_verifier(flysync_frozen_verify_fn fn)
{
    atomic_store(&g_fsi_test_verify, fn);
}

void flysync_island_test_reset(void)
{
    atomic_store(&g_fsi_requested, false);
    atomic_store(&g_fsi_auto, false);
    atomic_store(&g_fsi_recovering, false);
    atomic_store(&g_fsi_phase, FLYSYNC_OFF);
    atomic_store(&g_fsi_test_verify, NULL);
    atomic_store(&g_fsi_test_now_ms, -1);
    atomic_store(&g_fsi_test_rung_set, false);
    g_datadir[0] = '\0';
    atomic_store(&g_fsi_walk_attempts, 0);
    atomic_store(&g_fsi_phase_since_ms, 0);
    atomic_store(&g_fsi_tick_busy, false);
    atomic_store(&g_fsi_test_respawns, 0);
    atomic_store(&g_fetch_chunks_seen, 0);
    atomic_store(&g_fetch_moved_ms, 0);
    atomic_store(&g_fetch_started_ms, 0);
    atomic_store(&g_deferred_logged_ms, 0);
    island_anchor_unregister();
}

void flysync_island_test_set_clock_ms(int64_t now_ms)
{
    atomic_store(&g_fsi_test_now_ms, now_ms);
}

void flysync_island_test_hold_tick(bool held)
{
    atomic_store(&g_fsi_tick_busy, held);
}

int flysync_island_test_respawns(void)
{
    return atomic_load(&g_fsi_test_respawns);
}
#endif

#ifdef ZCL_TESTING
void flysync_island_test_set_rung(const struct rom_state_rung *rung)
{
    if (rung)
        g_fsi_test_rung = *rung;
    atomic_store(&g_fsi_test_rung_set, rung != NULL);
}
#endif

bool flysync_island_owns_state_source(void)
{
    int p = atomic_load(&g_fsi_phase);
    return p != FLYSYNC_OFF && p != FLYSYNC_FELL_BACK;
}
