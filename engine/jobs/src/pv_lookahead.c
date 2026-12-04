/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * pv_lookahead — implementation. See jobs/pv_lookahead.h.
 *
 * Workers are ordinary lock-free chain readers (the same active_chain_at +
 * pread pattern bg_validation runs concurrently with the fold); the only
 * shared mutable state is the verdict ring under g_mu. The drive never waits
 * on the pool — a miss falls back to the inline verify — so there is no
 * drive/worker deadlock by construction. Bodiless HAVE_DATA coordinates
 * (index claims data the disk lacks) are strike-bounded per logical sweep so
 * their read retries cannot storm; see g_strikes. */

#include "jobs/pv_lookahead.h"
#include "jobs/node_pace.h"

#include "jobs/proof_validate_verify.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "sapling/bn254.h"
#include "sapling/params_init.h"
#include "storage/disk_block_io.h"
#include "json/json.h"
#include "supervisors/domains.h"
#include "util/log_macros.h"
#include "util/supervisor.h"
#include "util/thread_registry.h"
#include "util/util.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define PVLA_MAX_WORKERS 16
#define PVLA_RETRY_WAIT_MS 20
/* Wait when the claim reached the end of the active chain: nothing above can
 * be verified until a block connects, and take() broadcasts on every consumed
 * block. Must stay well under the liveness deadline of the pool child. */
#define PVLA_IDLE_WAIT_MS 1000
/* Re-check interval for a worker parked by node_pace. */
#define PVLA_PACE_PARK_WAIT_MS 500

struct pvla_slot {
    int32_t height;                 /* -1 = empty */
    struct uint256 hash;
    struct pv_lookahead_verdict v;
};

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cv = PTHREAD_COND_INITIALIZER;
static struct pvla_slot g_slots[PV_LOOKAHEAD_WINDOW];
static pthread_t g_threads[PVLA_MAX_WORKERS];
static bool      g_thread_started[PVLA_MAX_WORKERS];
static int       g_n_threads = 0;
static bool      g_running = false;      /* under g_mu */
static bool      g_stop = false;         /* under g_mu */
static int64_t   g_next_claim = 0;       /* under g_mu */
static uint64_t  g_populated = 0;        /* under g_mu */
/* Lowest height this sweep skipped because its body had not landed yet, or -1.
 * The offline -mint-anchor fold never needs this: every body is already on
 * disk, so a PVLA_HEIGHT_GAP there is permanent and skipping it forever is
 * right. On the live/replay path body_persist writes bodies CONCURRENTLY, so
 * the same gap is transient — without a re-sweep the workers claim the whole
 * window before the bodies arrive, skip every height, and the hit rate stays
 * pinned at zero for the rest of the run. Under g_mu. */
static int64_t   g_lowest_gap = -1;      /* under g_mu */
/* Last drive cursor observed, so a rewind (reorg) is distinguishable from
 * ordinary forward motion. Under g_mu. */
static int64_t   g_last_cursor = 0;      /* under g_mu */
static _Atomic bool g_running_fast = false;   /* lock-free take() fast path */
static _Atomic uint64_t g_hit_total = 0;
static _Atomic uint64_t g_miss_total = 0;

/* Bodiless-coordinate storm bound. The block index can carry BLOCK_HAVE_DATA
 * for a blk file that is absent on disk; without a bound every such height
 * would be re-pread once per ~PVLA_RETRY_WAIT_MS sweep reclaim per worker FOREVER,
 * indistinguishable from a genuine "body not yet written" gap (which must
 * re-sweep forever — gap healing is by design). The strike ring splits those
 * classes: a read failure on a HAVE_DATA height records ONE strike per
 * LOGICAL SWEEP (stamped with g_sweep_gen, so N workers sharing a sweep can
 * never multiply-charge a height), and at PVLA_BODILESS_STRIKE_CAP
 * consecutive sweep-strikes the height is marked bodiless and skipped like an
 * already-verified one — zero further preads, an ordinary cache miss the
 * serial drive's authoritative reader diagnoses (stage_body_read_hold /
 * requeue_body_for_refetch, which clears HAVE_DATA). Strikes reset on a
 * successful read, on HAVE_DATA clearing (that clear IS the refetch signal —
 * the pool has no other body generation to observe), and on pool
 * reset/rewind. Under g_mu. */
struct pvla_strike {
    int32_t height;      /* -1 = empty; ring slot is height % WINDOW */
    uint32_t strikes;    /* consecutive sweep-stamped read failures */
    uint64_t last_gen;   /* sweep generation of the last strike */
    bool bodiless;       /* capped: skip without pread until a reset trigger */
};
static struct pvla_strike g_strikes[PV_LOOKAHEAD_WINDOW]; /* under g_mu */
/* Logical sweep counter, bumped only when the claim cursor exhausts the
 * window and reclaims from g_lowest_gap. Strike stamping keys on this, which
 * makes the budget per height PER SWEEP, never per worker attempt. */
static uint64_t g_sweep_gen = 0;         /* under g_mu */
static _Atomic uint64_t g_bodiless_skipped_total = 0;
/* Monotonic count of verdicts the workers have PRODUCED (each PVLA_STORED),
 * plus the pool start wall-clock, so the witness reports a pre-verify
 * throughput independent of the drive's consume rate. */
static _Atomic uint64_t g_verified_total = 0;
static _Atomic int64_t  g_start_us = 0;
#ifdef ZCL_TESTING
static _Atomic uint64_t g_claims_total = 0;   /* pvla_verify_height calls */
static _Atomic uint64_t g_worker_claims[PVLA_MAX_WORKERS];
uint64_t pv_lookahead_test_claims_total(void)
{
    return atomic_load(&g_claims_total);
}
uint64_t pv_lookahead_test_worker_claims(int idx)
{
    return idx >= 0 && idx < PVLA_MAX_WORKERS
        ? atomic_load(&g_worker_claims[idx]) : 0;
}
#endif

/* Liveness-tree presence: one child contract for the whole pool. Each worker
 * heartbeats it every loop iteration (workers wake at least every
 * PVLA_IDLE_WAIT_MS even when idle-blocked), so a wedged pool surfaces on the
 * supervisor tree; progress_marker tracks g_verified_total so a live-but-
 * making-no-progress pool is distinguishable from a healthy idle one. The pool
 * is fold-adjacent, so it stays TEMPORARY (never auto-restarted mid-fold) —
 * a dead worker just yields cache misses the drive resolves inline. */
static struct liveness_contract g_pool_contract;
static _Atomic int g_pool_child_id = SUPERVISOR_INVALID_ID;

/* Pool configuration — written in pv_lookahead_start before any worker spawns,
 * immutable until pv_lookahead_stop has joined them. */
static struct main_state *g_ms = NULL;
static char g_datadir[2048] = {0};
static stage_block_reader_fn g_reader = NULL;
static void *g_reader_user = NULL;
static proof_validate_tx_verify_fn g_verifier = NULL;
static void *g_verifier_user = NULL;

/* Success-counter deltas of the serial reduce; mirrors the stage's
 * add_success_counters classification exactly (pinned by the pv_lookahead
 * differential test asserting counter equality serial vs pool). */
struct pvla_deltas {
    uint64_t spends, outputs, groth16, phgr13, binding;
};

static void pvla_success_cb(const struct transaction *tx,
                            const struct proof_validate_tx_report *r,
                            void *user)
{
    struct pvla_deltas *d = user;
    d->spends += (uint64_t)r->sapling_spends_total;
    d->outputs += (uint64_t)r->sapling_outputs_total;
    for (size_t i = 0; tx && i < tx->num_joinsplit; i++) {
        if (tx->v_joinsplit[i].use_groth)
            d->groth16++;
        else
            d->phgr13++;
    }
    if (tx && (tx->num_shielded_spend > 0 || tx->num_shielded_output > 0))
        d->binding++;
}

/* g_mu held. Bounded wait so workers re-check the (lock-free) drive cursor
 * even when no take() broadcast arrives. */
static void pvla_timed_wait_locked(int ms)
{
    struct timespec until;
    if (platform_time_realtime_timespec(&until) != 0) {
        /* No clock: still wait, so a parked worker cannot busy-spin. */
        pthread_mutex_unlock(&g_mu);
        platform_sleep_ms(ms);
        pthread_mutex_lock(&g_mu);
        return;
    }
    until.tv_nsec += (long)ms * 1000000L;
    if (until.tv_nsec >= 1000000000L) {
        until.tv_sec += 1;
        until.tv_nsec -= 1000000000L;
    }
    (void)pthread_cond_timedwait(&g_cv, &g_mu, &until);
}

enum pvla_attempt {
    PVLA_STORED,   /* verdict cached (or an identical one already was) */
    /* This height's block/header/body is unavailable.  It is safe to scan
     * later heights: proof verification is a pure function of the selected
     * block bytes + verifier, and the serial drive still owns the missing
     * height.  When the drive reaches it, a cache miss verifies inline.
     * !HAVE_DATA means "body not yet written": no pread, infinite re-sweep
     * (gap healing is by design). */
    PVLA_HEIGHT_GAP,
    /* The height has no block in the active chain. The active chain is
     * contiguous at the top, so no higher height can be verified either: the
     * claim is held at this height and the pool idles until a block
     * connects. */
    PVLA_PAST_CHAIN,
    /* HAVE_DATA is set but the body read failed. Distinct from
     * PVLA_HEIGHT_GAP: strike-accounted per logical sweep (g_strikes) and
     * capped, because this class storms when the index outlives the file. */
    PVLA_READ_GAP,
    /* Strike-capped bodiless height: skipped like an already-verified one,
     * zero preads, until a reset trigger fires (see g_strikes). */
    PVLA_BODILESS_SKIP,
    /* The verifier is globally unavailable (currently: canonical Sapling
     * parameters are still loading).  Later shielded heights would have the
     * same precondition, so retain the old hold-and-retry behavior instead of
     * burning the complete lookahead window as misses. */
    PVLA_GLOBAL_RETRY,
    PVLA_SKIP,     /* internal_error — never cached; the drive resolves inline */
};

/* g_mu held. Empty the whole strike ring (pool reset / reorg rewind). */
static void pvla_strikes_reset_all_locked(void)
{
    for (size_t i = 0; i < PV_LOOKAHEAD_WINDOW; i++)
        g_strikes[i].height = -1;
}

/* Drop any strike state for h: a successful read, a HAVE_DATA clear (the
 * refetch signal), or the height leaving the indexed chain. */
static void pvla_strike_clear(int32_t h)
{
    pthread_mutex_lock(&g_mu);
    struct pvla_strike *st = &g_strikes[(uint32_t)h % PV_LOOKAHEAD_WINDOW];
    if (st->height == h)
        st->height = -1;
    pthread_mutex_unlock(&g_mu);
}

/* Pre-pread gate for a HAVE_DATA height: true when h is strike-capped and
 * must be skipped with zero preads. A capped height stays in the re-sweep
 * set so the cheap status re-check in pvla_verify_height keeps observing a
 * HAVE_DATA clear (body_persist's refetch requeue) and re-enters the
 * ordinary status-gap path. */
static bool pvla_strike_bodiless(int32_t h)
{
    pthread_mutex_lock(&g_mu);
    struct pvla_strike *st = &g_strikes[(uint32_t)h % PV_LOOKAHEAD_WINDOW];
    bool capped = st->height == h && st->bodiless;
    if (capped && (g_lowest_gap < 0 || h < g_lowest_gap))
        g_lowest_gap = h;
    pthread_mutex_unlock(&g_mu);
    return capped;
}

/* A HAVE_DATA height whose body read failed: keep it in the re-sweep set and
 * stamp ONE strike per logical sweep (keyed on g_sweep_gen — a height is
 * never multiply-charged within one sweep no matter how many workers run).
 * At the cap, mark it bodiless: from then on pvla_strike_bodiless skips it
 * with zero preads, and the serial drive's reader owns the diagnosis. */
static void pvla_strike_note_read_failure(int32_t h, int file,
                                          unsigned int pos)
{
    pthread_mutex_lock(&g_mu);
    if (g_lowest_gap < 0 || h < g_lowest_gap)
        g_lowest_gap = h;
    struct pvla_strike *st = &g_strikes[(uint32_t)h % PV_LOOKAHEAD_WINDOW];
    if (st->height != h) {
        st->height = h;
        st->strikes = 0;
        st->last_gen = UINT64_MAX;         /* no strike stamped yet */
        st->bodiless = false;
    }
    if (st->last_gen != g_sweep_gen) {
        st->last_gen = g_sweep_gen;
        st->strikes++;
        if (!st->bodiless && st->strikes >= PVLA_BODILESS_STRIKE_CAP) {
            st->bodiless = true;
            atomic_fetch_add(&g_bodiless_skipped_total, 1);
            LOG_WARN("pv_lookahead",
                     "[pv_lookahead] height %d (file=%d pos=%u) unreadable "
                     "after %u sweeps — skipping as bodiless; the serial "
                     "drive's reader owns the diagnosis/refetch",
                     h, file, pos, st->strikes);
        }
    }
    pthread_mutex_unlock(&g_mu);
}

/* g_mu NOT held. Cache the verdict for (h, hash) unless an identical one is
 * already stored. */
static void pvla_store_verdict(int32_t h, const struct uint256 *hash,
                               const struct proof_verify_summary *s,
                               const struct pvla_deltas *d)
{
    pthread_mutex_lock(&g_mu);
    struct pvla_slot *slot = &g_slots[(uint32_t)h % PV_LOOKAHEAD_WINDOW];
    if (!(slot->height == h &&
          memcmp(slot->hash.data, hash->data, 32) == 0)) {
        if (slot->height < 0)
            g_populated++;
        slot->height = h;
        slot->hash = *hash;
        slot->v.ok = s->ok;
        slot->v.sapling_spends_total = s->sapling_spends_total;
        slot->v.sapling_outputs_total = s->sapling_outputs_total;
        slot->v.sprout_joinsplits_total = s->sprout_joinsplits_total;
        slot->v.first_failure_txid = s->first_failure_txid;
        slot->v.first_failure_proof_type = s->first_failure_proof_type;
        slot->v.spends_verified = d->spends;
        slot->v.outputs_verified = d->outputs;
        slot->v.sprout_groth16_verified = d->groth16;
        slot->v.sprout_phgr13_verified = d->phgr13;
        slot->v.binding_sig_verified = d->binding;
        atomic_fetch_add(&g_verified_total, 1);
    }
    pthread_mutex_unlock(&g_mu);
}

static enum pvla_attempt pvla_verify_height(int32_t h)
{
#ifdef ZCL_TESTING
    atomic_fetch_add(&g_claims_total, 1);
#endif
    struct block_index *bi = active_chain_at(&g_ms->chain_active, h);
    if (!bi) {
        pvla_strike_clear(h);
        return PVLA_PAST_CHAIN;
    }
    if (!(block_index_status_load(bi) & BLOCK_HAVE_DATA) || !bi->phashBlock) {
        /* !HAVE_DATA: the refetch signal, so any strike state resets and
         * the height re-enters the cheap no-pread status-gap path that
         * re-sweeps forever. */
        pvla_strike_clear(h);
        return PVLA_HEIGHT_GAP;
    }
    struct uint256 hash = *bi->phashBlock;   /* value snapshot before reading */
    int file = bi->nFile;
    unsigned int pos = bi->nDataPos;

    /* Strike-capped bodiless height: skip with zero preads. */
    if (pvla_strike_bodiless(h))
        return PVLA_BODILESS_SKIP;

    struct block blk;
    block_init(&blk);
    bool got = g_reader
        ? g_reader(&blk, bi, g_datadir, g_reader_user)
        : read_block_from_disk_index_pread(&blk, bi, g_datadir);
    if (!got) {
        block_free(&blk);
        pvla_strike_note_read_failure(h, file, pos);
        return PVLA_READ_GAP;
    }
    pvla_strike_clear(h);   /* a successful read resets the strike budget */
    /* Mirror the stage's Sapling-params wait gate: a shielded block before the
     * keys finish loading is a global transient hold there, so it is a global
     * retry here.  Later shielded heights share that unavailable verifier. */
    if (!g_verifier && proof_verify_block_has_shielded_proofs(&blk) &&
        !sapling_params_loaded()) {
        block_free(&blk);
        return PVLA_GLOBAL_RETRY;
    }

    struct pvla_deltas d = {0};
    struct proof_verify_summary s;
    proof_verify_block(&blk, h, g_verifier, g_verifier_user,
                       /*parallel=*/false, pvla_success_cb, NULL, &d, &s);
    block_free(&blk);

    if (!s.ok && s.internal_error)
        return PVLA_SKIP;

    pvla_store_verdict(h, &hash, &s, &d);
    return PVLA_STORED;
}

/* g_mu held. Restart the claim at the lowest pending body gap in
 * [cursor, limit), clear the gap, and report whether one was reclaimed. */
static bool pvla_reclaim_gap_locked(int64_t cursor, int64_t limit)
{
    bool reclaimed = g_lowest_gap >= cursor && g_lowest_gap < limit;
    if (reclaimed) {
        g_next_claim = g_lowest_gap;
        g_sweep_gen++;   /* one logical sweep begins (strike epoch) */
    }
    g_lowest_gap = -1;
    return reclaimed;
}

/* g_mu held. h is past the lookahead window or INT32_MAX: reclaim a pending
 * gap, clear it, and wait. True means continue the claim loop. */
static bool pvla_resweep_exhausted_window_locked(int64_t h, int64_t cursor)
{
    if (h >= cursor + PV_LOOKAHEAD_WINDOW || h > INT32_MAX) {
        /* Window exhausted. Re-sweep from the lowest height we skipped for
         * a not-yet-written body: on the live path those bodies land while
         * we scan. Bounded — the reclaim happens at most once per
         * PVLA_RETRY_WAIT_MS, never in a hot loop, and heights above the
         * gap keep the verdicts they already earned. A permanently missing
         * height still costs only one cheap failed claim per sweep
         * (active_chain_at / BLOCK_HAVE_DATA, no pread), so the
         * "never block forever on a missing height" property above holds. */
        (void)pvla_reclaim_gap_locked(cursor, g_next_claim);
        pvla_timed_wait_locked(PVLA_RETRY_WAIT_MS);
        return true;
    }
    return false;
}

/* g_mu held. The claim ran past the end of the active chain at h: hold the
 * claim at h so it is retried once a block connects. A pending body gap below
 * h is re-swept at the retry cadence; otherwise the pool idles. */
static void pvla_hold_past_chain_locked(int64_t h, int64_t cursor)
{
    if (g_next_claim > h)
        g_next_claim = h;
    bool gap = pvla_reclaim_gap_locked(cursor, h);
    pvla_timed_wait_locked(gap ? PVLA_RETRY_WAIT_MS : PVLA_IDLE_WAIT_MS);
}

/* g_mu held. Record a height gap, hold at the chain end, or hold and retry a
 * global verifier outage, for the attempt just finished. */
static void pvla_note_verify_attempt_locked(enum pvla_attempt r, int64_t h,
                                            int64_t cursor)
{
    if (r == PVLA_PAST_CHAIN)
        pvla_hold_past_chain_locked(h, cursor);
    if (r == PVLA_HEIGHT_GAP &&
        (g_lowest_gap < 0 || h < g_lowest_gap))
        g_lowest_gap = h;
    if (r == PVLA_GLOBAL_RETRY) {
        /* Hold the height: pull the claim cursor back so it is retried
         * (by this or any worker) once the global verifier precondition
         * clears. A concurrent duplicate re-verify of an in-flight sibling
         * height is idempotent (verdicts are pure) — only transiently
         * wasteful, never wrong. */
        if (g_next_claim > h)
            g_next_claim = h;
        pvla_timed_wait_locked(PVLA_RETRY_WAIT_MS);
    }
}

/* g_mu held. Whether worker idx may verify under the current pace: all at
 * normal, worker 0 at gentle, none at pause. A parked worker waits a bounded
 * interval and polls the pace file itself, so a resume needs no wake-up.
 * True means the caller re-evaluates its loop. */
static bool pvla_park_for_pace_locked(int idx)
{
    node_pace_poll();
    enum node_pace pace = node_pace_get();
    if (pace == NODE_PACE_NORMAL || (pace == NODE_PACE_GENTLE && idx == 0))
        return false;
    pvla_timed_wait_locked(PVLA_PACE_PARK_WAIT_MS);
    return true;
}

static void *pvla_worker_entry(void *arg)
{
    const int idx = (int)(intptr_t)arg;
    int child = atomic_load(&g_pool_child_id);
    if (child != SUPERVISOR_INVALID_ID)
        supervisor_worker_alive(child);
    pthread_mutex_lock(&g_mu);
    while (!g_stop) {
        if (pvla_park_for_pace_locked(idx)) {
            if (child != SUPERVISOR_INVALID_ID)
                supervisor_tick(child);
            continue;
        }
        if (child != SUPERVISOR_INVALID_ID) {
            supervisor_tick(child);
            supervisor_progress(child,
                                (int64_t)atomic_load(&g_verified_total));
        }
        int64_t cursor = (int64_t)proof_validate_stage_cursor();
        /* Rewind (reorg): the drive moved BACKWARD, which the offline fold never
         * does. Pull the claim back so the workers do not sit stranded above
         * cursor + WINDOW until the drive climbs again. Liveness only — the
         * slots are left alone deliberately: take() rejects an abandoned
         * branch's slot on the block-hash compare, and heights below the fork
         * keep verdicts that are still exactly right. */
        if (cursor < g_last_cursor) {
            g_next_claim = cursor;
            g_lowest_gap = -1;
            pvla_strikes_reset_all_locked();
        }
        g_last_cursor = cursor;
        if (g_next_claim < cursor)
            g_next_claim = cursor;
        int64_t h = g_next_claim;
        if (pvla_resweep_exhausted_window_locked(h, cursor))
            continue;
        struct pvla_slot *slot = &g_slots[(uint64_t)h % PV_LOOKAHEAD_WINDOW];
        g_next_claim = h + 1;
        if (slot->height == (int32_t)h)
            continue;                    /* already verified this height */
        pthread_mutex_unlock(&g_mu);

        enum pvla_attempt r = pvla_verify_height((int32_t)h);
#ifdef ZCL_TESTING
        atomic_fetch_add(&g_worker_claims[idx], 1);
#endif

        pthread_mutex_lock(&g_mu);
        pvla_note_verify_attempt_locked(r, h, cursor);
    }
    pthread_mutex_unlock(&g_mu);
    if (child != SUPERVISOR_INVALID_ID)
        supervisor_worker_exited(child);
    thread_registry_unregister_self();
    return NULL;
}

static void pvla_reset_locked(void)
{
    for (size_t i = 0; i < PV_LOOKAHEAD_WINDOW; i++)
        g_slots[i].height = -1;
    g_populated = 0;
    g_next_claim = 0;
    g_lowest_gap = -1;
    g_last_cursor = 0;
    g_stop = false;
    pvla_strikes_reset_all_locked();
    g_sweep_gen = 0;
    g_ms = NULL;
    g_datadir[0] = '\0';
    g_reader = NULL;
    g_reader_user = NULL;
    g_verifier = NULL;
    g_verifier_user = NULL;
}

static int pvla_worker_count(void)
{
    int n = GetNumCores() - 2;
    if (n > 8) n = 8;
    const char *env = getenv("ZCL_PV_WORKERS");
    if (env && env[0]) {
        long v = strtol(env, NULL, 10);
        if (v >= 1 && v <= PVLA_MAX_WORKERS)
            n = (int)v;
        else
            LOG_WARN("pv_lookahead",
                     "[pv_lookahead] ignoring ZCL_PV_WORKERS=%s (want 1..%d)",
                     env, PVLA_MAX_WORKERS);
    }
    if (n < 1) n = 1;
    return n;
}

bool pv_lookahead_start(struct main_state *ms, const char *datadir,
                        stage_block_reader_fn reader, void *reader_user,
                        proof_validate_tx_verify_fn verifier,
                        void *verifier_user)
{
    if (!ms)
        LOG_FAIL("pv_lookahead", "[pv_lookahead] start: NULL main_state");

    pthread_mutex_lock(&g_mu);
    if (g_running) {
        pthread_mutex_unlock(&g_mu);
        LOG_FAIL("pv_lookahead", "[pv_lookahead] start: already running");
    }
    pvla_reset_locked();
    g_ms = ms;
    snprintf(g_datadir, sizeof(g_datadir), "%s", datadir ? datadir : "");
    g_reader = reader;
    g_reader_user = reader_user;
    g_verifier = verifier;
    g_verifier_user = verifier_user;
    g_next_claim = (int64_t)proof_validate_stage_cursor();
    atomic_store(&g_hit_total, (uint64_t)0);
    atomic_store(&g_miss_total, (uint64_t)0);
    atomic_store(&g_verified_total, (uint64_t)0);
    atomic_store(&g_bodiless_skipped_total, (uint64_t)0);
#ifdef ZCL_TESTING
    for (int i = 0; i < PVLA_MAX_WORKERS; i++)
        atomic_store(&g_worker_claims[i], 0);
#endif
    atomic_store(&g_start_us, platform_time_monotonic_us());
    pthread_mutex_unlock(&g_mu);

    /* Join the supervisor liveness tree BEFORE spawning workers so the first
     * worker to enter its loop already sees a valid child id. Heartbeat-only
     * (no progress-quiet gate): a full window legitimately produces no new
     * verdicts while the drive drains, which is not a stall. TEMPORARY policy,
     * no on_respawn — worker_state is observational; a dead worker degrades to
     * inline verifies, never a respawn mid-fold. */
    liveness_contract_init(&g_pool_contract, "mint.pv_lookahead");
    g_pool_contract.deadline_secs = 10;
    supervisor_domains_init();
    supervisor_child_id cid =
        supervisor_register_in_domain(g_chain_sup, &g_pool_contract);
    atomic_store(&g_pool_child_id, cid);
    if (cid == SUPERVISOR_INVALID_ID)
        LOG_WARN("pv_lookahead",
                 "[pv_lookahead] supervisor registry full — pool runs "
                 "unsupervised (workers still join on stop)");

    /* Warm the bn254 Frobenius constant table (lazy static, bn254.c) on THIS
     * thread so no worker races its first-use initialization. */
    struct bn_fq12 one, warmed;
    bn_fq12_one(&one);
    bn_fq12_frobenius_map(&warmed, &one, 1);

    int n = pvla_worker_count();
    memset(g_thread_started, 0, sizeof(g_thread_started));
    for (int i = 0; i < n; i++) {
        char name[32];
        snprintf(name, sizeof(name), "pv.lookahead.%d", i);
        // thread-supervision-ok:bounded-worker-pool joined in pv_lookahead_stop; idle-blocked on g_cv, verifies bounded lookahead window
        int rc = thread_registry_spawn(name, pvla_worker_entry, (void *)(intptr_t)i,
                                       &g_threads[i]);
        if (rc != 0) {
            LOG_WARN("pv_lookahead",
                     "[pv_lookahead] worker %d spawn failed rc=%d — "
                     "stopping pool; the fold verifies inline", i, rc);
            pthread_mutex_lock(&g_mu);
            g_stop = true;
            pthread_cond_broadcast(&g_cv);
            pthread_mutex_unlock(&g_mu);
            for (int j = 0; j < i; j++)
                if (g_thread_started[j])
                    pthread_join(g_threads[j], NULL);
            supervisor_unregister(atomic_load(&g_pool_child_id));
            atomic_store(&g_pool_child_id, SUPERVISOR_INVALID_ID);
            pthread_mutex_lock(&g_mu);
            pvla_reset_locked();
            pthread_mutex_unlock(&g_mu);
            return false;
        }
        g_thread_started[i] = true;
    }
    pthread_mutex_lock(&g_mu);
    g_n_threads = n;
    g_running = true;
    atomic_store_explicit(&g_running_fast, true, memory_order_release);
    pthread_mutex_unlock(&g_mu);
    LOG_INFO("pv_lookahead",
             "[pv_lookahead] started %d proof pre-verification workers "
             "(window=%d)", n, PV_LOOKAHEAD_WINDOW);
    return true;
}

void pv_lookahead_stop(void)
{
    pthread_mutex_lock(&g_mu);
    bool was_running = g_running;
    if (was_running) {
        g_stop = true;
        g_running = false;
        atomic_store_explicit(&g_running_fast, false, memory_order_release);
        pthread_cond_broadcast(&g_cv);
    }
    int n = g_n_threads;
    pthread_mutex_unlock(&g_mu);
    if (!was_running)
        return;
    for (int i = 0; i < n; i++) {
        if (g_thread_started[i]) {
            pthread_join(g_threads[i], NULL);
            g_thread_started[i] = false;
        }
    }
    supervisor_unregister(atomic_load(&g_pool_child_id));
    atomic_store(&g_pool_child_id, SUPERVISOR_INVALID_ID);
    pthread_mutex_lock(&g_mu);
    g_n_threads = 0;
    pvla_reset_locked();
    pthread_mutex_unlock(&g_mu);
    LOG_INFO("pv_lookahead",
             "[pv_lookahead] Background proof checks have stopped "
             "(hits=%llu misses=%llu). Hits count reused block results; "
             "misses count cache lookups without a ready result.",
             (unsigned long long)atomic_load(&g_hit_total),
             (unsigned long long)atomic_load(&g_miss_total));
}

bool pv_lookahead_take(int height, const struct uint256 *block_hash,
                       proof_validate_tx_verify_fn verifier,
                       void *verifier_user,
                       struct pv_lookahead_verdict *out)
{
    /* Live-path fast exit: one relaxed-ish load when the pool never started. */
    if (!atomic_load_explicit(&g_running_fast, memory_order_acquire))
        return false; // raw-return-ok:a not-running pool is a designed cache miss, not an error
    if (height < 0 || !block_hash || !out)
        return false;

    bool hit = false;
    pthread_mutex_lock(&g_mu);
    if (g_running && verifier == g_verifier &&
        verifier_user == g_verifier_user) {
        struct pvla_slot *slot =
            &g_slots[(uint32_t)height % PV_LOOKAHEAD_WINDOW];
        if (slot->height == height &&
            memcmp(slot->hash.data, block_hash->data, 32) == 0) {
            *out = slot->v;
            slot->height = -1;
            if (g_populated > 0)
                g_populated--;
            hit = true;
        }
        if (hit)
            atomic_fetch_add(&g_hit_total, 1);
        else
            atomic_fetch_add(&g_miss_total, 1);
        /* The drive is about to advance its cursor: wake window-waiters. */
        pthread_cond_broadcast(&g_cv);
    }
    pthread_mutex_unlock(&g_mu);
    return hit;
}

uint64_t pv_lookahead_hit_total(void)  { return atomic_load(&g_hit_total); }
uint64_t pv_lookahead_miss_total(void) { return atomic_load(&g_miss_total); }
uint64_t pv_lookahead_bodiless_skipped_total(void)
{
    return atomic_load(&g_bodiless_skipped_total);
}

uint64_t pv_lookahead_populated(void)
{
    pthread_mutex_lock(&g_mu);
    uint64_t n = g_populated;
    pthread_mutex_unlock(&g_mu);
    return n;
}

bool pv_lookahead_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    if (!out)
        LOG_FAIL("pv_lookahead", "dump_state_json: NULL out");
    json_set_object(out);

    bool running = atomic_load_explicit(&g_running_fast, memory_order_acquire);
    uint64_t hits = atomic_load(&g_hit_total);
    uint64_t misses = atomic_load(&g_miss_total);
    uint64_t produced = atomic_load(&g_verified_total);
    int64_t start_us = atomic_load(&g_start_us);

    pthread_mutex_lock(&g_mu);
    int workers = g_n_threads;
    uint64_t queue_depth = g_populated;    /* verdicts warmed, not yet consumed */
    pthread_mutex_unlock(&g_mu);

    json_push_kv_bool(out, "running", running);
    json_push_kv_int(out, "workers", (int64_t)workers);
    json_push_kv_int(out, "window", (int64_t)PV_LOOKAHEAD_WINDOW);
    json_push_kv_int(out, "queue_depth", (int64_t)queue_depth);
    json_push_kv_int(out, "cache_hits", (int64_t)hits);
    json_push_kv_int(out, "cache_misses", (int64_t)misses);
    json_push_kv_int(out, "verdicts_produced", (int64_t)produced);
    /* Heights strike-capped as bodiless (HAVE_DATA set, body unreadable)
     * since pool start; each tripped one LOG_WARN with height/file/pos. */
    json_push_kv_int(out, "bodiless_skipped_total",
                     (int64_t)atomic_load(&g_bodiless_skipped_total));

    uint64_t consumed = hits + misses;
    double hit_rate = consumed > 0 ? (double)hits / (double)consumed : 0.0;
    json_push_kv_real(out, "hit_rate", hit_rate);

    /* Pre-verify throughput: verdicts the workers produced per elapsed second
     * since the pool started (a healthy pool outruns the drive's consume rate,
     * so queue_depth stays near the window). Zero when not started. */
    double blk_per_sec = 0.0;
    if (running && start_us > 0) {
        int64_t now_us = platform_time_monotonic_us();
        int64_t elapsed_us = now_us - start_us;
        if (elapsed_us > 0)
            blk_per_sec = (double)produced * 1000000.0 / (double)elapsed_us;
    }
    json_push_kv_real(out, "throughput_blk_per_sec", blk_per_sec);

    int child = atomic_load(&g_pool_child_id);
    json_push_kv_bool(out, "supervised", child != SUPERVISOR_INVALID_ID);
    json_push_kv_int(out, "supervisor_child_id", (int64_t)child);
    return true;
}
