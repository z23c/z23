/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * script_validate_verify — implementation. See jobs/script_validate_verify.h.
 *
 * Serial reference sweep + a pool-parallel sweep that reduces per-input results
 * back in original (tx, vin) order. The two are verdict-identical by
 * construction and pinned by test_validate_parallel_determinism. */

#include "jobs/script_validate_verify.h"
#include "script_validate_stage_internal.h"
#include "validate_work_pool.h"

#include "chain/chainparams.h"
#include "controllers/ironwood_bundle_auth.h"
#include "consensus/upgrades.h"
#include "core/uint256.h"
#include "domain/consensus/sighash.h"
#include "primitives/transaction.h"
#include "primitives/transaction_v6_sighash.h"
#include "primitives/transaction_v6_wire.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"
#include "script/script_flags.h"
#include "services/ironwood_verification_setup.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/reducer_stage_profile.h"
#include "validation/sighash.h"
#include "validation/tx_verifier.h"
#include "platform/time_compat.h"
#include "platform/clock.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void script_verify_summary_init(struct script_verify_summary *s)
{
    memset(s, 0, sizeof(*s));
    s->ok = 1;
    s->first_failure_vin = -1;
    s->first_failure_serror = SCRIPT_ERR_OK;
    s->reason[0] = '\0';
    uint256_set_null(&s->first_failure_txid);
}

/* ── shared verdict writers (byte-identical between serial + reduce) ──────── */

static void sv_write_prevout_unresolved(struct script_verify_summary *out,
                                        const struct uint256 *txid,
                                        unsigned int vi, int height)
{
    out->ok = 0;
    out->internal_error = 1;
    if (out->first_failure_vin < 0) {
        out->first_failure_txid = *txid;
        out->first_failure_vin = (int)vi;
    }
    char txhex[65];
    uint256_get_hex(txid, txhex);
    snprintf(out->reason, sizeof(out->reason),
             "prevout_unresolved tx=%s vin=%d", txhex, (int)vi);
    LOG_WARN("script_validate",
             "[script_validate] prevout_unresolved height=%d tx=%s vin=%d",
             height, txhex, (int)vi);
}

static void sv_write_script_invalid(struct script_verify_summary *out,
                                    const struct uint256 *txid,
                                    unsigned int vi, ScriptError serror,
                                    int height)
{
    out->ok = 0;
    if (out->first_failure_vin < 0) {
        out->first_failure_txid = *txid;
        out->first_failure_vin = (int)vi;
        out->first_failure_serror = serror;
    }
    char txhex[65];
    uint256_get_hex(txid, txhex);
    const char *estr = ScriptErrorString(serror);
    snprintf(out->reason, sizeof(out->reason),
             "script_invalid tx=%s vin=%d err=%d (%s)",
             txhex, (int)vi, (int)serror, estr);
    LOG_WARN("script_validate",
             "[script_validate] script_invalid height=%d tx=%s vin=%d "
             "serror=%d (%s)", height, txhex, (int)vi, (int)serror, estr);
}

/* A check that ran out of memory says nothing about the script. Report no
 * verdict: internal_error keeps every reader of the summary from taking this
 * for a script_invalid result, and local_failure tells the stage to hold. */
static void sv_write_local_failure(struct script_verify_summary *out,
                                   const struct uint256 *txid,
                                   unsigned int vi)
{
    out->ok = 0;
    out->internal_error = 1;
    out->local_failure = 1;
    char txhex[65];
    uint256_get_hex(txid, txhex);
    snprintf(out->reason, sizeof(out->reason),
             "out_of_memory tx=%s vin=%d", txhex, (int)vi);
}

/* Resolve the effective per-input resolver + user (override wins, else the
 * default, else the created-index resolver seeded with the per-block view). */
struct sv_resolvers {
    script_validate_prevout_fn default_resolver;
    void *default_user;
    script_validate_prevout_fn override_prevout;
    void *override_user;
};

static void sv_resolvers_init(struct sv_resolvers *r,
                              script_validate_prevout_fn resolver_default,
                              void *resolver_default_user,
                              script_validate_prevout_fn override_prevout,
                              void *override_user,
                              struct script_validate_created_prevout_view *view)
{
    r->default_resolver = resolver_default ? resolver_default
                                           : script_validate_created_index_prevout;
    r->default_user = resolver_default_user;
    if (r->default_resolver == script_validate_created_index_prevout &&
        !r->default_user)
        r->default_user = view;
    r->override_prevout = override_prevout;
    r->override_user = override_user;
}

static bool sv_resolve(const struct sv_resolvers *r,
                       const struct outpoint *prevout, struct tx_out *prev)
{
    script_validate_prevout_fn fn =
        r->override_prevout ? r->override_prevout : r->default_resolver;
    void *user = r->override_prevout ? r->override_user : r->default_user;
    return fn(prevout, prev, user);
}

/* ── serial reference sweep (the original in-order loop) ──────────────────── */

struct sv_resolved_prevout {
    struct tx_out out;
    bool ok;
};

static bool sv_ironwood_prevouts_incomplete(const struct transaction *tx,
                                            size_t first_unresolved)
{
    return first_unresolved < tx->num_vin &&
        domain_consensus_signature_hash_version(tx) ==
            DOMAIN_CONSENSUS_SIGVERSION_IRONWOOD;
}

static bool sv_serial_input(const struct transaction *tx, size_t vi,
                            const struct sv_resolved_prevout *resolved,
                            const struct transaction_v6_prevout *prevouts,
                            const struct precomputed_tx_data *txdata,
                            int height, uint32_t flags, uint32_t branch_id,
                            struct script_verify_summary *out)
{
    if (!resolved->ok) {
        sv_write_prevout_unresolved(out, &tx->hash, (unsigned int)vi, height);
        return false;
    }
    struct tx_sig_checker tsc;
    tx_sig_checker_init_full(&tsc, tx, (unsigned int)vi, resolved->out.value,
                             branch_id, txdata, prevouts, tx->num_vin);
    struct sig_checker checker = tx_make_sig_checker(&tsc);
    ScriptError serror = SCRIPT_ERR_OK;
    out->input_count++;
    int64_t cpu_started = clock_thread_cpu_ns();
    uint64_t alloc_failures = zcl_alloc_failure_count();
    bool ok = verify_script(&tx->vin[vi].script_sig,
                            &resolved->out.script_pub_key, flags, &checker,
                            branch_id, &serror);
    bool local_failure = !ok &&
        zcl_alloc_failure_count() != alloc_failures;
    int64_t cpu_ns = clock_thread_cpu_ns() - cpu_started;
    if (cpu_ns > 0)
        reducer_stage_profile_observe_us(REDUCER_PROFILE_SCRIPT_VALIDATE,
                                         RPF_VERIFY_SCRIPT_CPU_US,
                                         (uint64_t)cpu_ns / 1000u);
    if (ok) {
        out->inputs_verified++;
        return true;
    }
    if (local_failure) {
        sv_write_local_failure(out, &tx->hash, (unsigned int)vi);
    } else {
        out->inputs_failed++;
        sv_write_script_invalid(out, &tx->hash, (unsigned int)vi, serror,
                                height);
    }
    return false;
}

static bool sv_ironwood_bundle(const struct transaction *tx, uint32_t branch_id,
                            const struct transaction_v6_prevout *prevouts,
                            struct script_verify_summary *out)
{
    if (domain_consensus_signature_hash_version(tx) !=
        DOMAIN_CONSENSUS_SIGVERSION_IRONWOOD) return true;
    struct v6_wire_view view;
    if (tx->v6_wire.data &&
        v6_core_parse(tx->v6_wire.data, tx->v6_wire.size, &view) == V6_WIRE_OK &&
        !view.ironwood.count) return true;
    uint64_t alloc_failures = zcl_alloc_failure_count();
    struct zcl_result r = ironwood_bundle_authenticate_checked(tx, branch_id,
        prevouts, tx->num_vin, ironwood_postnu63_verification_setup());
    if (r.ok) return true;
    if (zcl_alloc_failure_count() != alloc_failures) {
        sv_write_local_failure(out, &tx->hash, 0);
        return false;
    }
    out->ok = 0;
    out->first_failure_txid = tx->hash;
    snprintf(out->reason, sizeof(out->reason), "ironwood_auth_invalid");
    char txhex[65];
    uint256_get_hex(&tx->hash, txhex);
    LOG_WARN("script_validate", "[script_validate] %s tx=%s: %s",
             out->reason, txhex, r.message);
    return false;
}

static uint32_t sv_effective_branch_id(const struct transaction *tx,
                                       uint32_t branch_id)
{
    if (domain_consensus_signature_hash_version(tx) !=
        DOMAIN_CONSENSUS_SIGVERSION_IRONWOOD)
        return branch_id;
    const struct chain_params *cp = chain_params_get();
    const struct chain_research_descriptor *rel2 =
        chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
    if (rel2 && cp == rel2->chain && rel2->release &&
        rel2->release->signing_branch_id != 0)
        return rel2->release->signing_branch_id;
    const struct chain_research_descriptor *reh =
        chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    if (reh && cp == reh->chain)
        return UINT32_C(0x37a5165b);
    return branch_id;
}

static bool sv_serial_tx(const struct transaction *tx, int height,
                         uint32_t flags, uint32_t branch_id,
                         const struct sv_resolvers *r,
                         struct script_verify_summary *out)
{
    branch_id = sv_effective_branch_id(tx, branch_id);
    struct precomputed_tx_data txdata;
    int64_t precompute_started = platform_time_monotonic_us();
    uint64_t precompute_failures = zcl_alloc_failure_count();
    precompute_tx_data(tx, &txdata);
    bool precompute_oom = zcl_alloc_failure_count() != precompute_failures;
    reducer_stage_profile_observe_us(REDUCER_PROFILE_SCRIPT_VALIDATE,
                                     RPF_TX_PRECOMPUTE_US,
                              (uint64_t)(platform_time_monotonic_us() -
                                         precompute_started));
    /* A precompute that ran out of memory hashed short streams, so no
     * signature check that reads them says anything about this tx. */
    if (precompute_oom && tx->num_vin > 0) {
        sv_write_local_failure(out, &tx->hash, 0);
        return false;
    }
    if (tx->num_vin == 0)
        return sv_ironwood_bundle(tx, branch_id, NULL, out);

    struct sv_resolved_prevout *resolved =
        zcl_calloc(tx->num_vin, sizeof(*resolved), "sv serial prevouts");
    struct transaction_v6_prevout *prevouts =
        zcl_calloc(tx->num_vin, sizeof(*prevouts), "sv serial prevout view");
    if (!resolved || !prevouts) {
        free(resolved);
        free(prevouts);
        sv_write_local_failure(out, &tx->hash, 0);
        return false;
    }
    size_t first_unresolved = tx->num_vin;
    for (size_t vi = 0; vi < tx->num_vin; vi++) {
        tx_out_set_null(&resolved[vi].out);
        resolved[vi].ok = sv_resolve(r, &tx->vin[vi].prevout,
                                     &resolved[vi].out);
        if (!resolved[vi].ok && first_unresolved == tx->num_vin)
            first_unresolved = vi;
        prevouts[vi].amount = resolved[vi].out.value;
        prevouts[vi].script = resolved[vi].out.script_pub_key.data;
        prevouts[vi].script_size = resolved[vi].out.script_pub_key.size;
    }
    bool ok = true;
    if (sv_ironwood_prevouts_incomplete(tx, first_unresolved)) {
        sv_write_prevout_unresolved(out, &tx->hash,
                                    (unsigned int)first_unresolved, height);
        ok = false;
    }
    for (size_t vi = 0; ok && vi < tx->num_vin; vi++)
        ok = sv_serial_input(tx, vi, &resolved[vi], prevouts, &txdata,
                             height, flags, branch_id, out);
    if (ok) ok = sv_ironwood_bundle(tx, branch_id, prevouts, out);
    free(resolved);
    free(prevouts);
    return ok;
}

static void sv_serial(const struct block *blk, int height, uint32_t flags,
                      uint32_t branch_id, const struct sv_resolvers *r,
                      struct script_verify_summary *out)
{
    for (size_t ti = 0; ti < blk->num_vtx; ti++) {
        const struct transaction *tx = &blk->vtx[ti];
        out->tx_count++;
        if (!transaction_is_coinbase(tx) &&
            !sv_serial_tx(tx, height, flags, branch_id, r, out))
            return;
    }
}

/* ── pool-parallel sweep ──────────────────────────────────────────────────── */

/* Below this many verify_script inputs, the per-block worker-pool fan costs
 * MORE than the serial sweep it would replace: vwp_pool_run_batch broadcasts
 * cv_take to EVERY worker (a thundering-herd wakeup of GetNumCores threads even
 * for a 1-input block), then blocks the drive on the cv_done join. During an
 * offline fold those wakeups also steal cores from the cross-height proof
 * lookahead workers (pv_lookahead). ZClassic history is dominated by light
 * blocks (coinbase + a single simple send), so folding sub-threshold blocks
 * serially keeps the drive's critical path off the pool for the common case.
 * The serial sweep IS the verdict reference the pool reduce reproduces, so this
 * is verdict-identical (pinned by test_validate_parallel_determinism). Default
 * 2 => only 0/1-input blocks skip the fan, which never regresses a multi-input
 * block. Env ZCL_SV_PARALLEL_MIN_INPUTS overrides (clamped). */
#define SV_PARALLEL_MIN_INPUTS_DEFAULT 2

#ifdef ZCL_TESTING
static _Atomic int g_sv_parallel_min_inputs_test = -1;   /* <0 = env/default */
void script_verify_set_parallel_min_inputs_for_test(int v)
{
    atomic_store(&g_sv_parallel_min_inputs_test, v);
}
#endif

static int sv_parallel_min_inputs(void)
{
#ifdef ZCL_TESTING
    int t = atomic_load(&g_sv_parallel_min_inputs_test);
    if (t >= 0)
        return t;
#endif
    const char *e = getenv("ZCL_SV_PARALLEL_MIN_INPUTS");
    if (e && e[0]) {
        long n = strtol(e, NULL, 10);
        if (n < 0) n = 0;
        if (n > 1000000) n = 1000000;
        return (int)n;
    }
    return SV_PARALLEL_MIN_INPUTS_DEFAULT;
}

struct sv_job {
    const struct transaction *tx;
    const struct precomputed_tx_data *txdata;
    const struct transaction_v6_prevout *prevouts;
    size_t prevout_count;
    size_t first_unresolved;
    struct tx_out prev;
    struct uint256 txid;
    unsigned int vi;
    int ti;                 /* owning tx index — reproduces serial tx_count */
    bool prevout_ok;        /* set in the serial build phase */
    bool precompute_oom;    /* the tx's precompute ran out of memory */
    /* result (only meaningful when prevout_ok) */
    bool verified;
    bool local_failure;     /* unverified because the check ran out of memory */
    ScriptError serror;
};

struct sv_ctx {
    uint32_t flags;
    uint32_t branch_id;
};

static void sv_worker(void *j, void *u)
{
    struct sv_job *job = j;
    struct sv_ctx *ctx = u;
    if (!job->prevout_ok || job->precompute_oom ||
        sv_ironwood_prevouts_incomplete(job->tx, job->first_unresolved))
        return;
    struct tx_sig_checker tsc;
    tx_sig_checker_init_full(&tsc, job->tx, job->vi, job->prev.value,
                             ctx->branch_id, job->txdata, job->prevouts,
                             job->prevout_count);
    struct sig_checker checker = tx_make_sig_checker(&tsc);
    ScriptError serror = SCRIPT_ERR_OK;
    int64_t cpu_started = clock_thread_cpu_ns();
    /* The count is per thread: only the worker that ran the check can see it
     * run out of memory, so the job carries the answer to the reduce. */
    uint64_t alloc_failures = zcl_alloc_failure_count();
    job->verified = verify_script(&job->tx->vin[job->vi].script_sig,
                                  &job->prev.script_pub_key, ctx->flags,
                                  &checker, ctx->branch_id, &serror);
    job->local_failure = !job->verified &&
        zcl_alloc_failure_count() != alloc_failures;
    int64_t cpu_ns = clock_thread_cpu_ns() - cpu_started;
    if (cpu_ns > 0)
        reducer_stage_profile_observe_us(REDUCER_PROFILE_SCRIPT_VALIDATE,
                                         RPF_VERIFY_SCRIPT_CPU_US,
                                         (uint64_t)cpu_ns / 1000u);
    job->serror = serror;
}

/* The shared script-verify pool: lazily started, stopped at shutdown. */
static struct vwp_pool g_sv_pool;
static pthread_mutex_t g_sv_pool_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_sv_pool_ready = false;
static bool g_sv_pool_failed = false;

static struct vwp_pool *sv_pool_get(void)
{
    int64_t started = platform_time_monotonic_us();
    pthread_mutex_lock(&g_sv_pool_lock);
    if (!g_sv_pool_ready && !g_sv_pool_failed) {
        if (vwp_pool_start(&g_sv_pool, sv_worker, 0))
            g_sv_pool_ready = true;
        else
            g_sv_pool_failed = true;
    }
    struct vwp_pool *p = g_sv_pool_ready ? &g_sv_pool : NULL;
    pthread_mutex_unlock(&g_sv_pool_lock);
    reducer_stage_profile_observe_us(REDUCER_PROFILE_SCRIPT_VALIDATE,
                                     RPF_POOL_SETUP_US,
                              (uint64_t)(platform_time_monotonic_us() - started));
    return p;
}

void script_verify_pool_shutdown(void)
{
    pthread_mutex_lock(&g_sv_pool_lock);
    if (g_sv_pool_ready) {
        vwp_pool_stop(&g_sv_pool);
        g_sv_pool_ready = false;
    }
    g_sv_pool_failed = false;
    pthread_mutex_unlock(&g_sv_pool_lock);
}

static void sv_parallel_build_jobs(const struct block *blk,
                                   const struct sv_resolvers *r,
                                   struct precomputed_tx_data *txdata_arr,
                                   struct sv_job *jobs,
                                   struct transaction_v6_prevout *prevouts)
{
    /* Build phase — SERIAL: precompute per-tx data + resolve prevouts in
     * (tx, vin) order so any in-order resolver dependency is preserved. */
    size_t k = 0;
    for (size_t ti = 0; ti < blk->num_vtx; ti++) {
        const struct transaction *tx = &blk->vtx[ti];
        if (transaction_is_coinbase(tx))
            continue;
        int64_t precompute_started = platform_time_monotonic_us();
        /* The count is per thread and this runs on the drive, so the jobs
         * carry the answer past the workers to the reduce. */
        uint64_t precompute_failures = zcl_alloc_failure_count();
        precompute_tx_data(tx, &txdata_arr[ti]);
        bool precompute_oom = zcl_alloc_failure_count() != precompute_failures;
        reducer_stage_profile_observe_us(REDUCER_PROFILE_SCRIPT_VALIDATE,
                                         RPF_TX_PRECOMPUTE_US,
                                  (uint64_t)(platform_time_monotonic_us() -
                                             precompute_started));
        size_t first = k;
        size_t first_unresolved = tx->num_vin;
        for (size_t vi = 0; vi < tx->num_vin; vi++) {
            struct sv_job *job = &jobs[k++];
            job->precompute_oom = precompute_oom;
            job->tx = tx;
            job->txid = tx->hash;
            job->vi = (unsigned int)vi;
            job->ti = (int)ti;
            tx_out_set_null(&job->prev);
            job->prevout_ok = sv_resolve(r, &tx->vin[vi].prevout, &job->prev);
            if (!job->prevout_ok && first_unresolved == tx->num_vin)
                first_unresolved = vi;
            if (job->prevout_ok)
                job->txdata = &txdata_arr[ti];
            prevouts[first + vi].amount = job->prev.value;
            prevouts[first + vi].script = job->prev.script_pub_key.data;
            prevouts[first + vi].script_size = job->prev.script_pub_key.size;
        }
        for (size_t vi = 0; vi < tx->num_vin; vi++) {
            jobs[first + vi].prevouts = &prevouts[first];
            jobs[first + vi].prevout_count = tx->num_vin;
            jobs[first + vi].first_unresolved = first_unresolved;
        }
    }
}

static void sv_parallel_reduce(const struct block *blk, struct sv_job *jobs,
                               size_t n_inputs, int height,
                               struct script_verify_summary *out)
{
    /* Reduce phase — SERIAL, in original order: reproduce the serial verdict,
     * first-failure, and reached-input counts exactly. */
    int64_t reduce_started = platform_time_monotonic_us();
    bool stopped = false;
    for (size_t i = 0; i < n_inputs && !stopped; i++) {
        struct sv_job *job = &jobs[i];
        /* Before the prevouts, as the serial sweep checks it. */
        if (job->precompute_oom) {
            out->tx_count = (size_t)job->ti + 1;
            sv_write_local_failure(out, &job->txid, job->vi);
            stopped = true;
            break;
        }
        if (job->vi == 0 &&
            sv_ironwood_prevouts_incomplete(job->tx, job->first_unresolved)) {
            struct sv_job *unresolved = &jobs[i + job->first_unresolved];
            out->tx_count = (size_t)job->ti + 1;
            sv_write_prevout_unresolved(out, &unresolved->txid,
                                        unresolved->vi, height);
            stopped = true;
            break;
        }
        if (!job->prevout_ok) {
            out->tx_count = (size_t)job->ti + 1;
            sv_write_prevout_unresolved(out, &job->txid, job->vi, height);
            stopped = true;
            break;
        }
        out->input_count++;
        if (job->verified) {
            out->inputs_verified++;
            continue;
        }
        out->tx_count = (size_t)job->ti + 1;
        if (job->local_failure) {
            sv_write_local_failure(out, &job->txid, job->vi);
            stopped = true;
            break;
        }
        out->inputs_failed++;
        sv_write_script_invalid(out, &job->txid, job->vi, job->serror, height);
        stopped = true;
    }
    if (!stopped)
        out->tx_count = blk->num_vtx;  /* clean sweep touched every tx */
    reducer_stage_profile_observe_us(REDUCER_PROFILE_SCRIPT_VALIDATE,
                                     RPF_ORDERED_REDUCTION_US,
                              (uint64_t)(platform_time_monotonic_us() -
                                         reduce_started));
}

/* Returns false if it could not run in parallel (alloc/pool failure); the
 * caller then falls back to the verdict-identical serial sweep. */
static bool sv_parallel(const struct block *blk, int height, uint32_t flags,
                        uint32_t branch_id, const struct sv_resolvers *r,
                        struct script_verify_summary *out)
{
    size_t n_inputs = 0;
    bool ironwood = false;
    for (size_t ti = 0; ti < blk->num_vtx; ti++) {
        const struct transaction *tx = &blk->vtx[ti];
        if (domain_consensus_signature_hash_version(tx) ==
            DOMAIN_CONSENSUS_SIGVERSION_IRONWOOD) ironwood = true;
        if (!transaction_is_coinbase(tx))
            n_inputs += tx->num_vin;
    }
    if (ironwood) return false;
    if (n_inputs == 0) {
        out->tx_count = blk->num_vtx;      /* no inputs: verdict trivially ok */
        return true;
    }
    /* Sub-threshold: fold serially (verdict-identical; see the threshold note
     * above). Returning false before touching `out` lets the caller run the
     * serial sweep exactly as the alloc/pool-failure fallback does. */
    if (n_inputs < (size_t)sv_parallel_min_inputs())
        return false;

    struct vwp_pool *pool = sv_pool_get();
    if (!pool)
        return false;

    struct precomputed_tx_data *txdata_arr =
        zcl_calloc(blk->num_vtx, sizeof(*txdata_arr), "sv txdata");
    struct sv_job *jobs = zcl_calloc(n_inputs, sizeof(*jobs), "sv jobs");
    struct transaction_v6_prevout *prevouts =
        zcl_calloc(n_inputs, sizeof(*prevouts), "sv prevout views");
    if (!txdata_arr || !jobs || !prevouts) {
        free(txdata_arr);
        free(jobs);
        free(prevouts);
        return false;
    }
    reducer_stage_profile_add(REDUCER_PROFILE_SCRIPT_VALIDATE,
                              RPF_JOB_ARRAY_ALLOCS, 3);
    reducer_stage_profile_add(REDUCER_PROFILE_SCRIPT_VALIDATE,
                              RPF_JOB_ARRAY_BYTES,
                              blk->num_vtx * sizeof(*txdata_arr) +
                              n_inputs * (sizeof(*jobs) + sizeof(*prevouts)));

    sv_parallel_build_jobs(blk, r, txdata_arr, jobs, prevouts);

    struct sv_ctx ctx = { .flags = flags, .branch_id = branch_id };
    uint64_t wake_us = 0, wait_us = 0;
    vwp_pool_run_batch_profiled(pool, jobs, sizeof(*jobs), (int)n_inputs, &ctx,
                                &wake_us, &wait_us);
    reducer_stage_profile_observe_us(REDUCER_PROFILE_SCRIPT_VALIDATE,
                                     RPF_POOL_WAKE_US, wake_us);
    reducer_stage_profile_observe_us(REDUCER_PROFILE_SCRIPT_VALIDATE,
                                     RPF_WORKER_WAIT_US, wait_us);

    sv_parallel_reduce(blk, jobs, n_inputs, height, out);

    free(txdata_arr);
    free(jobs);
    free(prevouts);
    return true;
}

void script_verify_params_for_height(int height, uint32_t *flags,
                                    uint32_t *branch_id)
{
    *flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    *branch_id = consensus_current_epoch_branch_id(
        height, &chain_params_get()->consensus);
}

void script_verify_block(const struct block *blk, int height,
                         script_validate_prevout_fn resolver_default,
                         void *resolver_default_user,
                         script_validate_prevout_fn override_prevout,
                         void *override_user,
                         bool parallel,
                         struct script_verify_summary *out)
{
    script_verify_summary_init(out);
    if (!blk) {
        out->ok = 0;
        out->internal_error = 1;
        snprintf(out->reason, sizeof(out->reason), "block_decode_failed");
        LOG_WARN("script_validate",
                 "[script_validate] block_decode_failed height=%d "
                 "(null/undecodable block body)", height);
        return;
    }

    uint32_t flags, branch_id;
    script_verify_params_for_height(height, &flags, &branch_id);

    struct script_validate_created_prevout_view view;
    script_validate_created_prevout_view_init(&view, height);
    struct sv_resolvers r;
    sv_resolvers_init(&r, resolver_default, resolver_default_user,
                      override_prevout, override_user, &view);

    if (parallel && sv_parallel(blk, height, flags, branch_id, &r, out))
        return;
    sv_serial(blk, height, flags, branch_id, &r, out);
}
