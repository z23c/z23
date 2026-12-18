/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#include "platform/time_compat.h"
#include "config/db_service.h"
#include "models/database.h"
#include "support/log_throttle.h"
#include "util/log_macros.h"
#include "util/thread_liveness.h"
#include "util/thread_registry.h"
#include "util/wal_checkpoint_stats.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int64_t db_service_now(void)
{
    return (int64_t)platform_time_wall_time_t();
}

static void db_service_reset_queue(struct db_service *svc)
{
    size_t i;

    if (!svc)
        return;
    for (i = 0; i < DB_SERVICE_QUEUE_CAP; ++i)
        svc->queue[i] = NULL;
    svc->queue_head = 0;
    svc->queue_tail = 0;
    svc->queue_count = 0;
}

static bool db_service_perform_job(struct db_service *svc,
                                   const struct db_service_job *job)
{
    struct node_db *ndb;

    if (!svc || !job)
        return false;
    ndb = svc->node_db;
    if (!ndb)
        return false;

    switch (job->type) {
    case DB_SERVICE_JOB_EXEC_SQL:
        return job->sql && node_db_exec(ndb, job->sql);
    case DB_SERVICE_JOB_NONE:
        return job->fn && job->fn(ndb, job->ctx);
    case DB_SERVICE_JOB_BEGIN:
        return node_db_begin(ndb);
    case DB_SERVICE_JOB_COMMIT:
        return node_db_commit(ndb);
    case DB_SERVICE_JOB_ROLLBACK:
        return node_db_rollback(ndb);
    case DB_SERVICE_JOB_FLUSH:
        return node_db_sync_flush(ndb);
    case DB_SERVICE_JOB_CLOSE:
        node_db_close(ndb);
        return true;
    case DB_SERVICE_JOB_STOP:
        return true;
    default:
        return false;
    }
}

static struct log_throttle g_foreign_txn_log = LOG_THROTTLE_INIT;

/* What recovery decided under the connection mutex, copied out so the log
 * lines are written after the mutex is released: a slow log sink must not
 * stall every node.db user (the 2026-11-16 host had a starved disk). */
struct db_service_recover_log {
    int job_type;
    int err;
    bool refused;          /* refusal line due (rate-limited) */
    unsigned long owner_tid;
    long long txn_age;
    unsigned long long reps;
    bool recovering;
    bool rollback_failed;
    char errmsg[256];      /* sqlite3_errmsg, copied while still locked */
};

/* A read transaction that node_db_begin* opened on ANOTHER thread belongs to
 * a live caller (2026-11-16: rolling it back made that caller's later
 * statements autocommit and its COMMIT fail "no transaction is active").
 * Refuse recovery so the job reports its original failure. Logged once per
 * owning transaction, then at most every 60 s with the refusal count, naming
 * the owner thread and the transaction's age so a real leak is visible. */
static bool db_service_txn_owned_elsewhere(struct node_db *ndb,
                                           struct db_service_recover_log *lg)
{
    struct node_db_tx_owner owner;
    uint64_t reps = 0;

    if (!node_db_tx_owner_get(ndb, &owner) ||
        pthread_equal(owner.thread, pthread_self()))
        return false;
    uint64_t key = ((uint64_t)(unsigned long)owner.thread * 31u) ^
                   (uint64_t)owner.since;
    if (key == LOG_THROTTLE_KEY_NONE)
        key = 0;
    if (log_throttle_should_emit(&g_foreign_txn_log, key, db_service_now(),
                                 60, &reps)) {
        lg->refused = true;
        lg->owner_tid = (unsigned long)owner.thread;
        lg->txn_age = (long long)owner.age_secs;
        lg->reps = (unsigned long long)reps;
    }
    return true;
}

static void db_service_recover_emit(const struct db_service_recover_log *lg)
{
    if (lg->refused)
        LOG_WARN("db_service",
                 "poisoned snapshot belongs to an open transaction of another "
                 "thread; not recovering: job_type=%d err=%d owner_tid=%lu "
                 "txn_age=%llds suppressed_repeats=%llu — the job fails; a "
                 "transaction that never ends is a leak in that thread",
                 lg->job_type, lg->err, lg->owner_tid, lg->txn_age, lg->reps);
    if (lg->recovering)
        LOG_WARN("db_service",
                 "recovering an outdated database view: job_type=%d err=%d — "
                 "closing an unfinished database read and retrying the "
                 "job once; no action is needed for this retry",
                 lg->job_type, lg->err);
    if (lg->rollback_failed)
        LOG_WARN("db_service", "could not close the unfinished database read: %s; check earlier database errors for the cause",
                 lg->errmsg);
}

/* Recover an explicit leaked read transaction only. Autocommit readers are
 * borrowed cursors: BUSY_SNAPSHOT/LOCKED does not establish abandonment.
 * sqlite3_reset restarts their next step rather than aborting it, so recovery
 * must leave them untouched and report the original job failure. Never touch
 * TXN_WRITE; its caller owns the multi-job write sequence. A read transaction
 * another thread opened with node_db_begin* is live, not leaked: left alone
 * too. Still recovered: a raw "BEGIN" (node_db_exec, no recorded owner) and a
 * transaction the worker thread itself opened. Runs with the connection mutex
 * held (see below); it only records the log lines in *lg. */
static bool db_service_recover_locked(struct node_db *ndb,
                                      struct db_service_recover_log *lg)
{
    int txn = sqlite3_txn_state(ndb->db, NULL);
    if (txn != SQLITE_TXN_READ)
        return false;
    if (!sqlite3_get_autocommit(ndb->db)) {
        if (db_service_txn_owned_elsewhere(ndb, lg))
            return false;
        lg->recovering = true;
        if (!node_db_rollback(ndb)) {
            lg->rollback_failed = true;
            snprintf(lg->errmsg, sizeof(lg->errmsg), "%s",
                     sqlite3_errmsg(ndb->db));
            return false;
        }
        return true;
    }
    return false;
}

/* The connection mutex (recursive under FULLMUTEX, taken before state_mutex
 * as node_db_lock_connection_and_state does) is held from the transaction
 * check through the owner lookup and the ROLLBACK. Without it the owner
 * could COMMIT after the check and BEGIN a new transaction that this
 * ROLLBACK would then end. It is taken only after the BUSY/LOCKED check,
 * where sqlite3_txn_state always took it: a job that failed for another
 * reason while its submitter holds the connection mutex (the rescan commit
 * try-lock refusal) must still return without waiting on that submitter.
 * Released before the caller retries the job, and before any log line is
 * written. */
static bool db_service_recover_poisoned_snapshot(struct db_service *svc,
                                                 const struct db_service_job *job)
{
    struct node_db *ndb = svc->node_db;

    if (!ndb || !ndb->db)
        return false;
    int err = sqlite3_extended_errcode(ndb->db);
    if ((err & 0xff) != SQLITE_BUSY && (err & 0xff) != SQLITE_LOCKED)
        return false;
    struct db_service_recover_log lg = {.job_type = (int)job->type, .err = err};
    sqlite3_mutex *conn = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(conn);
    bool retry = db_service_recover_locked(ndb, &lg);
    sqlite3_mutex_leave(conn);
    db_service_recover_emit(&lg);
    return retry;
}

struct db_service_batch_size_ctx {
    int batch_size;
    bool ok;
};

static bool db_service_set_sync_batch_size_write(struct node_db *ndb, void *ctx)
{
    struct db_service_batch_size_ctx *batch = ctx;

    if (!ndb || !batch)
        return false;
    node_db_set_sync_batch_size(ndb, batch->batch_size);
    batch->ok = true;
    return true;
}

static bool db_service_ibd_turbo_mode_write(struct node_db *ndb, void *ctx)
{
    bool *ok = ctx;

    if (!ndb)
        return false;
    if (ok)
        *ok = node_db_ibd_turbo_mode(ndb);
    return ok ? *ok : node_db_ibd_turbo_mode(ndb);
}

static bool db_service_normal_mode_write(struct node_db *ndb, void *ctx)
{
    bool *ok = ctx;

    if (!ndb)
        return false;
    if (ok)
        *ok = node_db_normal_mode(ndb);
    return ok ? *ok : node_db_normal_mode(ndb);
}

/* A checkpoint's two clocks, kept apart on purpose.
 *
 * db_service_wal_checkpoint() does NOT run the checkpoint on the calling
 * thread: it submits a synchronous job onto the single serialized writer
 * queue and blocks until the worker has run it. So a slow checkpoint has two
 * possible causes that call for opposite fixes — time spent QUEUED behind
 * other writes (fix: queue priority) and time spent INSIDE sqlite moving
 * frames to disk (fix: checkpoint cadence, or a slower cap). The two are
 * indistinguishable from the outside, which is why the stall reports could
 * never settle it. `submit_us` is stamped by the caller before it queues;
 * `start_us` and `end_us` by the worker around the checkpoint itself. */
struct db_service_ckpt_ctx {
    bool    ok;
    bool    shutdown;
    int64_t submit_us;
    int64_t start_us;
    int64_t end_us;
};

static bool db_service_wal_checkpoint_write(struct node_db *ndb, void *ctx)
{
    struct db_service_ckpt_ctx *c = ctx;

    if (!ndb)
        return false;
    if (!c)
        return node_db_wal_checkpoint(ndb);
    c->start_us = platform_time_monotonic_us();
    c->ok = c->shutdown
        ? node_db_wal_checkpoint_shutdown(ndb)
        : node_db_wal_checkpoint(ndb);
    c->end_us = platform_time_monotonic_us();
    return c->ok;
}

/* Supervisor liveness for the two DB-service threads (single global service,
 * so module-static children suffice). The worker is dormant-until-event (it
 * blocks on the queue condvar with no timeout), so it registers liveness-only
 * (deadline=0, no-progress=0): present in the tree and heartbeating per job,
 * never falsely flagged for legitimately idling. The WAL checkpointer wakes
 * every second (deadline=60 s); progress marker = checkpoint count, no-progress
 * gate disabled (checkpoints are 5 min apart and skip when the DB is closed).
 * See util/thread_liveness.h. */
static struct thread_liveness_child g_dbw_child  = { .id = SUPERVISOR_INVALID_ID };
static struct thread_liveness_child g_ckpt_child = { .id = SUPERVISOR_INVALID_ID };

static _Atomic int64_t g_dbw_jobs_done = 0;

/* Run one dequeued job to completion and release its submitter. Returns true
 * when it was the STOP job. A nested run (from inside a running worker job)
 * leaves worker_busy set: the enclosing job still owns the worker. */
static bool db_service_dispatch(struct db_service *svc,
                                struct db_service_job *job, bool nested)
{
    job->success = db_service_perform_job(svc, job);
    /* The direct worker-thread path in db_service_submit_job() skips this
     * on purpose: nested calls there run inside caller-owned sequences
     * that manage their own transactions. */
    if (!job->success &&
        db_service_recover_poisoned_snapshot(svc, job))
        job->success = db_service_perform_job(svc, job);
    /* Heartbeat onto the supervisor tree (atomic-only; zero behavior
     * change). Job count is the progress marker. */
    thread_liveness_beat(&g_dbw_child,
                         atomic_fetch_add(&g_dbw_jobs_done, 1) + 1);

    /* Capture before any free: the async branch frees `job`, so reading
     * job->type afterward for the STOP check would be a use-after-free. */
    bool is_stop = (job->type == DB_SERVICE_JOB_STOP);
    bool async = job->async;

    if (job->async) {
        if (job->free_ctx)
            job->free_ctx(job->ctx);
        free(job);
    }
    zcl_mutex_lock(&svc->queue_mutex);
    if (!nested)
        svc->worker_busy = false;
    if (!async) {
        job->done = true;
        zcl_cond_signal(&job->done_cond);
    }
    zcl_mutex_unlock(&svc->queue_mutex);
    return is_stop;
}

/* Pop the head job when it is a plain write function. Other job types
 * (BEGIN/COMMIT/CLOSE/STOP) belong to multi-job sequences or to shutdown and
 * stay queued for the worker loop. */
static struct db_service_job *db_service_pop_plain_job(struct db_service *svc)
{
    struct db_service_job *job = NULL;

    zcl_mutex_lock(&svc->queue_mutex);
    if (svc->queue_count > 0 && !svc->stop_requested &&
        svc->queue[svc->queue_head]->type == DB_SERVICE_JOB_NONE) {
        job = svc->queue[svc->queue_head];
        svc->queue[svc->queue_head] = NULL;
        svc->queue_head = (svc->queue_head + 1) % DB_SERVICE_QUEUE_CAP;
        svc->queue_count--;
        zcl_cond_broadcast(&svc->queue_cond);
    }
    zcl_mutex_unlock(&svc->queue_mutex);
    return job;
}

/* Pop the first queued plain write submitted bulk-safe, wherever it sits.
 * The ring closes over the gap so the order of the others is unchanged. */
static struct db_service_job *db_service_pop_bulk_safe_job(
    struct db_service *svc)
{
    struct db_service_job *job = NULL;

    zcl_mutex_lock(&svc->queue_mutex);
    for (size_t k = 0; !svc->stop_requested && k < svc->queue_count; k++) {
        size_t at = (svc->queue_head + k) % DB_SERVICE_QUEUE_CAP;
        struct db_service_job *cand = svc->queue[at];
        if (cand->type != DB_SERVICE_JOB_NONE || !cand->bulk_safe)
            continue;
        job = cand;
        for (size_t j = k; j + 1 < svc->queue_count; j++)
            svc->queue[(svc->queue_head + j) % DB_SERVICE_QUEUE_CAP] =
                svc->queue[(svc->queue_head + j + 1) % DB_SERVICE_QUEUE_CAP];
        svc->queue_tail =
            (svc->queue_tail + DB_SERVICE_QUEUE_CAP - 1) % DB_SERVICE_QUEUE_CAP;
        svc->queue[svc->queue_tail] = NULL;
        svc->queue_count--;
        zcl_cond_broadcast(&svc->queue_cond);
        break;
    }
    zcl_mutex_unlock(&svc->queue_mutex);
    return job;
}

static size_t db_service_run_queued(struct db_service *svc, bool bulk_safe)
{
    size_t ran = 0;

    if (!db_service_is_worker_thread(svc))
        return 0;
    while (ran < DB_SERVICE_QUEUE_CAP) {
        struct db_service_job *job = bulk_safe
            ? db_service_pop_bulk_safe_job(svc)
            : db_service_pop_plain_job(svc);
        if (!job)
            break;
        (void)db_service_dispatch(svc, job, true);
        ran++;
    }
    return ran;
}

size_t db_service_run_pending_bulk_safe(struct db_service *svc)
{
    return db_service_run_queued(svc, true);
}

size_t db_service_run_pending(struct db_service *svc)
{
    return db_service_run_queued(svc, false);
}

static void *db_service_worker_main(void *arg)
{
    struct db_service *svc = arg;

    while (true) {
        struct db_service_job *job = NULL;

        zcl_mutex_lock(&svc->queue_mutex);
        while (svc->queue_count == 0 && !svc->stop_requested)
            zcl_cond_wait(&svc->queue_cond, &svc->queue_mutex);

        if (svc->queue_count > 0) {
            job = svc->queue[svc->queue_head];
            svc->queue[svc->queue_head] = NULL;
            svc->queue_head =
                (svc->queue_head + 1) % DB_SERVICE_QUEUE_CAP;
            svc->queue_count--;
            svc->worker_busy = true;
            zcl_cond_broadcast(&svc->queue_cond);
        } else if (svc->stop_requested) {
            zcl_mutex_unlock(&svc->queue_mutex);
            break;
        }
        zcl_mutex_unlock(&svc->queue_mutex);

        if (!job)
            continue;

        if (db_service_dispatch(svc, job, false))
            break;
    }

    return NULL;
}

/* queue_mutex is held across admission, including any capacity wait. */
static bool db_service_admit_job_locked(struct db_service *svc,
                                        struct db_service_job *job)
{
    if (job->require_idle && (svc->worker_busy || svc->queue_count > 0))
        return false;
    while (!job->async && svc->queue_count >= DB_SERVICE_QUEUE_CAP &&
           !svc->stop_requested)
        zcl_cond_wait(&svc->queue_cond, &svc->queue_mutex);

    if (!svc->stop_requested && svc->queue_count < DB_SERVICE_QUEUE_CAP) {
        svc->queue[svc->queue_tail] = job;
        svc->queue_tail =
            (svc->queue_tail + 1) % DB_SERVICE_QUEUE_CAP;
        svc->queue_count++;
        zcl_cond_signal(&svc->queue_cond);
        return true;
    }
    return false;
}

static bool db_service_submit_job(struct db_service *svc,
                                  struct db_service_job *job)
{
    if (!svc || !job || !svc->started || !svc->worker_started)
        return false;
    if (db_service_is_worker_thread(svc))
        return db_service_perform_job(svc, job);

    /* A queued async job belongs to the worker, which may run and free it
     * as soon as queue_mutex is released: read `async` before queueing and
     * the verdict before unlocking, never `job` afterwards (11-02 ASan:
     * heap-use-after-free here; a stale false would make
     * db_service_enqueue_write free the job and its ctx a second time). */
    const bool async = job->async;
    zcl_mutex_lock(&svc->queue_mutex);
    bool queued = db_service_admit_job_locked(svc, job);

    while (queued && !async && !job->done)
        zcl_cond_wait(&job->done_cond, &svc->queue_mutex);

    if (queued && svc->queue_count < DB_SERVICE_QUEUE_CAP)
        zcl_cond_broadcast(&svc->queue_cond);

    const bool ok = async ? queued : (queued && job->success);
    zcl_mutex_unlock(&svc->queue_mutex);
    return ok;
}

static bool db_service_submit_simple_job(struct db_service *svc,
                                         enum db_service_job_type type,
                                         const char *sql)
{
    struct db_service_job job;

    memset(&job, 0, sizeof(job));
    job.type = type;
    job.sql = sql;
    zcl_cond_init(&job.done_cond);
    job.success = db_service_submit_job(svc, &job);
    zcl_cond_destroy(&job.done_cond);
    return job.success;
}

static bool db_service_open_query_db(struct db_service *svc)
{
    if (!svc || !svc->node_db || !svc->node_db->db)
        return false;

    /* Keep one SQLite handle for node.db. A lifetime secondary read-only
     * connection can hold WAL read locks across the process lifetime and
     * starve the serialized write worker on live nodes. The main handle is
     * opened FULLMUTEX and all hot statements are per-call or DB-service
     * serialized, so bounded health reads can safely share it. */
    svc->query_db = svc->node_db->db;
    svc->query_db_owned = false;
    return true;
}

static void db_service_close_query_db(struct db_service *svc)
{
    if (!svc || !svc->query_db)
        return;
    if (svc->query_db_owned)
        sqlite3_close(svc->query_db);
    svc->query_db = NULL;
    svc->query_db_owned = false;
}

void db_service_init(struct db_service *svc)
{
    if (!svc)
        return;
    memset(svc, 0, sizeof(*svc));
    zcl_mutex_init(&svc->queue_mutex);
    zcl_cond_init(&svc->queue_cond);
    db_service_reset_queue(svc);
}

bool db_service_attach(struct db_service *svc, struct node_db *node_db)
{
    if (!svc || !node_db)
        return false;
    svc->node_db = node_db;
    return true;
}

/* WAL checkpoint thread.
 *
 * sqlite3 autocheckpoint can be silently deferred when a long-running
 * reader holds the WAL open, leaving multi-GB
 * .db-wal files. The pthread below
 * forces SQLITE_CHECKPOINT_TRUNCATE every 5 minutes regardless of
 * autocheckpoint state. It uses the same node_db lock contract as
 * every other writer so it won't race with the worker thread. */

#define WAL_CHECKPOINT_INTERVAL_SECS 300

static void *db_service_ckpt_main(void *arg)
{
    struct db_service *svc = arg;
    int64_t ckpts = 0;
    while (true) {
        for (int slept = 0;
             slept < WAL_CHECKPOINT_INTERVAL_SECS && !svc->ckpt_stop_requested;
             slept++) {
            struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
            nanosleep(&ts, NULL);
            /* Heartbeat every second so the deadline gate stays honest
             * across the 5-min sleep between checkpoints (atomic-only). */
            thread_liveness_beat(&g_ckpt_child, ckpts);
        }
        if (svc->ckpt_stop_requested) break;

        struct node_db *ndb = svc->node_db;
        if (!ndb || !ndb->open) continue;
        /* Whatever this call does — drain, no-op, defer, or fail — the
         * outcome and the frame counts land in the process-wide checkpoint
         * ledger inside node_db_wal_checkpoint(), and the queue-wait /
         * execution split lands in db_service_wal_checkpoint(). This thread's
         * only remaining job is to say when the call did not complete; it is
         * the sole failure signal for the only checkpointer that runs on a
         * live node. */
        if (!db_service_wal_checkpoint(svc)) {
            LOG_WARN("db_service",
                     "[wal-checkpoint] periodic checkpoint did not complete "
                     "(db busy?) — see storage telemetry "
                     "wal_checkpoint_busy_total / wal_checkpoint_noop_total");
        } else {
            ckpts++;  /* progress marker advances on a real checkpoint */
        }
    }
    return NULL;
}

static bool db_service_start_impl(struct db_service *svc,
                                  bool start_checkpointer)
{
    if (!svc || !svc->node_db)
        return false;
    if (svc->started)
        return true;
    if (!db_service_open_query_db(svc))
        return false;
    svc->stop_requested = false;
    db_service_reset_queue(svc);
    // supervised:zcl_db_worker (thread_liveness_register below)
    if (thread_registry_spawn("zcl_db_worker", db_service_worker_main,
                                  svc, &svc->worker_thread) != 0) {
        db_service_close_query_db(svc);
        return false;
    }
    svc->worker_started = true;
    (void)thread_liveness_register(&g_dbw_child, "zcl_db_worker",
                                   /*deadline_secs=*/0,
                                   /*progress_quiet_us=*/0);

    /* Best-effort checkpointer; failure is non-fatal (autocheckpoint
     * still works in steady state, and the explicit fsync barrier in
     * chain_tip.c keeps tip durability independent). */
    svc->ckpt_stop_requested = false;
    // supervised:zcl_db_ckpt (thread_liveness_register below)
    if (start_checkpointer &&
        thread_registry_spawn("zcl_db_ckpt", db_service_ckpt_main,
                              svc, &svc->ckpt_thread) == 0) {
        svc->ckpt_started = true;
        (void)thread_liveness_register(&g_ckpt_child, "zcl_db_ckpt",
                                       /*deadline_secs=*/60,
                                       /*progress_quiet_us=*/0);
        wal_ckpt_stats_set_periodic_armed(true, "armed");
    } else if (start_checkpointer) {
        /* Declare it, do not leave it looking idle. A checkpointer that could
         * not start reads exactly like one with nothing to do unless the
         * difference is published. */
        wal_ckpt_stats_set_periodic_armed(false, "spawn_failed");
        LOG_WARN("db_service",
            "[wal-checkpoint] failed to start periodic checkpoint thread — "
            "the node.db WAL now has no periodic checkpoint");
    } else {
        wal_ckpt_stats_set_periodic_armed(false, "not_requested");
    }

    svc->started = true;
    svc->started_at = db_service_now();
    return true;
}

bool db_service_start(struct db_service *svc)
{
    return db_service_start_impl(svc, true);
}

#ifdef ZCL_TESTING
bool db_service_start_test_worker(struct db_service *svc)
{
    return db_service_start_impl(svc, false);
}
#endif

void db_service_stop(struct db_service *svc)
{
    if (!svc)
        return;
    if (svc->ckpt_started) {
        svc->ckpt_stop_requested = true;
        pthread_join(svc->ckpt_thread, NULL);
        svc->ckpt_started = false;
        thread_liveness_retire(&g_ckpt_child);
        wal_ckpt_stats_set_periodic_armed(false, "stopped");
    }
    if (svc->worker_started) {
        zcl_mutex_lock(&svc->queue_mutex);
        svc->stop_requested = true;
        zcl_cond_broadcast(&svc->queue_cond);
        zcl_mutex_unlock(&svc->queue_mutex);
        pthread_join(svc->worker_thread, NULL);
        svc->worker_started = false;
        thread_liveness_retire(&g_dbw_child);
    }
    svc->started = false;
    svc->stop_requested = false;
    db_service_reset_queue(svc);
    db_service_close_query_db(svc);
    svc->node_db = NULL;
}

struct node_db *db_service_node_db(struct db_service *svc)
{
    if (!svc || !svc->started)
        return NULL;
    return svc->node_db;
}

sqlite3 *db_service_query_db(struct db_service *svc)
{
    if (!svc || !svc->started)
        return NULL;
    return svc->query_db;
}

bool db_service_is_started(const struct db_service *svc)
{
    return svc && svc->started;
}

void db_service_get_status(const struct db_service *svc,
                           struct db_service_status *out)
{
    struct db_service_status empty = {0};

    if (!out)
        return;
    *out = empty;
    if (!svc)
        return;

    out->started = svc->started;
    out->worker_started = svc->worker_started;
    out->started_at = svc->started_at;

    zcl_mutex_lock((zcl_mutex_t *)&svc->queue_mutex);
    out->stop_requested = svc->stop_requested;
    out->queue_depth = svc->queue_count;
    zcl_mutex_unlock((zcl_mutex_t *)&svc->queue_mutex);
}

bool db_service_exec_write(struct db_service *svc, const char *sql)
{
    return db_service_submit_simple_job(svc, DB_SERVICE_JOB_EXEC_SQL, sql);
}

bool db_service_begin_write(struct db_service *svc)
{
    return db_service_submit_simple_job(svc, DB_SERVICE_JOB_BEGIN, NULL);
}

bool db_service_commit_write(struct db_service *svc)
{
    return db_service_submit_simple_job(svc, DB_SERVICE_JOB_COMMIT, NULL);
}

bool db_service_rollback_write(struct db_service *svc)
{
    return db_service_submit_simple_job(svc, DB_SERVICE_JOB_ROLLBACK, NULL);
}

bool db_service_flush_write(struct db_service *svc)
{
    return db_service_submit_simple_job(svc, DB_SERVICE_JOB_FLUSH, NULL);
}

bool db_service_close_write(struct db_service *svc)
{
    return db_service_submit_simple_job(svc, DB_SERVICE_JOB_CLOSE, NULL);
}

bool db_service_set_sync_batch_size(struct db_service *svc, int batch_size)
{
    struct db_service_batch_size_ctx ctx = {
        .batch_size = batch_size,
        .ok = false,
    };

    return db_service_run_write(svc, db_service_set_sync_batch_size_write, &ctx)
        && ctx.ok;
}

bool db_service_ibd_turbo_mode(struct db_service *svc)
{
    bool ok = false;

    return db_service_run_write(svc, db_service_ibd_turbo_mode_write, &ok) && ok;
}

bool db_service_normal_mode(struct db_service *svc)
{
    bool ok = false;

    return db_service_run_write(svc, db_service_normal_mode_write, &ok) && ok;
}

static bool db_service_wal_checkpoint_mode(struct db_service *svc, bool shutdown)
{
    struct db_service_ckpt_ctx c = {
        .ok = false,
        .shutdown = shutdown,
        .submit_us = platform_time_monotonic_us(),
        .start_us = 0,
        .end_us = 0,
    };
    bool ran = db_service_run_write(svc, db_service_wal_checkpoint_write, &c);

    /* Publish the split only when the worker actually reached the checkpoint;
     * a job that never ran has a queue wait but no execution time, and
     * recording a zero there would read as "the disk was instant". */
    if (!shutdown && c.start_us > 0 && c.end_us >= c.start_us)
        wal_ckpt_stats_note_periodic_timing(c.start_us - c.submit_us,
                                            c.end_us - c.start_us);
    return ran && c.ok;
}

bool db_service_wal_checkpoint(struct db_service *svc)
{
    return db_service_wal_checkpoint_mode(svc, false);
}

bool db_service_wal_checkpoint_shutdown(struct db_service *svc)
{
    return db_service_wal_checkpoint_mode(svc, true);
}

static bool db_service_run_write_mode(struct db_service *svc,
                                      db_service_write_fn fn,
                                      void *ctx, bool require_idle)
{
    struct db_service_job job;

    if (!fn)
        return false;

    memset(&job, 0, sizeof(job));
    job.type = DB_SERVICE_JOB_NONE;
    job.fn = fn;
    job.ctx = ctx;
    job.require_idle = require_idle;
    zcl_cond_init(&job.done_cond);
    job.success = db_service_submit_job(svc, &job);
    zcl_cond_destroy(&job.done_cond);
    return job.success;
}

bool db_service_run_write(struct db_service *svc,
                          db_service_write_fn fn, void *ctx)
{
    return db_service_run_write_mode(svc, fn, ctx, false);
}

bool db_service_try_run_write(struct db_service *svc,
                              db_service_write_fn fn, void *ctx)
{
    return db_service_run_write_mode(svc, fn, ctx, true);
}

static bool db_service_enqueue_write_mode(struct db_service *svc,
                                           db_service_write_fn fn, void *ctx,
                                           db_service_free_fn free_ctx,
                                           bool bulk_safe)
{
    struct db_service_job *job;
    bool queued;

    /* Ownership of `ctx` transfers here on EVERY path, so a caller never has
     * to work out which refusal it is looking at. Three of these returns used
     * to drop it silently while a fourth freed it, which is how a caller ended
     * up freeing a pointer this function had already released. */
    if (!fn) {
        if (free_ctx)
            free_ctx(ctx);
        return false;
    }
    if (!svc || !svc->started || !svc->worker_started) {
        if (free_ctx)
            free_ctx(ctx);
        return false;
    }
    if (db_service_is_worker_thread(svc)) {
        bool ok = fn(svc->node_db, ctx);
        if (free_ctx)
            free_ctx(ctx);
        return ok;
    }

    job = malloc(sizeof(*job)); /* raw-alloc-ok:db-service-owns-heap-job */
    if (!job) {
        if (free_ctx)
            free_ctx(ctx);
        return false;
    }
    memset(job, 0, sizeof(*job));
    job->type = DB_SERVICE_JOB_NONE;
    job->fn = fn;
    job->ctx = ctx;
    job->free_ctx = free_ctx;
    job->async = true;
    job->bulk_safe = bulk_safe;
    queued = db_service_submit_job(svc, job);
    if (!queued) {
        if (free_ctx)
            free_ctx(ctx);
        free(job);
    }
    return queued;
}

bool db_service_enqueue_write(struct db_service *svc, db_service_write_fn fn,
                              void *ctx, db_service_free_fn free_ctx)
{
    return db_service_enqueue_write_mode(svc, fn, ctx, free_ctx, false);
}

bool db_service_enqueue_write_bulk_safe(struct db_service *svc,
                                        db_service_write_fn fn, void *ctx,
                                        db_service_free_fn free_ctx)
{
    return db_service_enqueue_write_mode(svc, fn, ctx, free_ctx, true);
}

bool db_service_is_worker_thread(const struct db_service *svc)
{
    if (!svc || !svc->started || !svc->worker_started)
        return false;
    return pthread_equal(pthread_self(), svc->worker_thread) != 0;
}
