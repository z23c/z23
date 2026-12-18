/* purpose: schedule and service verified UTXO mirror rebuild jobs. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "platform/time_compat.h"
#include "services/utxo_mirror_sync_service.h"
#include "support/log_throttle.h"
#include "util/log_macros.h"
#include "util/parse_num.h"
#include <stdlib.h>
#include <string.h>

#define MIRROR_REWIND_WINDOW_MS INT64_C(60000)
#define MIRROR_FAILED_REBUILD_WINDOW_MS INT64_C(900000)

static bool mirror_retry_waiting(int64_t now, int64_t since, int64_t window)
{
    return since > 0 && (now < since || now - since < window);
}

struct zcl_result utxo_mirror_rewind_request_if_due(
    struct utxo_mirror_sync_service *svc)
{
    if (!atomic_load(&svc->thread_started) || atomic_load(&svc->stop_requested))
        return ZCL_OK;
    int64_t now = platform_time_monotonic_ms();
    if (now <= 0)
        return ZCL_ERR(-1, "rewind rebuild refused: monotonic clock unavailable");
    int64_t last = atomic_load(&svc->auto_rewind_last_ms);
    for (;;) {
        int64_t failed = atomic_load(&svc->rebuild_failed_ms);
        if (mirror_retry_waiting(now, last, MIRROR_REWIND_WINDOW_MS) ||
            mirror_retry_waiting(now, failed, MIRROR_FAILED_REBUILD_WINDOW_MS)) {
            /* Assumes one service instance: utxo_mirror_sync_thread is the only production caller. */
            static struct log_throttle throttle = LOG_THROTTLE_INIT;
            uint64_t reps = 0;
            if (log_throttle_should_emit(&throttle, 1, now / 1000, 60, &reps))
                LOG_WARN("utxo_mirror",
                         "rewind rebuild throttled; mirror remains quarantined (repeats=%llu)",
                         (unsigned long long)reps);
            return ZCL_OK;
        }
        if (atomic_compare_exchange_weak(&svc->auto_rewind_last_ms, &last, now))
            break;
    }
    int rc = utxo_mirror_rebuild_request(svc, NULL);
    if (rc != 0)
        (void)atomic_compare_exchange_strong(&svc->auto_rewind_last_ms, &now, last);
    if (rc < 0)
        return ZCL_ERR(-1, "rewind rebuild request failed");
    return ZCL_OK;
}
/* ── Operator rebuild job (runs on the mirror thread) ──────── */

int utxo_mirror_rebuild_request(struct utxo_mirror_sync_service *svc,
                                uint64_t *id_out)
{
    if (!svc || !atomic_load(&svc->thread_started) ||
        atomic_load(&svc->stop_requested))
        LOG_RETURN(-1, "utxo_mirror",
                   "rebuild_request: no running mirror thread to serve it");
    int rc = 0;
    pthread_mutex_lock(&svc->job_mutex);
    if (svc->job.state == UTXO_MIRROR_JOB_PENDING ||
        svc->job.state == UTXO_MIRROR_JOB_RUNNING) {
        rc = 1;
    } else {
        svc->job.id++;
        svc->job.state = UTXO_MIRROR_JOB_PENDING;
        svc->job.result = 0;
        svc->job.reason[0] = '\0';
    }
    if (id_out)
        *id_out = svc->job.id;
    pthread_mutex_unlock(&svc->job_mutex);
    return rc;
}

void utxo_mirror_rebuild_job_snapshot(struct utxo_mirror_sync_service *svc,
                                      struct utxo_mirror_rebuild_job *out)
{
    pthread_mutex_lock(&svc->job_mutex);
    *out = svc->job;
    pthread_mutex_unlock(&svc->job_mutex);
}

int utxo_mirror_rebuild_job_service(struct utxo_mirror_sync_service *svc)
{
    pthread_mutex_lock(&svc->job_mutex);
    bool pending = svc->job.state == UTXO_MIRROR_JOB_PENDING;
    if (pending)
        svc->job.state = UTXO_MIRROR_JOB_RUNNING;
    pthread_mutex_unlock(&svc->job_mutex);
    if (!pending)
        return 0;

    char reason[sizeof(svc->job.reason)] = "";
    int64_t rows = utxo_mirror_rebuild_now_reason(svc, reason, sizeof(reason));

    /* A failed transaction can spill dirty pages before rolling back. Pace
     * retries from completion so a slow scan cannot consume its own cooldown.
     * Authority and overlay refusals happen before opening the writer. */
    if (rows >= 0)
        atomic_store(&svc->rebuild_failed_ms, 0);
    else if (rows == UTXO_MIRROR_REBUILD_ERROR ||
             rows == UTXO_MIRROR_REBUILD_VERIFY_MISMATCH ||
             rows == UTXO_MIRROR_REBUILD_UNSETTLED)
        atomic_store(&svc->rebuild_failed_ms, platform_time_monotonic_ms());

    pthread_mutex_lock(&svc->job_mutex);
    svc->job.result = rows;
    memcpy(svc->job.reason, reason, sizeof(reason));
    svc->job.quarantined =
        atomic_load(&svc->mirror_health) == UTXO_MIRROR_QUARANTINED;
    svc->job.mirror_height = atomic_load(&svc->last_mirror_height);
    svc->job.state = UTXO_MIRROR_JOB_DONE;
    pthread_mutex_unlock(&svc->job_mutex);
    return 1;
}

void utxo_mirror_sync_init(struct utxo_mirror_sync_service *svc,
                           struct node_db *ndb)
{
    memset(svc, 0, sizeof(*svc));
    svc->ndb = ndb;
    atomic_store(&svc->thread_started, false);
    svc->ready = false;
    pthread_mutex_init(&svc->ready_mutex, NULL);
    pthread_cond_init(&svc->ready_cond, NULL);
    atomic_store(&svc->stop_requested, false);
    pthread_mutex_init(&svc->job_mutex, NULL);
    atomic_store(&svc->state, UTXO_MIRROR_SYNC_IDLE);
    atomic_store(&svc->mirror_health, UTXO_MIRROR_HEALTHY);
    atomic_store(&svc->quarantine_cause_state, UTXO_MIRROR_CAUSE_UNKNOWN);
    atomic_store(&svc->rebuilds_run, 0);
    atomic_store(&svc->delta_passes_run, 0);
    atomic_store(&svc->delta_rows_changed, 0);
    atomic_store(&svc->quarantines_total, 0);
    atomic_store(&svc->rows_written, 0);
    atomic_store(&svc->last_mirror_height, 0);
    atomic_store(&svc->last_frontier, 0);
    atomic_store(&svc->last_pass_unix, 0);
    atomic_store(&svc->last_error_unix, 0);
    atomic_store(&svc->last_quarantine_unix, 0);

    int tick = UTXO_MIRROR_SYNC_DEFAULT_TICK_SECONDS;
    const char *env = getenv("ZCL_UTXO_MIRROR_TICK_SECONDS");
    if (env && strspn(env, "+0123456789"))
        tick = zcl_env_positive_int("ZCL_UTXO_MIRROR_TICK_SECONDS", tick);
    svc->tick_seconds = tick;
}
