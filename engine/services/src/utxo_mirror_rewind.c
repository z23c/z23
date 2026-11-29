/* purpose: schedule and service verified UTXO mirror rebuild jobs. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "platform/time_compat.h"
#include "services/utxo_mirror_sync_service.h"
#include "support/log_throttle.h"
#include "util/log_macros.h"
#include <string.h>

#define MIRROR_REWIND_WINDOW_MS INT64_C(60000)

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
        if (last && (now < last || now - last < MIRROR_REWIND_WINDOW_MS)) {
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
