/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: refusal token lookup and one-shot credit-wake tracking for
 * mesh_stream without polling-rate or window-size changes. */

#include "mesh_stream_internal.h"

#include "platform/clock.h"
#include "util/log_macros.h"

#include <stdatomic.h>

static _Atomic uint64_t g_credit_wakes;

/* One stable token per refusal, indexed by the enum. A value the table
 * does not name reads as "stream_malformed". */
static const char *const g_refusal_tokens[] = {
    [MESH_STREAM_OK] = "stream_ok",
    [MESH_STREAM_REFUSED_LINK_NOT_NOISE] = "stream_link_not_noise",
    [MESH_STREAM_REFUSED_PEER_UNPAIRED] = "stream_peer_unpaired",
    [MESH_STREAM_REFUSED_SERVICE_UNKNOWN] = "stream_service_unknown",
    [MESH_STREAM_REFUSED_CAP] = "stream_cap",
    [MESH_STREAM_REFUSED_CREDIT_EXCEEDED] = "stream_credit_exceeded",
    [MESH_STREAM_REFUSED_MALFORMED] = "stream_malformed",
    [MESH_STREAM_REFUSED_ID_PARITY] = "stream_id_parity",
    [MESH_STREAM_REFUSED_ID_IN_USE] = "stream_id_in_use",
    [MESH_STREAM_REFUSED_RATE] = "stream_open_rate",
    [MESH_STREAM_REFUSED_UNAVAILABLE] = "stream_unavailable",
    [MESH_STREAM_REFUSED_PEER_NOT_CONNECTED] = "stream_peer_not_connected",
    [MESH_STREAM_ENDED_IDLE] = "stream_idle_timeout",
    [MESH_STREAM_ENDED_SESSION_LOST] = "stream_session_lost",
    [MESH_STREAM_ENDED_SHUTDOWN] = "stream_shutdown",
    [MESH_STREAM_CLOSED_BY_SERVICE] = "stream_closed_by_service",
};

const char *mesh_stream_refusal_string(enum mesh_stream_refusal reason)
{
    size_t count = sizeof(g_refusal_tokens) / sizeof(g_refusal_tokens[0]);
    if ((size_t)reason < count && g_refusal_tokens[reason])
        return g_refusal_tokens[reason];
    return "stream_malformed";
}

void mesh_stream_arm_credit_wake(struct mesh_stream *st, uint32_t min_credit)
{
    if (!st || !st->used || st->ended || min_credit == 0) {
        if (st)
            st->credit_wake_min = 0;
        return;
    }
    if (min_credit > MESH_STREAM_INITIAL_WINDOW)
        min_credit = MESH_STREAM_INITIAL_WINDOW;
    st->credit_wake_min = (st->send_credit < min_credit) ? min_credit : 0u;
}

bool mesh_stream_wake_on_credit_locked(struct mesh_stream *st)
{
    if (!st || st->credit_wake_min == 0 ||
        st->send_credit < st->credit_wake_min)
        return false;
    st->credit_wake_min = 0;
    st->credit_wake_armed_ns = clock_now_monotonic_ns();
    atomic_fetch_add(&g_credit_wakes, 1);
    mesh_tunnel_credit_ready_locked(st);
    return true;
}

void mesh_stream_note_credit_send_locked(struct mesh_stream *st)
{
    if (!st || st->credit_wake_armed_ns <= 0)
        return;
    int64_t dt_ns = clock_now_monotonic_ns() - st->credit_wake_armed_ns;
    st->credit_wake_armed_ns = 0;
    uint64_t delay_us = dt_ns > 0 ? (uint64_t)(dt_ns / INT64_C(1000)) : 0u;
    st->credit_wake_samples++;
    st->credit_wake_delay_sum_us += delay_us;
    if (delay_us > st->credit_wake_delay_max_us)
        st->credit_wake_delay_max_us = delay_us;
}

void mesh_stream_clear_credit_wake_locked(struct mesh_stream *st)
{
    if (!st)
        return;
    st->credit_wake_min = 0;
    st->credit_wake_armed_ns = 0;
    if (st->credit_wake_samples > 0) {
        uint64_t avg_us =
            st->credit_wake_delay_sum_us / (uint64_t)st->credit_wake_samples;
        LOG_INFO("net.mesh_stream",
                 "stream=%llu credit_wake_samples=%u delay_avg_us=%llu "
                 "delay_max_us=%llu",
                 (unsigned long long)st->id, st->credit_wake_samples,
                 (unsigned long long)avg_us,
                 (unsigned long long)st->credit_wake_delay_max_us);
    }
}

#if defined(ZCL_TESTING) || defined(ZCL_FUZZ_SEAMS)
void mesh_stream_wake_test_reset(void)
{
    atomic_store(&g_credit_wakes, 0);
}

uint64_t mesh_stream_test_credit_wakes(void)
{
    return atomic_load(&g_credit_wakes);
}
#endif
