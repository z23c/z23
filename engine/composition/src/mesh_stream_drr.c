/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Byte scheduling for pull-based mesh DATA producers. The stream lane lock
 * owns every queue and cursor. One producer turn may pause the lane. */

#include "mesh_stream_drr.h"

#include <string.h>

#define SESSION_QUANTUM ((uint32_t)MESH_STREAM_PAYLOAD_MAX)
#define STREAM_INTERACTIVE_BURST SESSION_QUANTUM

struct stream_ready_queue {
    struct mesh_stream *head;
    struct mesh_stream *tail;
};

struct mesh_stream_drr {
    uint64_t generation;
    uint8_t transcript[32];
    size_t users;
    uint32_t interactive_burst_left;
    uint32_t session_deficit_bytes;
    bool session_turn_active;
    struct stream_ready_queue ready[2];
    struct mesh_stream_drr *next_ready;
};

static struct mesh_stream_drr g_sessions[MESH_STREAM_TABLE_MAX];
static struct mesh_stream_drr *g_ready_head;
static struct mesh_stream_drr *g_ready_tail;
static const struct mesh_stream *g_producer;
static uint32_t g_producer_remaining;

bool mesh_stream_drr_send_allowed(const struct mesh_stream *st, size_t payload_len)
{
    return g_producer != st || payload_len <= g_producer_remaining;
}

static unsigned stream_class(const struct mesh_stream *st)
{
    return st->send_service->priority == MESH_STREAM_PRIO_INTERACTIVE;
}

static struct mesh_stream_drr *stream_schedule(const struct mesh_stream *st)
{
    struct mesh_stream_drr *unused = NULL;
    for (size_t i = 0; i < MESH_STREAM_TABLE_MAX; i++) {
        struct mesh_stream_drr *session = &g_sessions[i];
        if (!session->users) {
            if (!unused)
                unused = session;
        } else if (session->generation == st->connection_generation &&
                   memcmp(session->transcript, st->transcript_hash, 32) == 0) {
            return session;
        }
    }
    /* A new stream always leaves a session slot available in this table. */
    if (unused) {
        unused->generation = st->connection_generation;
        memcpy(unused->transcript, st->transcript_hash, 32);
        unused->interactive_burst_left = STREAM_INTERACTIVE_BURST;
    }
    return unused;
}

static struct mesh_stream_drr *stream_attach(
    struct mesh_stream *st, const struct mesh_stream_service *service)
{
    if (!st->send_schedule) {
        struct mesh_stream_drr *session = stream_schedule(st);
        if (!session)
            return NULL;
        session->users++;
        st->send_schedule = session;
        st->send_service = service;
        st->quantum_bytes = (uint32_t)MESH_STREAM_PAYLOAD_MAX;
    }
    return st->send_schedule;
}

void mesh_stream_drr_sent(struct mesh_stream *st,
                          const struct mesh_stream_service *service, uint32_t payload_len)
{
    if (st == g_producer) {
        g_producer_remaining -= payload_len;
        st->deficit_bytes -= payload_len;
        st->send_schedule->session_deficit_bytes -= payload_len;
    }
    if (service->priority == MESH_STREAM_PRIO_INTERACTIVE) {
        struct mesh_stream_drr *session = stream_attach(st, service);
        if (session)
            session->interactive_burst_left = payload_len < session->interactive_burst_left
                ? session->interactive_burst_left - payload_len : 0;
    }
}

static void session_append(struct mesh_stream_drr *session)
{
    if (g_ready_tail)
        g_ready_tail->next_ready = session;
    else
        g_ready_head = session;
    g_ready_tail = session;
}

static void session_remove(struct mesh_stream_drr *session)
{
    struct mesh_stream_drr *prev = NULL;
    for (struct mesh_stream_drr *it = g_ready_head; it != session; it = it->next_ready)
        prev = it;
    if (prev)
        prev->next_ready = session->next_ready;
    else
        g_ready_head = session->next_ready;
    if (g_ready_tail == session)
        g_ready_tail = prev;
    session->next_ready = NULL;
}

static void producer_append(struct mesh_stream *st)
{
    struct mesh_stream_drr *session = st->send_schedule;
    struct stream_ready_queue *queue = &session->ready[stream_class(st)];
    if (!session->ready[0].head && !session->ready[1].head)
        session_append(session);
    if (queue->tail)
        queue->tail->send_ready_next = st;
    else
        queue->head = st;
    queue->tail = st;
    st->send_ready_queued = true;
}

static void producer_remove(struct mesh_stream *st)
{
    struct mesh_stream_drr *session = st->send_schedule;
    struct stream_ready_queue *queue = &session->ready[stream_class(st)];
    struct mesh_stream *prev = NULL;
    for (struct mesh_stream *it = queue->head; it != st; it = it->send_ready_next)
        prev = it;
    if (prev)
        prev->send_ready_next = st->send_ready_next;
    else
        queue->head = st->send_ready_next;
    if (queue->tail == st)
        queue->tail = prev;
    st->send_ready_next = NULL;
    st->send_ready_queued = false;
}

static void session_drop_if_empty(struct mesh_stream_drr *session)
{
    if (!session->ready[0].head && !session->ready[1].head) {
        session_remove(session);
        session->session_deficit_bytes = 0;
        session->session_turn_active = false;
    }
}

void mesh_stream_drr_ready(struct mesh_stream *st,
                           const struct mesh_stream_service *service)
{
    if (st->send_ready_queued || !service->on_send_ready)
        return;
    if (stream_attach(st, service))
        producer_append(st);
}

void mesh_stream_drr_detach(struct mesh_stream *st)
{
    struct mesh_stream_drr *session = st->send_schedule;
    st->deficit_bytes = 0;
    st->send_turn_active = false;
    if (!session)
        return;
    if (st->send_ready_queued) {
        producer_remove(st);
        session_drop_if_empty(session);
    }
    if (--session->users == 0)
        *session = (struct mesh_stream_drr){0};
    st->send_schedule = NULL;
    st->send_service = NULL;
}

static struct mesh_stream *next_producer(struct mesh_stream_drr *session)
{
    struct mesh_stream *interactive = session->ready[MESH_STREAM_PRIO_INTERACTIVE].head;
    struct mesh_stream *bulk = session->ready[MESH_STREAM_PRIO_BULK].head;
    if (interactive && (!bulk || session->interactive_burst_left))
        return interactive;
    return bulk;
}

static uint32_t producer_allowance(struct mesh_stream *st, bool interactive)
{
    if (!st->send_turn_active) {
        st->deficit_bytes += st->quantum_bytes;
        if (st->deficit_bytes > 2u * st->quantum_bytes)
            st->deficit_bytes = 2u * st->quantum_bytes;
        st->send_turn_active = true;
    }
    uint32_t allowance = st->deficit_bytes;
    struct mesh_stream_drr *session = st->send_schedule;
    if (interactive && session->ready[MESH_STREAM_PRIO_BULK].head) {
        uint32_t burst_left = session->interactive_burst_left;
        if (allowance > burst_left)
            allowance = burst_left;
    }
    return allowance < st->send_credit ? allowance : st->send_credit;
}

static void finish_producer(struct mesh_stream *st, enum mesh_stream_send_state state,
                            bool sent)
{
    if (state == MESH_STREAM_SEND_READY && sent && st->deficit_bytes)
        return;
    if (stream_class(st) == MESH_STREAM_PRIO_BULK && sent)
        st->send_schedule->interactive_burst_left = STREAM_INTERACTIVE_BURST;
    st->send_turn_active = state == MESH_STREAM_SEND_BLOCKED && st->deficit_bytes;
    if (state == MESH_STREAM_SEND_IDLE)
        st->deficit_bytes = 0;
    if (state != MESH_STREAM_SEND_READY) {
        producer_remove(st);
        session_drop_if_empty(st->send_schedule);
    } else if (st->send_ready_next) {
        /* This class still has a head, so requeue without unlinking its session. */
        producer_remove(st);
        producer_append(st);
    }
}

static bool run_producer(struct mesh_stream_drr *session, struct mesh_stream *st)
{
    bool interactive = stream_class(st) == MESH_STREAM_PRIO_INTERACTIVE;
    uint32_t allowance = producer_allowance(st, interactive);
    bool session_limited = allowance > session->session_deficit_bytes;
    if (session_limited)
        allowance = session->session_deficit_bytes;
    g_producer = st;
    g_producer_remaining = allowance;
    enum mesh_stream_send_state state = allowance
        ? st->send_service->on_send_ready(st, allowance, st->send_service->ctx)
        : MESH_STREAM_SEND_BLOCKED;
    g_producer = NULL;
    if (st->send_schedule != session)
        return true; /* the callback closed or released the stream */
    bool sent = g_producer_remaining < allowance;
    if (session_limited && !sent && state == MESH_STREAM_SEND_READY)
        return false; /* give this producer the next session quantum plus its remainder */
    if (interactive && !sent && state == MESH_STREAM_SEND_READY)
        session->interactive_burst_left = 0;
    finish_producer(st, state, sent);
    return sent || state != MESH_STREAM_SEND_READY;
}

bool mesh_stream_drr_turn(void)
{
    struct mesh_stream_drr *session = g_ready_head;
    if (!session || g_producer)
        return false;
    if (!session->session_turn_active) {
        if (session->session_deficit_bytes < SESSION_QUANTUM)
            session->session_deficit_bytes += SESSION_QUANTUM;
        session->session_turn_active = true;
    }
    /* CLOSE can detach the last stream while its producer is unlocked.
     * Keep this scheduler entry from being recycled during the turn. */
    session->users++;
    bool can_continue = run_producer(session, next_producer(session));
    if (g_ready_head == session && (!can_continue || !session->session_deficit_bytes)) {
        session->session_turn_active = false;
        if (session->next_ready) {
            session_remove(session);
            session_append(session);
        }
    }
    if (--session->users == 0)
        *session = (struct mesh_stream_drr){0};
    return g_ready_head != NULL;
}
