/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Admit game streams against local pairing identity and dispatch
 * the legacy roster service or the consent-based match protocol. */

#include "config/boot_mesh_game_local.h"
#include "config/mesh_stream.h"
#include "config/runtime.h"
#include "base/safe_alloc.h"
#include "models/mesh_pairing.h"
#include "net/noise_transport.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <stdlib.h>
#include <string.h>

enum { GAME_OBSERVED_HELLO = 2 };

struct game_observed_session {
    struct mesh_game_session base;
    uint64_t handle;
    uint8_t sender_zid[32];
    bool reserved_event;
    enum mesh_game_refusal refusal;
};

/* The existing dialer uses the base allocation and assigns a match ID
 * before opening. Inbound sessions use the extended allocation. */
static struct game_observed_session *game_observed(const struct mesh_stream *st)
{
    struct mesh_game_session *base = st->service_state;
    if (!base || (st->local_initiator && base->match_id))
        return NULL;
    struct game_observed_session *s = (struct game_observed_session *)base;
    return s->handle ? s : NULL;
}

static _Atomic uint64_t g_game_handle;
static zcl_once_t g_events_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_events_lock;
static struct mesh_game_event g_events[MESH_GAME_EVENTS_MAX];
static size_t g_events_head, g_events_count, g_events_reserved;

static void game_events_init(void)
{
    zcl_mutex_init(&g_events_lock);
}

static void game_publish_locked(const struct game_observed_session *s,
                                 const struct mesh_game_frame *frame,
                                 enum mesh_stream_refusal end)
{
    size_t tail = (g_events_head + g_events_count) % MESH_GAME_EVENTS_MAX;
    struct mesh_game_event *event = &g_events[tail];
    *event = (struct mesh_game_event){
        .handle = s->handle, .transport_end = end, .refusal = s->refusal,
    };
    memcpy(event->peer_zid, s->base.peer_zid, sizeof(event->peer_zid));
    if (frame)
        event->frame = *frame;
    g_events_count++;
}

/* Lock order is stream lane, then events. A session that published HELLO
 * keeps its terminal slot even when subsequent events fill the queue. */
static bool game_publish(struct game_observed_session *s,
                         const struct mesh_game_frame *frame,
                         enum mesh_stream_refusal end)
{
    bool terminal = !frame || frame->kind == MESH_GAME_KIND_MATCH_CLOSE;
    size_t needed = frame && frame->kind == MESH_GAME_KIND_HELLO ? 2u : 1u;
    zcl_mutex_lock(&g_events_lock);
    bool room = terminal ? s->reserved_event
                         : g_events_count + g_events_reserved + needed <=
                           MESH_GAME_EVENTS_MAX;
    if (room) {
        if (terminal) {
            s->reserved_event = false;
            g_events_reserved--;
        } else if (needed == 2u) {
            s->reserved_event = true;
            g_events_reserved++;
        }
        game_publish_locked(s, frame, end);
    }
    zcl_mutex_unlock(&g_events_lock);
    return room;
}
bool mesh_game_poll(struct mesh_game_event *out)
{
    if (!out || !zcl_once_call(&g_events_once, game_events_init))
        return false;
    zcl_mutex_lock(&g_events_lock);
    bool ready = g_events_count != 0;
    if (ready) {
        *out = g_events[g_events_head];
        g_events_head = (g_events_head + 1u) % MESH_GAME_EVENTS_MAX;
        g_events_count--;
    }
    zcl_mutex_unlock(&g_events_lock);
    return ready;
}

static bool game_reserve_terminal(struct game_observed_session *s)
{
    if (!zcl_once_call(&g_events_once, game_events_init))
        return false;
    zcl_mutex_lock(&g_events_lock);
    bool room = g_events_count + g_events_reserved < MESH_GAME_EVENTS_MAX;
    if (room) {
        g_events_reserved++;
        s->reserved_event = true;
    }
    zcl_mutex_unlock(&g_events_lock);
    return room;
}

static void game_cancel_reservation(void)
{
    zcl_mutex_lock(&g_events_lock);
    g_events_reserved--;
    zcl_mutex_unlock(&g_events_lock);
}

static enum mesh_stream_refusal game_open_refused(enum mesh_game_refusal reason,
                                                 uint8_t *reply, size_t cap,
                                                 size_t *reply_len)
{
    const char *text = mesh_game_refusal_string(reason);
    size_t len = strlen(text);
    if (len <= cap) {
        memcpy(reply, text, len);
        *reply_len = len;
    }
    if (reason == MESH_GAME_PEER_UNPAIRED)
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    if (reason == MESH_GAME_UNAVAILABLE)
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    return MESH_STREAM_REFUSED_MALFORMED;
}

static bool game_pairing_find(struct node_db *db, const uint8_t peer[32],
                              struct db_mesh_pairing *row)
{
    int64_t now = (int64_t)platform_time_wall_time_t();
    return db && db->open && db_mesh_pairing_find_live_noise_committed(db, peer, now, row) &&
           mesh_pairing_allows(row, MESH_PAIRING_CAP_STATUS_READ, now);
}

bool mesh_game_pairing_current(const struct mesh_game_session *s)
{
    struct db_mesh_pairing row;
    return game_pairing_find(s->local->ndb, s->stream->peer_static, &row) &&
           memcmp(s->peer_zid, row.peer_master_pubkey, 32) == 0;
}

static enum mesh_game_refusal game_open_identity(
    struct mesh_stream *st, const uint8_t *data, size_t len,
    struct db_mesh_pairing *row, struct mesh_game_frame *hello)
{
    if (!game_pairing_find(app_runtime_node_db(), st->peer_static, row))
        return MESH_GAME_PEER_UNPAIRED;
    if (mesh_game_parse(data, len, hello) != MESH_GAME_OK ||
        hello->kind != MESH_GAME_KIND_HELLO)
        return MESH_GAME_MALFORMED;
    if (memcmp(hello->body.hello.zid, row->peer_master_pubkey, 32))
        return MESH_GAME_HELLO_IDENTITY_MISMATCH;
    return MESH_GAME_OK;
}

static enum mesh_stream_refusal game_service_open(
    struct mesh_stream *st, const uint8_t *data, size_t len, uint8_t *reply,
    size_t cap, size_t *reply_len, void *ctx)
{
    (void)ctx;
    *reply_len = 0;
    bool active = len == GAME_HELLO_BYTES + 1u && data[GAME_HELLO_BYTES] == 1;
    bool observed = len == GAME_HELLO_BYTES + 1u &&
                    data[GAME_HELLO_BYTES] == GAME_OBSERVED_HELLO;
    struct db_mesh_pairing row;
    struct mesh_game_frame hello;
    enum mesh_game_refusal reason = game_open_identity(
        st, data, len - (size_t)(active || observed), &row, &hello);
    if (reason != MESH_GAME_OK)
        return game_open_refused(reason, reply, cap, reply_len);

    struct mesh_game_local *local = active ? mesh_game_local_current() : NULL;
    if (active && (!local || !atomic_load(&local->hosting) ||
                   atomic_exchange(&local->busy, true)))
        return game_open_refused(MESH_GAME_UNAVAILABLE, reply, cap, reply_len);
    struct game_observed_session *entry = zcl_calloc(1, sizeof(*entry), "mesh_game_session");
    if (!entry) {
        if (local)
            atomic_store(&local->busy, false);
        return game_open_refused(MESH_GAME_UNAVAILABLE, reply, cap, reply_len);
    }
    struct mesh_game_session *s = &entry->base;
    s->local = local;
    s->stream = st;
    memcpy(s->peer_zid, row.peer_master_pubkey, sizeof(s->peer_zid));
    if (observed) {
        entry->handle = atomic_fetch_add(&g_game_handle, 1u) + 1u;
        if (!game_publish(entry, &hello, MESH_STREAM_OK)) {
            free(entry);
            return MESH_STREAM_REFUSED_UNAVAILABLE;
        }
    }
    st->service_state = s;
    return MESH_STREAM_OK;
}

static enum mesh_game_refusal game_admit(struct mesh_game_session *s,
                                         const uint8_t sender_zid[32],
                                         const struct mesh_game_frame *frame)
{
    switch (frame->kind) {
    case MESH_GAME_KIND_ROSTER:
        if (s->phase != GAME_AWAIT_ROSTER)
            return MESH_GAME_SEQUENCE;
        if (memcmp(frame->body.roster.zid, sender_zid, 32) != 0)
            return MESH_GAME_ROSTER_IDENTITY_MISMATCH;
        s->phase = GAME_AWAIT_MATCH;
        return MESH_GAME_OK;
    case MESH_GAME_KIND_MATCH_OPEN:
        if (s->phase != GAME_AWAIT_MATCH)
            return MESH_GAME_SEQUENCE;
        s->declared_airships = frame->body.match_open.airships;
        s->phase = GAME_IN_MATCH;
        return MESH_GAME_OK;
    case MESH_GAME_KIND_MATCH_STATE:
        if (s->phase != GAME_IN_MATCH)
            return MESH_GAME_SEQUENCE;
        if (frame->body.match_state.airships > s->declared_airships)
            return MESH_GAME_STATE_OVERFLOW;
        return MESH_GAME_OK;
    case MESH_GAME_KIND_MATCH_CLOSE:
        if (s->phase != GAME_IN_MATCH)
            return MESH_GAME_SEQUENCE;
        s->phase = GAME_ENDED;
        return MESH_GAME_OK;
    case MESH_GAME_KIND_HELLO:
        /* HELLO is the OPEN payload and is never a DATA frame: a second
         * greeting mid-session is a second identity claim. */
        return MESH_GAME_SEQUENCE;
    }
    return MESH_GAME_UNKNOWN_KIND;
}

static void game_end(struct mesh_stream *st, enum mesh_game_refusal reason)
{
    struct game_observed_session *observed = game_observed(st);
    if (observed)
        observed->refusal = reason;
    const char *token = mesh_game_refusal_string(reason);
    LOG_INFO("net.mesh_game", "stream %llu ended: %s",
             (unsigned long long)st->id, token);
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE,
                      (const uint8_t *)token, strlen(token));
}

static enum mesh_game_refusal game_legacy_data(struct mesh_game_session *s,
                                               const uint8_t *data, size_t len)
{
    struct mesh_game_frame frame;
    enum mesh_game_refusal reason = mesh_game_parse(data, len, &frame);
    if (reason == MESH_GAME_OK)
        reason = game_admit(s, s->peer_zid, &frame);
    if (reason == MESH_GAME_OK && frame.kind == MESH_GAME_KIND_MATCH_CLOSE)
        game_end(s->stream, MESH_GAME_OK);
    return reason;
}

enum mesh_stream_refusal mesh_game_open(
    const struct noise_transport_snapshot *session,
    const struct mesh_game_hello *hello, uint64_t *handle_out)
{
    if (!session || !session->established || !hello || !handle_out)
        return MESH_STREAM_REFUSED_MALFORMED;
    struct db_mesh_pairing row;
    if (!game_pairing_find(app_runtime_node_db(), session->remote_static, &row))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;

    struct mesh_game_frame frame = { .kind = MESH_GAME_KIND_HELLO, .body.hello = *hello };
    uint8_t wire[GAME_HELLO_BYTES + 1];
    if (mesh_game_compose(&frame, wire, sizeof(wire)) != GAME_HELLO_BYTES)
        return MESH_STREAM_REFUSED_MALFORMED;
    wire[GAME_HELLO_BYTES] = GAME_OBSERVED_HELLO;

    struct game_observed_session *s = zcl_calloc(1, sizeof(*s), "mesh_game_observed");
    if (!s)
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    s->handle = atomic_fetch_add(&g_game_handle, 1u) + 1u;
    memcpy(s->base.peer_zid, row.peer_master_pubkey, sizeof(s->base.peer_zid));
    memcpy(s->sender_zid, hello->zid, sizeof(s->sender_zid));
    if (!game_reserve_terminal(s)) {
        free(s);
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    }

    uint64_t handle = s->handle;
    enum mesh_stream_refusal result = mesh_stream_open_bound(
        MESH_GAME_SERVICE_NAME, session->remote_static, session, 0, wire,
        sizeof(wire), &s->base, NULL);
    if (result == MESH_STREAM_OK)
        *handle_out = handle;
    else {
        game_cancel_reservation();
        free(s);
    }
    return result;
}

static bool game_observed_pairing(const struct mesh_stream *st,
                                  const struct game_observed_session *s)
{
    struct db_mesh_pairing row;
    return game_pairing_find(app_runtime_node_db(), st->peer_static, &row) &&
           !memcmp(row.peer_master_pubkey, s->base.peer_zid, sizeof(s->base.peer_zid));
}

struct game_send_request {
    uint64_t handle;
    const struct mesh_game_frame *frame;
    const uint8_t *wire;
    size_t len;
    enum mesh_game_refusal result;
};

static enum mesh_game_refusal game_send_frame(struct mesh_stream *st,
    struct game_observed_session *s, const struct game_send_request *req)
{
    if (!game_observed_pairing(st, s))
        return MESH_GAME_PEER_UNPAIRED;
    if (req->len > st->send_credit)
        return MESH_GAME_BACKPRESSURE;
    enum mesh_game_refusal reason = game_admit(&s->base, s->sender_zid, req->frame);
    if (reason == MESH_GAME_OK && !mesh_stream_send(st, req->wire, req->len))
        return MESH_GAME_UNAVAILABLE;
    return reason;
}

static bool game_send_visit(struct mesh_stream *st, void *ctx)
{
    struct game_send_request *req = ctx;
    struct game_observed_session *s = game_observed(st);
    if (!st->local_initiator || !s || s->handle != req->handle)
        return true;
    if (st->ended || s->base.phase == GAME_ENDED)
        return false;
    req->result = game_send_frame(st, s, req);
    if (req->result != MESH_GAME_OK && req->result != MESH_GAME_BACKPRESSURE)
        game_end(st, req->result);
    return false;
}

enum mesh_game_refusal mesh_game_send(uint64_t handle,
                                     const struct mesh_game_frame *frame)
{
    uint8_t wire[MESH_GAME_FRAME_MAX];
    size_t len = frame ? mesh_game_compose(frame, wire, sizeof(wire)) : 0;
    if (!len)
        return MESH_GAME_MALFORMED;
    if (frame->kind == MESH_GAME_KIND_ROSTER) {
        struct mesh_game_frame roster;
        enum mesh_game_refusal result = mesh_game_parse(wire, len, &roster);
        if (result != MESH_GAME_OK)
            return result;
    }
    struct game_send_request req = {
        .handle = handle, .frame = frame, .wire = wire, .len = len,
        .result = MESH_GAME_UNAVAILABLE,
    };
    mesh_stream_visit(MESH_GAME_SERVICE_NAME, game_send_visit, &req);
    return req.result;
}

static enum mesh_game_refusal game_observed_receive(struct mesh_stream *st,
    struct game_observed_session *s, const uint8_t *data, size_t len)
{
    if (st->local_initiator)
        return MESH_GAME_SEQUENCE;
    if (!game_observed_pairing(st, s))
        return MESH_GAME_PEER_UNPAIRED;
    struct mesh_game_frame frame;
    enum mesh_game_refusal reason = mesh_game_parse(data, len, &frame);
    if (reason == MESH_GAME_OK)
        reason = game_admit(&s->base, s->base.peer_zid, &frame);
    if (reason != MESH_GAME_OK)
        return reason;
    if (!game_publish(s, &frame, MESH_STREAM_OK))
        return MESH_GAME_UNAVAILABLE;
    if (frame.kind == MESH_GAME_KIND_MATCH_CLOSE)
        game_end(st, MESH_GAME_OK);
    else if (!mesh_stream_grant(st, (uint32_t)len))
        return MESH_GAME_UNAVAILABLE;
    return MESH_GAME_OK;
}

static void game_service_data(struct mesh_stream *st, const uint8_t *data,
                              size_t len, void *ctx)
{
    (void)ctx;
    struct mesh_game_session *s = st->service_state;
    if (!s || s->phase == GAME_ENDED) {
        game_end(st, MESH_GAME_SEQUENCE);
        return;
    }
    if (s->local && !mesh_game_pairing_current(s)) {
        game_end(st, MESH_GAME_PEER_UNPAIRED);
        return;
    }
    struct game_observed_session *observed = game_observed(st);
    if (observed) {
        enum mesh_game_refusal result = game_observed_receive(st, observed, data, len);
        if (result != MESH_GAME_OK)
            game_end(st, result);
        return;
    }
    enum mesh_game_refusal reason = s->local
        ? mesh_game_active_data(st, data, len) : game_legacy_data(s, data, len);
    if (reason != MESH_GAME_OK) {
        game_end(st, reason);
    } else if (!st->ended && s->local && len) {
        s->ungranted += (uint32_t)len;
        if (mesh_stream_grant_retryable(st, s->ungranted))
            s->ungranted = 0;
    }
}

static void game_observed_close(struct mesh_stream *st, struct game_observed_session *s,
    enum mesh_stream_refusal reason, const uint8_t *data, size_t len)
{
    static const char ok[] = "game_ok";
    bool accepted = st->remote_closed && s->base.phase == GAME_ENDED &&
                    reason == MESH_STREAM_CLOSED_BY_SERVICE && data &&
                    len == sizeof(ok) - 1u && !memcmp(data, ok, len);
    if (st->local_initiator && s->refusal == MESH_GAME_OK && !accepted)
        s->refusal = MESH_GAME_UNAVAILABLE;
    (void)game_publish(s, NULL, reason);
}

static void game_service_close(struct mesh_stream *st, enum mesh_stream_refusal reason,
                               const uint8_t *data, size_t len, void *ctx)
{
    (void)ctx;
    struct mesh_game_session *s = st->service_state;
    if (!s)
        return;
    struct game_observed_session *observed = game_observed(st);
    if (observed)
        game_observed_close(st, observed, reason, data, len);
    s->phase = GAME_ENDED;
    if (s->local)
        mesh_game_active_finish(st, data, len, mesh_stream_refusal_string(reason));
}

static void game_service_release(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    struct mesh_game_session *s = st->service_state;
    if (s && s->local)
        mesh_game_active_finish(st, NULL, 0, "game stream released");
    struct game_observed_session *observed = game_observed(st);
    if (observed && observed->reserved_event) {
        observed->refusal = MESH_GAME_UNAVAILABLE;
        (void)game_publish(observed, NULL, MESH_STREAM_ENDED_SHUTDOWN);
    }
    free(s);
    st->service_state = NULL;
}

static void game_local_open(struct mesh_stream *st)
{
    if (game_observed(st))
        return;
    if (!mesh_game_active_send_open(st))
        game_end(st, MESH_GAME_UNAVAILABLE);
}

static void game_service_tick(struct mesh_stream *st, int64_t now, void *ctx)
{
    (void)ctx;
    struct mesh_game_session *s = st->service_state;
    if (!s)
        return;
    if (s->local && !mesh_game_pairing_current(s)) {
        game_end(st, MESH_GAME_PEER_UNPAIRED);
        return;
    }
    if (s->ungranted && mesh_stream_grant_retryable(st, s->ungranted))
        s->ungranted = 0;
    if (!st->ended && s->local)
        mesh_game_active_tick(st, now);
}

bool boot_mesh_game_register_service(void)
{
    if (!zcl_once_call(&g_events_once, game_events_init))
        return false;
    const struct mesh_stream_service service = {
        .name = MESH_GAME_SERVICE_NAME,
        .required_pairing_capability = MESH_PAIRING_CAP_STATUS_READ,
        .outbound_pairing_capability = MESH_PAIRING_CAP_STATUS_READ,
        .priority = MESH_STREAM_PRIO_INTERACTIVE,
        .on_open = game_service_open,
        .on_local_open = game_local_open,
        .on_data = game_service_data,
        .on_tick = game_service_tick,
        .on_close = game_service_close,
        .on_release = game_service_release,
    };
    return mesh_stream_service_register(&service);
}

void boot_mesh_game_wire(struct boot_svc_ctx *svc)
{
    if (boot_mesh_game_register_service())
        mesh_game_local_wire(svc);
    else
        LOG_ERROR("net.mesh_game", "could not register game mesh service");
}

void boot_mesh_game_shutdown(void)
{
    mesh_game_local_shutdown();
    mesh_stream_service_unregister(MESH_GAME_SERVICE_NAME);
}
