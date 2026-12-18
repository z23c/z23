/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Proves the multiplexed stream primitive over a two-peer loopback: two
 * real p2p nodes, one at each end of the shared fixture's in-process Noise
 * pair, with the production encoder sealing every frame and the production
 * decoder opening it — only the socket is elided. Covers the open/data/
 * window/close round trip, the credit window stopping a sender until a
 * WINDOW arrives, close freeing the slot, the per-peer cap and the OPEN
 * cadence, supervised session-loss handling, the session a stream is bound to
 * when a peer holds several, and the named refusals for an
 * unknown service, an unpaired peer and a link that is not Noise. Every
 * refusal is checked by name on the wire, because a stream that fails open
 * would hand a stranger a service.
 */

#include "test/test_core.h"

#include "config/boot_internal.h"
#include "config/mesh_stream.h"
#include "../../../engine/composition/src/mesh_stream_internal.h"
#include "../../../engine/composition/src/boot_mesh_status_internal.h"
#include "config/runtime.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_stream_loopback.h"
#include "test/mesh_term_fixture.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "chain/chainparams.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "net/protocol.h"
#include "net/v2_identity.h"
#include "platform/clock.h"
#include "platform/private_directory.h"
#include "services/mesh_buffer_budget.h"
#include "services/p2p_node_noise.h"
#include "util/supervisor.h"
#include "vcs/zcode_dht_service.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test/mesh_stream_cases.h"


/* ── A test service: the whole contract a service implements ─────────── */

struct stream_test_session {
    uint64_t id;
    size_t received;
};

size_t g_opens;
size_t g_closes;
size_t g_releases;
static size_t g_data_frames;
static size_t g_data_bytes;
enum mesh_stream_refusal g_last_close;
static uint8_t g_big[STREAM_TEST_WINDOW];

/* A WINDOW arrives at the start of each possible bulk callback in turn.
 * Measure completed bulk callbacks until dispatch. Each represents 250 us
 * of virtual service time. No scheduler sleeps or wall-clock thresholds. */
enum { QOS_BULK = 8, QOS_SAMPLES = 128, QOS_BYTES = 1024 };

struct stream_qos {
    const struct stream_test_link *link;
    unsigned pass, turns, arrival, samples;
    unsigned delay[QOS_BULK + 1];
    unsigned bytes[QOS_BULK];
    bool waiting, failed, revoke, released;
    unsigned interactive_ticks, pair_mask, first_id;
    bool dual, pin_refill;
    struct mesh_stream *interactive;
    const struct mesh_stream_service *service;
    struct mesh_buffer_budget *budget;
    struct mesh_buffer_lease lease;
};

static void stream_qos_interactive(struct mesh_stream *st, int64_t now, void *ctx)
{
    (void)now;
    struct stream_qos *q = ctx;
    q->interactive_ticks++;
    if (st->id >= 50) /* idle interactive peers filling the tick budget */
        return;
    if (st->id == 2u * QOS_BULK)
        q->interactive = st;
    if (!st->send_credit)
        return;
    if (st->send_credit != 1 || !mesh_stream_send(st, g_big, 1) || st->send_credit)
        q->failed = true;
    if (q->pin_refill) {
        mesh_stream_io_pin(st);
        q->pin_refill = false;
    }
    if (!q->waiting)
        return;
    if (q->dual) {
        unsigned bit = st->id == 2u * QOS_BULK ? 1u : 2u;
        if (q->turns != q->arrival + 1u)
            q->failed = true;
        if (!q->pair_mask)
            q->first_id = (unsigned)st->id;
        q->pair_mask |= bit;
        if (q->pair_mask != 3u)
            return;
    }
    unsigned delay = q->turns - q->arrival;
    if (delay > QOS_BULK)
        q->failed = true;
    else
        q->delay[delay]++;
    q->samples++;
    q->waiting = false;
}

static void stream_qos_close(struct mesh_stream *st, enum mesh_stream_refusal reason,
                             const uint8_t *payload, size_t len, void *ctx)
{
    (void)payload;
    (void)len;
    struct stream_qos *q = ctx;
    if (q->revoke && st == q->interactive) {
        if (!q->waiting || q->turns != q->arrival + 1u || !st->ended ||
            st->send_credit || st->recv_credit || st->send_schedule ||
            reason != MESH_STREAM_REFUSED_PEER_UNPAIRED ||
            st->end_reason != reason || q->released)
            q->failed = true;
        q->released = mesh_buffer_budget_release_all(q->budget, &q->lease).ok;
    }
}

/* Recheck the service grant while the WINDOW refill is pending. */
static void stream_qos_revoke(struct stream_qos *q, int64_t now)
{
    mesh_stream_io_relock();
    struct mesh_stream *st = q->interactive;
    struct db_mesh_pairing row;
    struct node_db *db = app_runtime_node_db();
    if (!st || st->send_credit != 1 ||
        !mesh_stream_peer_pairing_allows(q->service, now, st->peer_static) ||
        !db_mesh_pairing_find_live_noise(db, st->peer_static, now, &row) ||
        !db_mesh_pairing_revoke(db, row.pairing_id, now) ||
        mesh_stream_peer_pairing_allows(q->service, now, st->peer_static)) {
        q->failed = true;
        mesh_stream_io_unlock();
        return;
    }
    mesh_stream_io_unlock();
}

static void stream_qos_bulk(struct mesh_stream *st, int64_t now, void *ctx)
{
    struct stream_qos *q = ctx;
    unsigned i = (unsigned)(st->id / 2u);
    if (i >= QOS_BULK) {
        q->failed = true;
        return;
    }
    if (q->pass < QOS_SAMPLES && i == q->pass % QOS_BULK) {
        uint8_t window[32];
        size_t len = stream_test_window_frame(2u * QOS_BULK, 1, window, sizeof(window));
        if (q->waiting)
            q->failed = true;
        q->arrival = q->turns;
        q->waiting = true;
        mesh_stream_io_pin(st);
        mesh_stream_io_unlock();
        if (!len || !mesh_stream_frame(q->link->mp, q->link->node, window, len, NULL))
            q->failed = true;
        if (q->dual) {
            len = stream_test_window_frame(2u * QOS_BULK + 2u, 1, window, sizeof(window));
            if (!len || !mesh_stream_frame(q->link->mp, q->link->node, window, len, NULL))
                q->failed = true;
        }
        if (q->revoke)
            stream_qos_revoke(q, now);
        mesh_stream_io_relock();
        mesh_stream_io_unpin(st);
    }
    if (!mesh_stream_send(st, g_big, QOS_BYTES))
        q->failed = true;
    q->turns++;
    q->bytes[i] += QOS_BYTES;
    if (st->send_credit != MESH_STREAM_INITIAL_WINDOW - q->bytes[i] ||
        st->recv_credit != MESH_STREAM_INITIAL_WINDOW)
        q->failed = true;
}

/* Refill the same two slots in fixed order. First choice must rotate. */
static bool stream_qos_pair(struct stream_qos *q, const struct noise_transport_snapshot *snap,
                            const char *name)
{
    if (!mesh_stream_test_inject(name, snap->remote_static, snap->transcript_hash,
            snap->connection_generation, true, 2u * QOS_BULK + 2u, 1, NULL))
        return false;
    q->dual = true;
    for (q->pass = 0; q->pass < QOS_BULK; q->pass++) {
        unsigned previous = q->first_id;
        q->pair_mask = 0;
        if (mesh_stream_test_pump_tick() || q->failed || q->waiting ||
            q->pair_mask != 3u || q->first_id == previous ||
            q->turns != (QOS_SAMPLES + 2u + q->pass) * QOS_BULK)
            return false;
        mesh_loop_discard(q->link->node, q->link->queue, q->link->peer_transport);
    }
    q->dual = false;
    return true;
}

static int stream_test_outside_pump(const struct stream_test_link *link)
{
    int failures = 0;
    struct boot_svc_ctx *svc = mesh_stream_test_context();
    struct stream_qos q = {.link = link};
    const struct mesh_stream_service interactive = {
        .name = "qos_interactive", .priority = MESH_STREAM_PRIO_INTERACTIVE,
        .on_tick = stream_qos_interactive, .ctx = &q,
    };
    TEST("mesh stream: unarmed interactive WINDOW wakes the idle pump immediately") {
        mesh_stream_test_reset();
        mesh_stream_test_bind(NULL);
        mesh_stream_wire(svc);
        struct noise_transport_snapshot snap;
        ASSERT(p2p_node_noise_snapshot(link->node, &snap));
        ASSERT(mesh_stream_service_register(&interactive));
        ASSERT(mesh_stream_test_inject(interactive.name, snap.remote_static,
            snap.transcript_hash, snap.connection_generation, true, 2u * QOS_BULK, 1u, NULL));
        ASSERT(!mesh_stream_test_pump_tick());
        ASSERT(q.interactive && !q.failed);
        ASSERT(!q.interactive->send_credit && !q.interactive->credit_wake_min);
        /* Run only requested ticks, without a periodic supervisor sweep. */
        supervisor_run_due_ticks_for_testing();
        ASSERT_EQ(q.interactive_ticks, 1u);
        uint8_t window[32];
        size_t len = stream_test_window_frame(2u * QOS_BULK, 1, window, sizeof(window));
        ASSERT(len && mesh_stream_frame(link->mp, link->node, window, len, NULL));
        ASSERT_EQ(q.interactive->send_credit, 1u);
        ASSERT_EQ(mesh_stream_test_credit_wakes(), UINT64_C(0));
        supervisor_run_due_ticks_for_testing();
        ASSERT_EQ(q.interactive_ticks, 2u);
        ASSERT(!q.failed && !q.interactive->send_credit);
        supervisor_run_due_ticks_for_testing();
        ASSERT_EQ(q.interactive_ticks, 2u);
        mesh_stream_io_relock();
        mesh_stream_io_pin(q.interactive);
        mesh_stream_io_unlock();
        bool received = mesh_stream_frame(link->mp, link->node, window, len, NULL);
        supervisor_run_due_ticks_for_testing();
        bool more = mesh_stream_test_pump_tick();
        mesh_stream_io_relock();
        mesh_stream_io_unpin(q.interactive);
        mesh_stream_io_unlock();
        ASSERT(received && !more && q.interactive_ticks == 2u && q.interactive->send_credit == 1u);
        supervisor_run_due_ticks_for_testing();
        ASSERT(q.interactive_ticks == 3u && !q.failed && !q.interactive->send_credit);
        supervisor_run_due_ticks_for_testing();
        ASSERT_EQ(q.interactive_ticks, 3u);
        PASS();
    }
_test_next:
    mesh_stream_shutdown();
    mesh_stream_service_unregister(interactive.name);
    mesh_stream_test_bind(svc);
    mesh_loop_discard(link->node, link->queue, link->peer_transport);
    return failures;
}

static int stream_test_during_pump(const struct stream_test_link *link, bool pinned)
{
    int failures = 0;
    struct boot_svc_ctx *svc = mesh_stream_test_context();
    struct stream_qos q = {.link = link, .pin_refill = pinned};
    const struct mesh_stream_service bulk = {
        .name = "qos_bulk", .on_tick = stream_qos_bulk, .ctx = &q,
    };
    const struct mesh_stream_service interactive = {
        .name = "qos_interactive", .priority = MESH_STREAM_PRIO_INTERACTIVE,
        .on_tick = stream_qos_interactive, .ctx = &q,
    };
    TEST(pinned ? "mesh stream: final unpin wakes a deferred WINDOW exactly once" :
                  "mesh stream: WINDOW consumed during a supervisor tick leaves no extra tick") {
        mesh_stream_test_reset();
        mesh_stream_test_bind(NULL);
        mesh_stream_wire(svc);
        struct noise_transport_snapshot snap;
        ASSERT(p2p_node_noise_snapshot(link->node, &snap));
        ASSERT(mesh_stream_service_register(&interactive));
        ASSERT(mesh_stream_service_register(&bulk));
        ASSERT(mesh_stream_test_inject(interactive.name, snap.remote_static,
            snap.transcript_hash, snap.connection_generation, true, 2u * QOS_BULK, 1u, NULL));
        ASSERT(mesh_stream_test_inject(bulk.name, snap.remote_static,
            snap.transcript_hash, snap.connection_generation, true, 0, MESH_STREAM_INITIAL_WINDOW, NULL));
        /* Drain one byte, then refill it inside bulk callback zero. */
        mesh_stream_request_tick();
        supervisor_run_due_ticks_for_testing();
        if (pinned) {
            q.pass = QOS_SAMPLES; /* No new WINDOW on the resumed bulk turn. */
            supervisor_run_due_ticks_for_testing();
            bool deferred = q.waiting && q.turns == 1u && q.interactive_ticks == 1u;
            mesh_stream_io_relock();
            if (q.interactive && q.interactive->io_inflight)
                mesh_stream_io_unpin(q.interactive);
            mesh_stream_io_unlock();
            ASSERT(deferred);
            supervisor_run_due_ticks_for_testing();
        }
        ASSERT(!q.failed && !q.waiting && q.interactive);
        ASSERT_EQ(q.interactive->send_credit, 0u);
        ASSERT_EQ(q.samples, 1u);
        ASSERT_EQ(q.turns, pinned ? 2u : 1u);
        ASSERT_EQ(q.interactive_ticks, 2u);
        supervisor_run_due_ticks_for_testing();
        ASSERT_EQ(q.turns, pinned ? 2u : 1u);
        ASSERT_EQ(q.interactive_ticks, 2u);
        PASS();
    }
_test_next:
    mesh_stream_shutdown();
    mesh_stream_service_unregister(bulk.name);
    mesh_stream_service_unregister(interactive.name);
    mesh_stream_test_bind(svc);
    mesh_loop_discard(link->node, link->queue, link->peer_transport);
    return failures;
}

static int stream_test_qos(const struct stream_test_link *link)
{
    int failures = 0;
    struct stream_qos q = {.link = link};
    struct mesh_buffer_budget budget = {0};
    const struct mesh_stream_service bulk = {
        .name = "qos_bulk", .on_tick = stream_qos_bulk, .ctx = &q,
    };
    const struct mesh_stream_service interactive = {
        .name = "qos_interactive", .priority = MESH_STREAM_PRIO_INTERACTIVE,
        .required_pairing_capability = MESH_PAIRING_CAP_TERMINAL_EXEC,
        .on_close = stream_qos_close,
        .on_tick = stream_qos_interactive, .ctx = &q,
    };
    TEST("mesh stream: WINDOW dispatch under continuous bulk load") {
        mesh_stream_test_reset();
        struct noise_transport_snapshot snap;
        ASSERT(p2p_node_noise_snapshot(link->node, &snap));
        ASSERT(mesh_stream_service_register(&bulk));
        ASSERT(mesh_stream_service_register(&interactive));
        for (unsigned i = 0; i <= QOS_BULK; i++)
            ASSERT(mesh_stream_test_inject(i == QOS_BULK ? interactive.name : bulk.name,
                snap.remote_static, snap.transcript_hash, snap.connection_generation,
                true, 2u * i, i == QOS_BULK ? 1u : MESH_STREAM_INITIAL_WINDOW, NULL));

        unsigned received[QOS_BULK + 1] = {0};
        for (q.pass = 0; q.pass <= QOS_SAMPLES; q.pass++) {
            ASSERT(!mesh_stream_test_pump_tick());
            ASSERT(!q.failed);
            bool more;
            do {
                uint8_t frame[MESH_LOOP_WIRE_MAX], kind;
                uint64_t id;
                size_t n = mesh_loop_take(link->node, link->queue, link->peer_transport,
                                          frame, sizeof(frame), &more);
                if (!more)
                    break;
                ASSERT(mesh_stream_test_read_header(frame, n, &kind, &id));
                ASSERT_EQ(kind, MESH_STREAM_KIND_DATA);
                ASSERT(id <= 2u * QOS_BULK && !(id & 1u));
                size_t header = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 2u;
                ASSERT_EQ(n, header + (id == 2u * QOS_BULK ? 1u : QOS_BYTES));
                received[id / 2u] += (unsigned)(n - header);
            } while (more);
            for (unsigned i = 0; i < QOS_BULK; i++)
                ASSERT_EQ(received[i], (q.pass + 1u) * QOS_BYTES);
        }
        ASSERT_EQ(q.samples, QOS_SAMPLES);
        ASSERT_EQ(received[QOS_BULK], QOS_SAMPLES + 1u);
        fprintf(stderr, "mesh qos: bulk=%u bytes turns=%u delay histogram 0..8:",
                received[0] * QOS_BULK, q.turns);
        for (unsigned i = 0; i <= QOS_BULK; i++)
            fprintf(stderr, " %u", q.delay[i]);
        fprintf(stderr, "\n");
        ASSERT_EQ(q.delay[1], QOS_SAMPLES);

        ASSERT(stream_qos_pair(&q, &snap, interactive.name));
        q.pass = 0;
        q.service = &interactive;
        q.budget = &budget;
        struct mesh_buffer_budget_stats baseline, stats;
        size_t granted = 0;
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        ASSERT(mesh_buffer_budget_stats(&budget, &baseline).ok);
        ASSERT(mesh_buffer_budget_reserve(&budget, &q.lease, 1,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_PAIRED,
            QOS_BYTES, QOS_BYTES, &granted).ok);
        ASSERT_EQ(granted, (size_t)QOS_BYTES);
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.active_leases, baseline.active_leases + 1u);
        ASSERT_EQ(stats.interactive_reserved_bytes, baseline.interactive_reserved_bytes + granted);
        q.revoke = true;
        q.interactive_ticks = 0;
        ASSERT(!mesh_stream_test_pump_tick());
        ASSERT(q.released && !q.failed);
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.active_leases, baseline.active_leases);
        ASSERT_EQ(stats.interactive_reserved_bytes, baseline.interactive_reserved_bytes);
        ASSERT_EQ(stats.bulk_reserved_bytes, baseline.bulk_reserved_bytes);
        ASSERT_EQ(q.interactive_ticks, 2u);
        ASSERT(q.waiting);
        ASSERT_EQ(mesh_stream_test_live_count(interactive.name), (size_t)1);
        q.waiting = false;
        q.revoke = false;
        q.pass = QOS_SAMPLES;
        ASSERT(!mesh_stream_test_pump_tick());
        ASSERT_EQ(q.interactive_ticks, 2u);
        ASSERT_EQ(mesh_stream_test_live_count(interactive.name), (size_t)0);
        ASSERT(!q.failed);

        /* Recreate the original id, then spend all 16 interactive turns. */
        mesh_stream_test_reset();
        mesh_stream_service_unregister(interactive.name);
        struct mesh_stream_service ungated = interactive;
        ungated.required_pairing_capability = 0;
        ASSERT(mesh_stream_service_register(&ungated));
        for (unsigned i = 0; i < 16; i++)
            ASSERT(mesh_stream_test_inject(interactive.name, snap.remote_static,
                snap.transcript_hash, snap.connection_generation, true,
                i ? 50u + 2u * i : 2u * QOS_BULK, 1, NULL));
        ASSERT(mesh_stream_test_inject(bulk.name, snap.remote_static,
            snap.transcript_hash, snap.connection_generation, true, 0,
            MESH_STREAM_INITIAL_WINDOW, NULL));
        q = (struct stream_qos){.link = link};
        ASSERT(mesh_stream_test_pump_tick());
        ASSERT(q.waiting && !q.failed);
        ASSERT_EQ(q.interactive_ticks, 16u);
        ASSERT_EQ(q.turns, 1u);
        q.pass = QOS_SAMPLES;
        ASSERT(!mesh_stream_test_pump_tick());
        ASSERT(!q.waiting);
        ASSERT_EQ(q.delay[1], 1u);
        ASSERT_EQ(q.samples, 1u);
        ASSERT_EQ(q.turns, 2u);
        ASSERT(!q.failed);
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    mesh_buffer_budget_destroy(&budget);
    mesh_stream_service_unregister(interactive.name);
    mesh_stream_service_unregister(bulk.name);
    mesh_loop_discard(link->node, link->queue, link->peer_transport);
    return failures;
}

uint8_t g_last_data[512];
size_t g_last_data_len;

void stream_test_counters_reset(void)
{
    g_opens = 0;
    g_closes = 0;
    g_releases = 0;
    g_data_frames = 0;
    g_data_bytes = 0;
    g_last_close = MESH_STREAM_OK;
    g_last_data_len = 0;
}

static enum mesh_stream_refusal stream_test_open(struct mesh_stream *st,
                                                 const uint8_t *payload,
                                                 size_t len, uint8_t *reply,
                                                 size_t reply_cap,
                                                 size_t *reply_len, void *ctx)
{
    (void)ctx;
    struct stream_test_session *s =
        zcl_calloc(1, sizeof(*s), "stream_test_session");
    if (!s)
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    s->id = st->id;
    st->service_state = s;
    g_opens++;
    /* The service answers the open with its own first bytes, which ride
     * back as the stream's first DATA. */
    if (len && reply_cap >= len + 3u) {
        memcpy(reply, "re:", 3);
        memcpy(reply + 3, payload, len);
        *reply_len = len + 3u;
    }
    return MESH_STREAM_OK;
}

static void stream_test_data(struct mesh_stream *st, const uint8_t *payload,
                             size_t len, void *ctx)
{
    (void)ctx;
    struct stream_test_session *s = st->service_state;
    if (s)
        s->received += len;
    g_data_frames++;
    g_data_bytes += len;
    g_last_data_len = len < sizeof(g_last_data) ? len : sizeof(g_last_data);
    memcpy(g_last_data, payload, g_last_data_len);
}

static void stream_test_close(struct mesh_stream *st,
                              enum mesh_stream_refusal reason,
                              const uint8_t *payload, size_t len, void *ctx)
{
    (void)st;
    (void)payload;
    (void)len;
    (void)ctx;
    g_closes++;
    g_last_close = reason;
}

static void stream_test_release(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    free(st->service_state);
    st->service_state = NULL;
    g_releases++;
}

bool stream_test_register(const char *name, uint64_t capability)
{
    struct mesh_stream_service svc;
    memset(&svc, 0, sizeof(svc));
    svc.name = name;
    svc.required_pairing_capability = capability;
    svc.on_open = stream_test_open;
    svc.on_data = stream_test_data;
    svc.on_close = stream_test_close;
    svc.on_release = stream_test_release;
    return mesh_stream_service_register(&svc);
}

/* Visitor helpers: the stream verbs are lock-held-only, so every one of
 * them runs inside a visit. */

static struct mesh_stream *stream_test_match(struct mesh_stream *st,
                                             struct stream_test_visit *v)
{
    if (st->id != v->id || st->local_initiator != v->local_initiator)
        return NULL;
    return st;
}

static bool stream_test_send_visit(struct mesh_stream *st, void *ctx)
{
    struct stream_test_visit *v = ctx;
    if (!stream_test_match(st, v))
        return true;
    v->found = true;
    v->ok = mesh_stream_send(st, v->bytes, v->len);
    return false;
}

static bool stream_test_grant_visit(struct mesh_stream *st, void *ctx)
{
    struct stream_test_visit *v = ctx;
    if (!stream_test_match(st, v))
        return true;
    v->found = true;
    v->ok = v->retryable_grant ? mesh_stream_grant_retryable(st, v->credit)
                                : mesh_stream_grant(st, v->credit);
    v->recv_credit = st->recv_credit;
    return false;
}

bool stream_test_close_visit(struct mesh_stream *st, void *ctx)
{
    struct stream_test_visit *v = ctx;
    if (!stream_test_match(st, v))
        return true;
    v->found = true;
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
    return false;
}

static bool stream_test_release_visit(struct mesh_stream *st, void *ctx)
{
    struct stream_test_visit *v = ctx;
    if (!stream_test_match(st, v))
        return true;
    v->found = true;
    mesh_stream_release(st);
    return false;
}

static bool stream_test_arm_wake_visit(struct mesh_stream *st, void *ctx)
{
    struct stream_test_visit *v = ctx;
    if (!stream_test_match(st, v))
        return true;
    v->found = true;
    mesh_stream_arm_credit_wake(st, v->credit);
    v->credit_wake_min = st->credit_wake_min;
    return false;
}

bool stream_test_read_visit(struct mesh_stream *st, void *ctx)
{
    struct stream_test_visit *v = ctx;
    v->live++;
    if (!stream_test_match(st, v))
        return true;
    v->found = true;
    v->ended = st->ended;
    v->end_reason = st->end_reason;
    v->send_credit = st->send_credit;
    v->credit_wake_min = st->credit_wake_min;
    v->credit_wake_samples = st->credit_wake_samples;
    return true;
}

bool stream_test_send(uint64_t id, bool initiator, const void *bytes,
                             size_t len)
{
    struct stream_test_visit v;
    memset(&v, 0, sizeof(v));
    v.id = id;
    v.local_initiator = initiator;
    v.bytes = bytes;
    v.len = len;
    mesh_stream_visit(STREAM_TEST_ECHO, stream_test_send_visit, &v);
    return v.found && v.ok;
}

static bool stream_test_grant(uint64_t id, bool initiator, uint32_t credit)
{
    struct stream_test_visit v;
    memset(&v, 0, sizeof(v));
    v.id = id;
    v.local_initiator = initiator;
    v.credit = credit;
    mesh_stream_visit(STREAM_TEST_ECHO, stream_test_grant_visit, &v);
    return v.found && v.ok;
}

static uint32_t stream_test_arm_wake(uint64_t id, bool initiator,
                                     uint32_t min_credit)
{
    struct stream_test_visit v;
    memset(&v, 0, sizeof(v));
    v.id = id;
    v.local_initiator = initiator;
    v.credit = min_credit;
    mesh_stream_visit(STREAM_TEST_ECHO, stream_test_arm_wake_visit, &v);
    return v.credit_wake_min;
}

size_t stream_test_window_frame(uint64_t id, uint32_t credit,
                                       uint8_t *out, size_t cap)
{
    if (cap < MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 4u)
        return 0;
    memcpy(out, MESH_STREAM_FRAME_PREFIX, MESH_STREAM_FRAME_PREFIX_LEN);
    size_t pos = MESH_STREAM_FRAME_PREFIX_LEN;
    out[pos++] = (uint8_t)MESH_STREAM_KIND_WINDOW;
    for (int i = 0; i < 8; i++)
        out[pos++] = (uint8_t)((id >> (i * 8)) & 0xffu);
    for (int i = 0; i < 4; i++)
        out[pos++] = (uint8_t)((credit >> (i * 8)) & 0xffu);
    return pos;
}

static int stream_test_grant_retry(struct mesh_term_fixture *f,
                                  struct p2p_node *a,
                                  struct send_segment *a_queue)
{
    int failures = 0;
    TEST("mesh stream: an enqueue failure leaves receive credit available for retry") {
        mesh_stream_test_reset();
        mesh_loop_discard(a, a_queue, f->res_term);
        struct stream_test_visit v = {
            .local_initiator = true, .credit = 2048, .retryable_grant = true,
        };
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f->resp_noise_pub,
                                   STREAM_TEST_WINDOW, NULL, 0, NULL, &v.id),
                  MESH_STREAM_OK);
        mesh_loop_discard(a, a_queue, f->res_term);
        zcl_alloc_fault_fail_next("stream_data");
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_grant_visit, &v);
        ASSERT(v.found && !v.ok);
        ASSERT_EQ(v.recv_credit, STREAM_TEST_WINDOW);
        ASSERT(a_queue->next == NULL);

        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_grant_visit, &v);
        ASSERT(v.ok);
        ASSERT_EQ(v.recv_credit, STREAM_TEST_WINDOW + v.credit);
        uint8_t frame[64], expected[64];
        bool more = false;
        size_t len = mesh_loop_take(a, a_queue, f->res_term, frame,
                                    sizeof(frame), &more);
        ASSERT(more);
        ASSERT_EQ(len, stream_test_window_frame(v.id, v.credit, expected,
                                                sizeof(expected)));
        ASSERT(memcmp(frame, expected, len) == 0);
        ASSERT(a_queue->next == NULL);
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    return failures;
}

static int stream_test_case_credit_wake_bounded(
    struct mesh_term_fixture *f, struct p2p_node *a,
    struct send_segment *a_queue, struct msg_processor *mp,
    struct p2p_node *b, struct send_segment *b_queue)
{
    int failures = 0;
    TEST("mesh stream: credit wake is one-shot, drip-proof, route-bound, and "
         "preserves credit ceiling") {
        mesh_loop_discard(a, a_queue, f->res_term);
        mesh_loop_discard(b, b_queue, f->term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        uint64_t id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f->resp_noise_pub,
                                   STREAM_TEST_WINDOW, NULL, 0, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f->res_term, mp, b), (size_t)1);

        memset(g_big, 'w', sizeof(g_big));
        ASSERT(stream_test_send(id, true, g_big, sizeof(g_big)));
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f->res_term, mp, b), (size_t)1);

        /* Unarmed stream: WINDOW_UPDATE never wakes. */
        ASSERT(stream_test_grant(id, false, 16u));
        ASSERT_EQ(mesh_loop_pump(b, b_queue, f->term_peer.ini, mp, a),
                  (size_t)1);
        ASSERT_EQ(mesh_stream_test_credit_wakes(), UINT64_C(0));

        /* Spend 16 bytes, arm one-shot wake at 64 bytes. */
        ASSERT(stream_test_send(id, true, g_big, 16u));
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f->res_term, mp, b), (size_t)1);
        ASSERT_EQ(stream_test_arm_wake(id, true, 64u), 64u);

        /* 63x 1-byte grants: sub-threshold drip must not spin or wake. */
        for (uint32_t i = 0; i < 63u; i++) {
            ASSERT(stream_test_grant(id, false, 1u));
            ASSERT_EQ(mesh_loop_pump(b, b_queue, f->term_peer.ini, mp, a),
                      (size_t)1);
        }
        ASSERT_EQ(mesh_stream_test_credit_wakes(), UINT64_C(0));

        /* Wrong-route WINDOW_UPDATE (different peer static): dropped, 0 wakes. */
        uint8_t wrong_peer[32];
        memset(wrong_peer, 0x5a, sizeof(wrong_peer));
        uint8_t wframe[64];
        size_t wlen = stream_test_window_frame(id, 128u, wframe, sizeof(wframe));
        ASSERT(wlen > 0);
        ASSERT(mesh_stream_test_frame_as(mp, a, wrong_peer, wframe, wlen));
        ASSERT_EQ(mesh_stream_test_credit_wakes(), UINT64_C(0));

        /* 64th byte crosses threshold: exactly 1 wake, auto-disarmed. */
        ASSERT(stream_test_grant(id, false, 1u));
        ASSERT_EQ(mesh_loop_pump(b, b_queue, f->term_peer.ini, mp, a),
                  (size_t)1);
        ASSERT_EQ(mesh_stream_test_credit_wakes(), UINT64_C(1));

        /* Next send records credit-arrival to send delay sample once. */
        ASSERT(stream_test_send(id, true, g_big, 32u));
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f->res_term, mp, b), (size_t)1);
        struct stream_test_visit v;
        memset(&v, 0, sizeof(v));
        v.id = id;
        v.local_initiator = true;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_read_visit, &v);
        ASSERT(v.found && !v.ended);
        ASSERT_EQ(v.credit_wake_samples, 1u);

        /* 20 extra grants while disarmed: strictly one-shot, still 1 wake. */
        for (uint32_t i = 0; i < 20u; i++) {
            ASSERT(stream_test_grant(id, false, 16u));
            ASSERT_EQ(mesh_loop_pump(b, b_queue, f->term_peer.ini, mp, a),
                      (size_t)1);
        }
        ASSERT_EQ(mesh_stream_test_credit_wakes(), UINT64_C(1));

        /* Overflowing WINDOW frame closes stream with 0 additional wakes. */
        ASSERT_EQ(stream_test_arm_wake(id, true, 1024u), 1024u);
        size_t bad_len = stream_test_window_frame(
            id, MESH_STREAM_INITIAL_WINDOW, wframe, sizeof(wframe));
        ASSERT(bad_len > 0);
        ASSERT(mesh_stream_frame(mp, a, wframe, bad_len, NULL));
        ASSERT_EQ(mesh_stream_test_credit_wakes(), UINT64_C(1));
        memset(&v, 0, sizeof(v));
        v.id = id;
        v.local_initiator = true;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_read_visit, &v);
        ASSERT(v.found && v.ended);
        ASSERT_EQ(v.end_reason, MESH_STREAM_REFUSED_CREDIT_EXCEEDED);
        ASSERT_EQ(v.credit_wake_min, 0u);
        PASS();
    }
_test_next:
    return failures;
}

static int stream_test_standalone_close(void)
{
    int failures = 0;
    TEST("mesh stream: close and release a standalone stream without a refill slot") {
        struct mesh_stream st = {.used = true, .service = MESH_STREAM_SERVICES_MAX - 1u};
        mesh_stream_io_relock();
        mesh_stream_close(&st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        bool closed = st.ended && st.end_reason == MESH_STREAM_CLOSED_BY_SERVICE;
        mesh_stream_release(&st);
        mesh_stream_io_unlock();
        ASSERT(closed);
        ASSERT(!st.used);
        PASS();
    }
_test_next:
    return failures;
}

static int stream_test_case_paired_capacity(struct mesh_term_fixture *f,
                                            const struct stream_test_link *lk)
{
    int failures = 0;
    TEST("mesh stream: 512 paired OPENs stay live and the 513th receives CLOSE(stream_cap)") {
        mesh_stream_test_reset();
        stream_test_counters_reset();
        ASSERT(stream_test_register(STREAM_TEST_GUARD,
                                    MESH_PAIRING_CAP_TERMINAL_EXEC));
        g_stream_test_wall_s = INT64_C(2000000);
        clock_set_default(&g_stream_test_clock);

        uint8_t peer[32];
        for (size_t n = 0; n < 512u; n++) {
            uint8_t peer_index = (uint8_t)(110u + n / MESH_STREAM_PAIRED_PER_PEER_MAX);
            stream_test_peer_key(peer, peer_index);
            if (n % MESH_STREAM_PAIRED_PER_PEER_MAX == 0) {
                ASSERT(stream_test_pair_stand_in(f, peer, peer_index));
                g_stream_test_wall_s++;
            }
            ASSERT_EQ(stream_test_open_as(lk, peer, 2u * (uint64_t)n,
                                          STREAM_TEST_GUARD), -1);
            if (n == 299u)
                ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD), (size_t)300);
        }
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD), (size_t)512);

        uint8_t frame[64];
        const uint8_t data[] = {0x23};
        size_t len = mesh_stream_test_data_frame(1022u, data, sizeof(data),
                                                 frame, sizeof(frame));
        ASSERT(len > 0);
        ASSERT(mesh_stream_test_frame_as(lk->mp, lk->node, peer, frame, len));
        ASSERT_EQ(g_data_frames, (size_t)1);
        ASSERT_EQ(g_data_bytes, sizeof(data));
        mesh_loop_discard(lk->node, lk->queue, lk->peer_transport);

        /* A fresh paired peer rules out its per-peer cap and cadence. */
        stream_test_peer_key(peer, 126);
        ASSERT(stream_test_pair_stand_in(f, peer, 126));
        g_stream_test_wall_s++;
        ASSERT_EQ(stream_test_open_as(lk, peer, 1024u, STREAM_TEST_GUARD),
                  MESH_STREAM_REFUSED_CAP);
        ASSERT_EQ(g_opens, (size_t)512);
        ASSERT_EQ(g_closes, (size_t)0);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD), (size_t)512);
        PASS();
    }
_test_next:
    clock_reset_default();
    mesh_stream_test_reset();
    mesh_stream_service_unregister(STREAM_TEST_GUARD);
    return failures;
}

int test_mesh_stream(void)
{
    int failures = stream_test_standalone_close();
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_stream", "loopback");
    struct mesh_term_fixture f;
    bool fixture_open = false;

    struct net_manager nm;
    struct msg_processor mp;
    struct p2p_node *a = NULL; /* dialled out: mints even stream ids */
    struct p2p_node *b = NULL; /* accepted: mints odd stream ids */
    struct p2p_node *nodes[2];
    struct send_segment *a_queue = NULL, *b_queue = NULL;
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    memset(&nm, 0, sizeof(nm));
    memset(&mp, 0, sizeof(mp));
    memset(&svc, 0, sizeof(svc));
    memset(&dbsvc, 0, sizeof(dbsvc));
    memset(&runtime, 0, sizeof(runtime));

    TEST("mesh stream: an open is answered by the service, data and window "
         "cross both ways, and close frees the slot") {
        ASSERT(mesh_term_fixture_open(&f, dir));
        fixture_open = true;

        /* Two real nodes over the fixture's established Noise pair, both
         * reachable through one net manager so either side can find the
         * peer its stream is bound to. */
        zcl_mutex_init(&nm.cs_nodes);
        zcl_mutex_init(&nm.cs_last_node_id);
        struct net_address addr;
        memset(&addr, 0, sizeof(addr));
        addr.svc.port = 18033;
        a = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "stream-a", false);
        b = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "stream-b", true);
        ASSERT(a && b);
        a->transport = f.term_peer.ini;
        b->transport = f.res_term;
        a->state = PEER_HANDSHAKE_COMPLETE;
        b->state = PEER_HANDSHAKE_COMPLETE;
        nodes[0] = a;
        nodes[1] = b;
        nm.nodes = nodes;
        nm.num_nodes = 2;
        a_queue = mesh_loop_sentinel(a);
        b_queue = mesh_loop_sentinel(b);
        ASSERT(a_queue && b_queue);

        mp.net_mgr = &nm;
        mp.params = chain_params_get();
        ASSERT(mp.params != NULL);
        svc.msg_processor = &mp;
        failures += stream_test_frame_length_overflow(&mp, a);

        /* The pairing authority the guarded service reads later. */
        dbsvc.node_db = &f.ndb;
        dbsvc.started = true;
        runtime.db_service = &dbsvc;
        app_runtime_set_current(&runtime);

        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        ASSERT(stream_test_register(STREAM_TEST_ECHO, 0));

        /* OPEN travels A → B, the service answers, and the reply comes
         * back as the stream's first DATA. */
        uint64_t id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f.resp_noise_pub,
                                   STREAM_TEST_WINDOW,
                                   (const uint8_t *)"hi", 2, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(id & 1u, UINT64_C(0)); /* the dialling side mints even */
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)1);
        ASSERT_EQ(g_opens, (size_t)1);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)2);
        ASSERT_EQ(mesh_loop_pump(b, b_queue, f.term_peer.ini, &mp, a),
                  (size_t)1);
        ASSERT_EQ(g_data_frames, (size_t)1);
        ASSERT_EQ(g_last_data_len, (size_t)5);
        ASSERT(memcmp(g_last_data, "re:hi", 5) == 0);

        /* DATA travels A → B inside the window B advertised. */
        uint8_t chunk[64];
        memset(chunk, 'x', sizeof(chunk));
        ASSERT(stream_test_send(id, true, chunk, sizeof(chunk)));
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)1);
        ASSERT_EQ(g_data_frames, (size_t)2);
        ASSERT_EQ(g_data_bytes, (size_t)5 + sizeof(chunk));

        /* A WINDOW from B replenishes A's credit. */
        struct stream_test_visit v;
        memset(&v, 0, sizeof(v));
        v.id = id;
        v.local_initiator = true;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_read_visit, &v);
        ASSERT(v.found);
        ASSERT_EQ(v.send_credit, STREAM_TEST_WINDOW - (uint32_t)sizeof(chunk));
        ASSERT(stream_test_grant(id, false, (uint32_t)sizeof(chunk)));
        ASSERT_EQ(mesh_loop_pump(b, b_queue, f.term_peer.ini, &mp, a),
                  (size_t)1);
        memset(&v, 0, sizeof(v));
        v.id = id;
        v.local_initiator = true;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_read_visit, &v);
        ASSERT(v.found);
        ASSERT_EQ(v.send_credit, STREAM_TEST_WINDOW);

        /* CLOSE from A ends both sides by name; the closed slot stops
         * counting as live at once, and release frees it. */
        memset(&v, 0, sizeof(v));
        v.id = id;
        v.local_initiator = true;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_close_visit, &v);
        ASSERT(v.found);
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)1);
        ASSERT_EQ(g_closes, (size_t)2);
        ASSERT_EQ(g_last_close, MESH_STREAM_CLOSED_BY_SERVICE);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)0);
        memset(&v, 0, sizeof(v));
        v.id = id;
        v.local_initiator = true;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_release_visit, &v);
        ASSERT(v.found);
        memset(&v, 0, sizeof(v));
        v.id = id;
        v.local_initiator = false;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_release_visit, &v);
        ASSERT(v.found);
        ASSERT_EQ(g_releases, (size_t)2);
        memset(&v, 0, sizeof(v));
        v.id = UINT64_MAX;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_read_visit, &v);
        ASSERT_EQ(v.live, (size_t)0);
        PASS();
    }

    TEST("mesh stream: a spent credit window stops the sender until a "
         "window arrives") {
        mesh_loop_discard(a, a_queue, f.res_term);
        mesh_loop_discard(b, b_queue, f.term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        uint64_t id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f.resp_noise_pub,
                                   STREAM_TEST_WINDOW, NULL, 0, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)1);

        /* The whole window in one frame, then nothing: the sender is
         * stopped by its own credit, not by the peer. */
        memset(g_big, 'y', sizeof(g_big));
        ASSERT(stream_test_send(id, true, g_big, sizeof(g_big)));
        ASSERT(!stream_test_send(id, true, "z", 1));
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)1);
        ASSERT_EQ(g_data_bytes, (size_t)STREAM_TEST_WINDOW);

        /* The receiver makes room and says so; the sender moves again. */
        ASSERT(stream_test_grant(id, false, 16u));
        ASSERT_EQ(mesh_loop_pump(b, b_queue, f.term_peer.ini, &mp, a),
                  (size_t)1);
        ASSERT(stream_test_send(id, true, "z", 1));
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)1);
        ASSERT_EQ(g_data_bytes, (size_t)STREAM_TEST_WINDOW + 1u);

        /* A peer that spends credit it was never granted is ended by
         * name, not absorbed: the raw frame is composed by hand. */
        uint8_t frame[MESH_LOOP_WIRE_MAX];
        uint8_t spend[64];
        memset(spend, 'q', sizeof(spend));
        size_t frame_len = mesh_stream_test_data_frame(id, spend,
                                                       sizeof(spend), frame,
                                                       sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, b, frame, frame_len, NULL));
        ASSERT_EQ(g_last_close, MESH_STREAM_REFUSED_CREDIT_EXCEEDED);
        struct stream_test_visit v;
        memset(&v, 0, sizeof(v));
        v.id = id;
        v.local_initiator = false;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_read_visit, &v);
        ASSERT(v.found);
        ASSERT(v.ended);
        ASSERT_EQ(v.end_reason, MESH_STREAM_REFUSED_CREDIT_EXCEEDED);
        PASS();
    }

    TEST("mesh stream: the per-peer cap and the open cadence bound one "
         "peer's share of the table") {
        mesh_loop_discard(a, a_queue, f.res_term);
        mesh_loop_discard(b, b_queue, f.term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        uint64_t ids[MESH_STREAM_PER_PEER_MAX];
        for (size_t i = 0; i < MESH_STREAM_PER_PEER_MAX; i++)
            ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f.resp_noise_pub,
                                       STREAM_TEST_WINDOW, NULL, 0, NULL,
                                       &ids[i]),
                      MESH_STREAM_OK);
        uint64_t extra = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f.resp_noise_pub,
                                   STREAM_TEST_WINDOW, NULL, 0, NULL, &extra),
                  MESH_STREAM_REFUSED_CAP);
        ASSERT_EQ(extra, UINT64_MAX);
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)MESH_STREAM_PER_PEER_MAX);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO),
                  (size_t)2 * MESH_STREAM_PER_PEER_MAX);

        /* One more OPEN in the same second is over the cadence the
         * responder allows a single peer, and is refused by name — the
         * cadence gate stands in front of the table cap, so a burst never
         * reaches the slots at all. */
        uint8_t frame[MESH_LOOP_WIRE_MAX];
        size_t frame_len = mesh_stream_test_open_frame(
            2u * MESH_STREAM_PER_PEER_MAX, STREAM_TEST_WINDOW,
            STREAM_TEST_ECHO, NULL, 0, frame, sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, b, frame, frame_len, NULL));
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO),
                  (size_t)2 * MESH_STREAM_PER_PEER_MAX);
        uint8_t answer[MESH_LOOP_WIRE_MAX];
        bool more = false;
        size_t answer_len = mesh_loop_take(b, b_queue, f.term_peer.ini,
                                             answer, sizeof(answer), &more);
        ASSERT(more);
        uint8_t kind = 0;
        uint64_t answer_id = 0;
        ASSERT(mesh_stream_test_read_header(answer, answer_len, &kind,
                                            &answer_id));
        ASSERT_EQ(kind, MESH_STREAM_KIND_CLOSE);
        ASSERT_EQ(answer_id, (uint64_t)(2u * MESH_STREAM_PER_PEER_MAX));
        ASSERT_EQ(answer[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u],
                  MESH_STREAM_REFUSED_RATE);
        PASS();
    }

    TEST("mesh stream: an unknown service, an unpaired peer and a link "
         "that is not Noise are refused by name") {
        mesh_loop_discard(a, a_queue, f.res_term);
        mesh_loop_discard(b, b_queue, f.term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        ASSERT(stream_test_register(STREAM_TEST_GUARD,
                                    MESH_PAIRING_CAP_TERMINAL_EXEC));

        /* a) A service nobody registered. */
        uint8_t frame[MESH_LOOP_WIRE_MAX];
        size_t frame_len = mesh_stream_test_open_frame(0, STREAM_TEST_WINDOW,
                                                       "nosuch", NULL, 0,
                                                       frame, sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, b, frame, frame_len, NULL));
        uint8_t answer[MESH_LOOP_WIRE_MAX];
        bool more = false;
        size_t answer_len = mesh_loop_take(b, b_queue, f.term_peer.ini,
                                             answer, sizeof(answer), &more);
        ASSERT(more);
        uint8_t kind = 0;
        ASSERT(mesh_stream_test_read_header(answer, answer_len, &kind, NULL));
        ASSERT_EQ(kind, MESH_STREAM_KIND_CLOSE);
        ASSERT_EQ(answer[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u],
                  MESH_STREAM_REFUSED_SERVICE_UNKNOWN);

        /* b) A registered service the peer holds no pairing for. */
        frame_len = mesh_stream_test_open_frame(2, STREAM_TEST_WINDOW,
                                                STREAM_TEST_GUARD, NULL, 0,
                                                frame, sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, b, frame, frame_len, NULL));
        answer_len = mesh_loop_take(b, b_queue, f.term_peer.ini, answer,
                                      sizeof(answer), &more);
        ASSERT(more);
        ASSERT(mesh_stream_test_read_header(answer, answer_len, &kind, NULL));
        ASSERT_EQ(kind, MESH_STREAM_KIND_CLOSE);
        ASSERT_EQ(answer[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u],
                  MESH_STREAM_REFUSED_PEER_UNPAIRED);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD), (size_t)0);

        /* The same open, once the peer holds the capability the service
         * asked for, is admitted. The row's window is a fixed one that no
         * clock this test could read falls outside, so the assertion
         * grades the stream lane's decision and never the box. */
        ASSERT(mesh_term_pair_row(&f, &f.term_peer,
                                  MESH_PAIRING_CAP_STATUS_READ |
                                      MESH_PAIRING_CAP_TERMINAL_EXEC,
                                  STREAM_TEST_PAIRED_AT,
                                  STREAM_TEST_PAIRING_EXPIRES));
        frame_len = mesh_stream_test_open_frame(4, STREAM_TEST_WINDOW,
                                                STREAM_TEST_GUARD, NULL, 0,
                                                frame, sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, b, frame, frame_len, NULL));
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD), (size_t)1);

        /* c) A link that is not an established Noise session carries no
         * stream at all: the frame is claimed and dropped, and nothing is
         * answered over a link we cannot name a peer on. */
        struct p2p_node plain;
        memset(&plain, 0, sizeof(plain));
        frame_len = mesh_stream_test_open_frame(6, STREAM_TEST_WINDOW,
                                                STREAM_TEST_GUARD, NULL, 0,
                                                frame, sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, &plain, frame, frame_len, NULL));
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD), (size_t)1);
        (void)mesh_loop_take(b, b_queue, f.term_peer.ini, answer,
                               sizeof(answer), &more);
        ASSERT(!more);
        mesh_stream_service_unregister(STREAM_TEST_GUARD);
        PASS();
    }

    TEST("mesh stream: an OPEN with the wrong id parity is refused by name") {
        mesh_loop_discard(a, a_queue, f.res_term);
        mesh_loop_discard(b, b_queue, f.term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        /* b accepted the link so it mints odd ids; inbound OPEN is even. */
        size_t live = mesh_stream_test_live_count(STREAM_TEST_ECHO);
        uint8_t frame[MESH_LOOP_WIRE_MAX];
        uint8_t answer[MESH_LOOP_WIRE_MAX];
        uint8_t kind = 0;
        uint64_t answer_id = 0;
        bool more = false;
        size_t frame_len = mesh_stream_test_open_frame(
            1, STREAM_TEST_WINDOW, STREAM_TEST_ECHO, NULL, 0, frame,
            sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, b, frame, frame_len, NULL));
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), live);
        ASSERT_EQ(g_opens, (size_t)0);
        size_t answer_len = mesh_loop_take(b, b_queue, f.term_peer.ini,
                                             answer, sizeof(answer), &more);
        ASSERT(more);
        ASSERT(mesh_stream_test_read_header(answer, answer_len, &kind,
                                            &answer_id));
        ASSERT_EQ(kind, MESH_STREAM_KIND_CLOSE);
        ASSERT_EQ(answer_id, UINT64_C(1));
        ASSERT_EQ(answer[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u],
                  MESH_STREAM_REFUSED_ID_PARITY);
        frame_len = mesh_stream_test_open_frame(0, STREAM_TEST_WINDOW,
                                                STREAM_TEST_ECHO, NULL, 0,
                                                frame, sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, b, frame, frame_len, NULL));
        ASSERT_EQ(g_opens, (size_t)1);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), live + 1u);
        PASS();
    }

    TEST("mesh stream: a duplicate OPEN of a live id is refused and the "
         "live stream keeps its state") {
        mesh_loop_discard(a, a_queue, f.res_term);
        mesh_loop_discard(b, b_queue, f.term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        uint64_t id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f.resp_noise_pub,
                                   STREAM_TEST_WINDOW, NULL, 0, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)1);
        ASSERT_EQ(g_opens, (size_t)1);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)2);
        uint8_t frame[MESH_LOOP_WIRE_MAX];
        uint8_t answer[MESH_LOOP_WIRE_MAX];
        uint8_t kind = 0;
        uint64_t answer_id = 0;
        bool more = false;
        size_t frame_len = mesh_stream_test_open_frame(
            id, STREAM_TEST_WINDOW, STREAM_TEST_ECHO, NULL, 0, frame,
            sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, b, frame, frame_len, NULL));
        size_t answer_len = mesh_loop_take(b, b_queue, f.term_peer.ini,
                                             answer, sizeof(answer), &more);
        ASSERT(more);
        ASSERT(mesh_stream_test_read_header(answer, answer_len, &kind,
                                            &answer_id));
        ASSERT_EQ(kind, MESH_STREAM_KIND_CLOSE);
        ASSERT_EQ(answer_id, id);
        ASSERT_EQ(answer[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u],
                  MESH_STREAM_REFUSED_ID_IN_USE);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)2);
        uint8_t chunk[32];
        memset(chunk, 'd', sizeof(chunk));
        ASSERT(stream_test_send(id, true, chunk, sizeof(chunk)));
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)1);
        ASSERT_EQ(g_data_bytes, sizeof(chunk));
        struct stream_test_visit v;
        memset(&v, 0, sizeof(v));
        v.id = id;
        v.local_initiator = false;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_read_visit, &v);
        ASSERT(v.found);
        ASSERT(!v.ended);
        PASS();
    }

    TEST("mesh stream: the side that accepted a link opens a stream to the "
         "peer that dialled it, so a box behind NAT can still be asked") {
        /* b accepted the link; a dialled it. A box behind NAT is always
         * the dialler, so every pull toward it opens on this side. */
        mesh_loop_discard(a, a_queue, f.res_term);
        mesh_loop_discard(b, b_queue, f.term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        uint64_t id = 0;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f.term_peer.noise_pub,
                                   STREAM_TEST_WINDOW,
                                   (const uint8_t *)"up", 2, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(id & 1u, UINT64_C(1)); /* the accepting side mints odd */
        ASSERT_EQ(mesh_loop_pump(b, b_queue, f.term_peer.ini, &mp, a),
                  (size_t)1);
        ASSERT_EQ(g_opens, (size_t)1);
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)1);
        ASSERT_EQ(g_data_frames, (size_t)1);
        ASSERT_EQ(g_last_data_len, (size_t)5);
        ASSERT(memcmp(g_last_data, "re:up", 5) == 0);
        PASS();
    }

    TEST("mesh stream: supervised pump ends both streams on session loss "
         "without sending CLOSE frames") {
        mesh_loop_discard(a, a_queue, f.res_term);
        mesh_loop_discard(b, b_queue, f.term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        uint64_t id = 0;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f.resp_noise_pub,
                                   STREAM_TEST_WINDOW,
                                   (const uint8_t *)"up", 2, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)1);
        ASSERT_EQ(mesh_loop_pump(b, b_queue, f.term_peer.ini, &mp, a),
                  (size_t)1);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)2);
        a->disconnect = true;
        b->disconnect = true;
        mesh_stream_test_pump_tick();
        a->disconnect = false;
        b->disconnect = false;
        ASSERT_EQ(g_closes, (size_t)2);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)0);
        for (uint8_t initiator = 0; initiator < 2; initiator++) {
            struct stream_test_visit v;
            memset(&v, 0, sizeof(v));
            v.id = id;
            v.local_initiator = initiator != 0;
            mesh_stream_visit(STREAM_TEST_ECHO, stream_test_read_visit, &v);
            ASSERT(v.found);
            ASSERT(v.ended);
            ASSERT_EQ(v.end_reason, MESH_STREAM_ENDED_SESSION_LOST);
        }
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b),
                  (size_t)0);
        ASSERT_EQ(mesh_loop_pump(b, b_queue, f.term_peer.ini, &mp, a),
                  (size_t)0);
        PASS();
    }

    TEST("mesh stream: ended slots in a full table are reused, live slots "
         "never are") {
        mesh_loop_discard(a, a_queue, f.res_term);
        mesh_loop_discard(b, b_queue, f.term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        struct stream_test_link lk = {&mp, b, b_queue, f.term_peer.ini};
        uint8_t transcript[32];
        memset(transcript, 7, sizeof(transcript));
        for (size_t n = 0; n < MESH_STREAM_TABLE_MAX; n++) {
            uint8_t other[32];
            stream_test_peer_key(other, (uint8_t)(100u + n));
            ASSERT(mesh_stream_test_inject(STREAM_TEST_ECHO, other,
                                           transcript, 1, false,
                                           (uint64_t)(2u * n), 4096u, NULL));
        }

        /* Every slot live: the responder and a local open both refuse. */
        uint8_t fixture_peer[32];
        memcpy(fixture_peer, f.term_peer.noise_pub, 32);
        uint64_t local_id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f.resp_noise_pub,
                                   STREAM_TEST_WINDOW, NULL, 0, NULL,
                                   &local_id),
                  MESH_STREAM_REFUSED_CAP);
        ASSERT_EQ(stream_test_open_as(&lk, fixture_peer, 0,
                                      STREAM_TEST_ECHO),
                  MESH_STREAM_REFUSED_CAP);
        ASSERT_EQ(g_releases, (size_t)0);

        /* Every slot ended and lingering: a verdict is not a channel, so
         * one authorized peer's ended slots cannot keep the others out. */
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_end_all_visit, NULL);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)0);
        ASSERT_EQ(stream_test_open_as(&lk, fixture_peer, 2,
                                      STREAM_TEST_ECHO),
                  -1);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)1);
        ASSERT_EQ(g_releases, (size_t)1);
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f.resp_noise_pub,
                                   STREAM_TEST_WINDOW, NULL, 0, NULL,
                                   &local_id),
                  MESH_STREAM_OK);
        ASSERT_EQ(g_releases, (size_t)2);
        PASS();
    }

    TEST("mesh stream: unpaired peers that fill the OPEN cadence table "
         "cannot cost a paired peer its next OPEN") {
        mesh_loop_discard(a, a_queue, f.res_term);
        mesh_loop_discard(b, b_queue, f.term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        ASSERT(stream_test_register(STREAM_TEST_GUARD,
                                    MESH_PAIRING_CAP_TERMINAL_EXEC));
        struct stream_test_link lk = {&mp, b, b_queue, f.term_peer.ini};
        uint8_t paired[32];
        stream_test_peer_key(paired, 0);
        ASSERT(stream_test_pair_stand_in(&f, paired, 0));
        g_stream_test_wall_s = INT64_C(1000000);
        clock_set_default(&g_stream_test_clock);

        /* The paired peer opens once and is admitted. */
        ASSERT_EQ(stream_test_open_as(&lk, paired, 0, STREAM_TEST_GUARD),
                  -1);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD), (size_t)1);

        /* The next second, as many unpaired peers as the cadence table has
         * slots each send one OPEN of the same service; every one is
         * refused as unpaired. */
        g_stream_test_wall_s++;
        for (uint8_t n = 1; n <= MESH_STREAM_PER_PEER_MAX; n++) {
            uint8_t stranger[32];
            stream_test_peer_key(stranger, n);
            ASSERT_EQ(stream_test_open_as(&lk, stranger, 0,
                                          STREAM_TEST_GUARD),
                      MESH_STREAM_REFUSED_PEER_UNPAIRED);
        }

        /* The paired peer's next OPEN in that second is still admitted. */
        ASSERT_EQ(stream_test_open_as(&lk, paired, 2, STREAM_TEST_GUARD),
                  -1);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD), (size_t)2);

        /* The unpaired flood is still bounded: one more stranger finds no
         * cadence slot left. A service with no pairing gate has nothing
         * for it to prove, so it is refused by name before any read. */
        uint8_t late[32];
        stream_test_peer_key(late, 20);
        ASSERT_EQ(stream_test_open_as(&lk, late, 0, STREAM_TEST_ECHO),
                  MESH_STREAM_REFUSED_RATE);
        clock_reset_default();
        mesh_stream_service_unregister(STREAM_TEST_GUARD);
        PASS();
    }

    TEST("mesh stream: a paired peer with no cadence slot opens while "
         "strangers fill the table in the same second") {
        mesh_loop_discard(a, a_queue, f.res_term);
        mesh_loop_discard(b, b_queue, f.term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        ASSERT(stream_test_register(STREAM_TEST_GUARD,
                                    MESH_PAIRING_CAP_TERMINAL_EXEC));
        struct stream_test_link lk = {&mp, b, b_queue, f.term_peer.ini};
        uint8_t paired[32];
        stream_test_peer_key(paired, 50);
        ASSERT(stream_test_pair_stand_in(&f, paired, 50));
        g_stream_test_wall_s = INT64_C(2000000);
        clock_set_default(&g_stream_test_clock);

        /* The paired peer has opened nothing yet; strangers take every
         * unpaired slot of this second first. */
        for (uint8_t n = 1; n <= MESH_STREAM_PER_PEER_MAX; n++) {
            uint8_t stranger[32];
            stream_test_peer_key(stranger, n);
            ASSERT_EQ(stream_test_open_as(&lk, stranger, 0,
                                          STREAM_TEST_GUARD),
                      MESH_STREAM_REFUSED_PEER_UNPAIRED);
        }
        ASSERT_EQ(stream_test_open_as(&lk, paired, 0, STREAM_TEST_GUARD),
                  -1);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD), (size_t)1);
        /* It now holds a paired slot, so its next OPEN spends no shared
         * read. */
        ASSERT_EQ(stream_test_open_as(&lk, paired, 2, STREAM_TEST_GUARD),
                  -1);

        /* The shared reads are bounded: one went to the paired peer, so
         * the remaining ones go to strangers, then none are left. */
        for (uint8_t n = 21; n < 21u + MESH_STREAM_OPEN_OVERFLOW_PER_SECOND - 1u;
             n++) {
            uint8_t stranger[32];
            stream_test_peer_key(stranger, n);
            ASSERT_EQ(stream_test_open_as(&lk, stranger, 0,
                                          STREAM_TEST_GUARD),
                      MESH_STREAM_REFUSED_PEER_UNPAIRED);
        }
        uint8_t spent[32];
        stream_test_peer_key(spent, 40);
        ASSERT_EQ(stream_test_open_as(&lk, spent, 0, STREAM_TEST_GUARD),
                  MESH_STREAM_REFUSED_RATE);
        clock_reset_default();
        mesh_stream_service_unregister(STREAM_TEST_GUARD);
        PASS();
    }

    failures += stream_test_case_ninth_paired(&f, a, a_queue, &mp, b,
                                              b_queue);
    failures += stream_test_case_paired_cadence_tier(&f, a, a_queue, &mp, b,
                                                     b_queue);
    const struct stream_test_link tier_link = {&mp, b, b_queue, f.term_peer.ini};
    failures += stream_test_case_paired_capacity(&f, &tier_link);
    failures += stream_test_case_live_tiers(&f, &tier_link);
    failures += stream_test_case_failed_open_keeps_ended(&f, a, a_queue, b,
                                                         b_queue);
    failures += stream_test_case_ended_id_kept(&f, a, a_queue, &mp, b,
                                               b_queue);
    failures += stream_test_case_verdicts_leave_room(&f, a, a_queue, &mp, b,
                                                     b_queue);
    failures += stream_test_case_multi_session(dir, &nm, &mp);
    failures += stream_test_case_credit_wake_bounded(&f, a, a_queue, &mp, b,
                                                     b_queue);
    failures += stream_test_case_tick_fairness(a);
    failures += stream_test_case_tick_close(&f, a, a_queue);
    failures += stream_test_case_tick_idle(a);
    failures += stream_test_grant_retry(&f, a, a_queue);
    const struct stream_test_link drr_link = {&mp, a, a_queue, f.res_term};
    failures += stream_test_outside_pump(&tier_link);
    failures += stream_test_during_pump(&tier_link, false);
    failures += stream_test_during_pump(&tier_link, true);
    failures += stream_test_qos(&tier_link);
    failures += stream_drr_test(&drr_link);
    failures += stream_test_pairing_cache(&f);
    failures += stream_test_memory_data_version();

_test_next:
    clock_reset_default();
    mesh_stream_test_reset();
    mesh_stream_service_unregister(STREAM_TEST_ECHO);
    mesh_stream_service_unregister(STREAM_TEST_GUARD);
    mesh_stream_test_bind(NULL);
    app_runtime_set_current(NULL);
    if (a) {
        mesh_loop_free_queue(a, a_queue);
        p2p_node_free(a);
    }
    if (b) {
        mesh_loop_free_queue(b, b_queue);
        p2p_node_free(b);
    }
    free(a_queue);
    free(b_queue);
    if (nm.nodes) {
        zcl_mutex_destroy(&nm.cs_nodes);
        zcl_mutex_destroy(&nm.cs_last_node_id);
    }
    if (fixture_open)
        mesh_term_fixture_close(&f);
    test_rm_rf_recursive(dir);
    return failures;
}
