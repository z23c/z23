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
#include "services/p2p_node_noise.h"
#include "vcs/zcode_dht_service.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test/mesh_stream_cases.h"

/* ── Several sessions to one peer static ─────────────────────────────── */

/* Three independent Noise sessions between ONE initiator static and ONE
 * responder static (the public in/out, onion and loopback links a real node
 * holds to one peer), each with a node at both ends. The stream is bound to
 * session 1; sessions 0 and 2 are decoys that match the peer's static but
 * carry other transcripts. */
#define STREAM_MULTI_SESSIONS 3u
#define STREAM_MULTI_BOUND 1u

struct stream_multi {
    uint8_t ini_pub[32];
    uint8_t res_pub[32];
    struct noise_transport *ini[STREAM_MULTI_SESSIONS];
    struct noise_transport *res[STREAM_MULTI_SESSIONS];
    struct p2p_node *ia[STREAM_MULTI_SESSIONS]; /* dialled: even ids */
    struct p2p_node *rb[STREAM_MULTI_SESSIONS]; /* accepted: odd ids */
    struct send_segment *iq[STREAM_MULTI_SESSIONS];
    struct send_segment *rq[STREAM_MULTI_SESSIONS];
    struct p2p_node *order[2u * STREAM_MULTI_SESSIONS];
};

static bool stream_multi_sessions(struct stream_multi *m, const char *dir)
{
    char idir[320], rdir[320], error[160];
    uint8_t ini_priv[32], res_priv[32];
    snprintf(idir, sizeof(idir), "%s/multi_ini", dir);
    snprintf(rdir, sizeof(rdir), "%s/multi_res", dir);
    bool ok = platform_private_directory_create(idir) &&
              platform_private_directory_create(rdir) &&
              v2_identity_load_or_create(idir, ini_priv, m->ini_pub, error,
                                         sizeof(error)) &&
              v2_identity_load_or_create(rdir, res_priv, m->res_pub, error,
                                         sizeof(error));
    for (size_t k = 0; ok && k < STREAM_MULTI_SESSIONS; k++)
        ok = mesh_term_handshake(ini_priv, res_priv, &m->ini[k], &m->res[k]);
    memory_cleanse(ini_priv, sizeof(ini_priv));
    memory_cleanse(res_priv, sizeof(res_priv));
    return ok;
}

static struct p2p_node *stream_multi_node(struct net_manager *nm,
                                          struct noise_transport *t,
                                          bool inbound,
                                          struct send_segment **queue)
{
    struct net_address addr;
    memset(&addr, 0, sizeof(addr));
    addr.svc.port = 18033;
    struct p2p_node *n =
        p2p_node_create(nm, ZCL_INVALID_SOCKET, &addr, "stream-multi",
                        inbound);
    if (!n)
        return NULL;
    n->transport = t;
    n->state = PEER_HANDSHAKE_COMPLETE;
    *queue = mesh_loop_sentinel(n);
    return *queue ? n : NULL;
}

static bool stream_multi_open(struct stream_multi *m, struct net_manager *nm,
                              const char *dir)
{
    memset(m, 0, sizeof(*m));
    if (!stream_multi_sessions(m, dir))
        return false;
    for (size_t k = 0; k < STREAM_MULTI_SESSIONS; k++) {
        m->ia[k] = stream_multi_node(nm, m->ini[k], false, &m->iq[k]);
        m->rb[k] = stream_multi_node(nm, m->res[k], true, &m->rq[k]);
        if (!m->ia[k] || !m->rb[k])
            return false;
    }
    return true;
}

static void stream_multi_close(struct stream_multi *m)
{
    for (size_t k = 0; k < STREAM_MULTI_SESSIONS; k++) {
        if (m->ia[k]) {
            mesh_loop_free_queue(m->ia[k], m->iq[k]);
            p2p_node_free(m->ia[k]);
        }
        if (m->rb[k]) {
            mesh_loop_free_queue(m->rb[k], m->rq[k]);
            p2p_node_free(m->rb[k]);
        }
        free(m->iq[k]);
        free(m->rq[k]);
        noise_transport_free(m->ini[k]);
        noise_transport_free(m->res[k]);
    }
}

/* The node table, as production reorders it. */
static void stream_multi_order(struct net_manager *nm, struct stream_multi *m,
                               struct p2p_node *const *list, size_t count)
{
    for (size_t i = 0; i < count; i++)
        m->order[i] = list[i];
    nm->nodes = m->order;
    nm->num_nodes = count;
}

/* connman's disconnect: the last node takes the freed slot. */
static void stream_multi_swap_remove(struct net_manager *nm, size_t index)
{
    nm->nodes[index] = nm->nodes[nm->num_nodes - 1u];
    nm->num_nodes--;
}

/* Frames queued on the sessions the stream is NOT bound to. */
static size_t stream_multi_decoy_frames(struct stream_multi *m,
                                        struct msg_processor *mp)
{
    size_t frames = 0;
    for (size_t k = 0; k < STREAM_MULTI_SESSIONS; k++) {
        if (k == STREAM_MULTI_BOUND)
            continue;
        frames += mesh_loop_pump(m->ia[k], m->iq[k], m->res[k], mp, m->rb[k]);
        frames += mesh_loop_pump(m->rb[k], m->rq[k], m->ini[k], mp, m->ia[k]);
    }
    return frames;
}

/* Opens the echo stream while only the bound session's two nodes are in the
 * table, so the open binds it, and delivers OPEN and the service's reply. */
static bool stream_multi_open_stream(struct stream_multi *m,
                                     struct net_manager *nm,
                                     struct msg_processor *mp, uint64_t *id)
{
    const size_t k = STREAM_MULTI_BOUND;
    struct p2p_node *only[2] = {m->ia[k], m->rb[k]};
    stream_multi_order(nm, m, only, 2);
    mesh_stream_test_reset();
    stream_test_counters_reset();
    return mesh_stream_open(STREAM_TEST_ECHO, m->res_pub, STREAM_TEST_WINDOW,
                            (const uint8_t *)"hi", 2, NULL,
                            id) == MESH_STREAM_OK &&
           mesh_loop_pump(m->ia[k], m->iq[k], m->res[k], mp, m->rb[k]) ==
               1u &&
           mesh_loop_pump(m->rb[k], m->rq[k], m->ini[k], mp, m->ia[k]) ==
               1u &&
           mesh_stream_test_live_count(STREAM_TEST_ECHO) == 2u;
}

static int stream_test_case_bound_session_found(
    struct stream_multi *m, struct net_manager *nm, struct msg_processor *mp)
{
    int failures = 0;
    const size_t k = STREAM_MULTI_BOUND;
    TEST("mesh stream: with three sessions to one static, sends, ticks and "
         "CLOSE use the session the stream is bound to") {
        uint64_t id = UINT64_MAX;
        ASSERT(stream_multi_open_stream(m, nm, mp, &id));
        /* Decoys first, the bound session last, for both ends. */
        struct p2p_node *table[6] = {m->ia[0], m->rb[0], m->ia[2],
                                     m->rb[2], m->ia[k], m->rb[k]};
        stream_multi_order(nm, m, table, 6);

        mesh_stream_test_pump_tick();
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)2);
        uint8_t chunk[64];
        memset(chunk, 'x', sizeof(chunk));
        ASSERT(stream_test_send(id, true, chunk, sizeof(chunk)));
        ASSERT_EQ(mesh_loop_pump(m->ia[k], m->iq[k], m->res[k], mp, m->rb[k]),
                  (size_t)1);
        /* The answering side's answer rides the same bound session. */
        ASSERT(stream_test_send(id, false, "answer", 6));
        ASSERT_EQ(mesh_loop_pump(m->rb[k], m->rq[k], m->ini[k], mp, m->ia[k]),
                  (size_t)1);
        ASSERT(memcmp(g_last_data, "answer", 6) == 0);

        /* A disconnect swap-removes the first node: the table reorders and
         * the bound session still is not the first match for either end. */
        stream_multi_swap_remove(nm, 0);
        mesh_stream_test_pump_tick();
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)2);
        ASSERT(stream_test_send(id, true, chunk, sizeof(chunk)));
        ASSERT_EQ(mesh_loop_pump(m->ia[k], m->iq[k], m->res[k], mp, m->rb[k]),
                  (size_t)1);

        /* CLOSE is delivered on the bound session, to both ends. */
        struct stream_test_visit v;
        memset(&v, 0, sizeof(v));
        v.id = id;
        v.local_initiator = true;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_close_visit, &v);
        ASSERT(v.found);
        ASSERT_EQ(mesh_loop_pump(m->ia[k], m->iq[k], m->res[k], mp, m->rb[k]),
                  (size_t)1);
        ASSERT_EQ(g_closes, (size_t)2);
        ASSERT_EQ(g_last_close, MESH_STREAM_CLOSED_BY_SERVICE);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)0);
        ASSERT_EQ(stream_multi_decoy_frames(m, mp), (size_t)0);
        PASS();
    }
_test_next:
    return failures;
}

static int stream_test_case_bound_session_lost(
    struct stream_multi *m, struct net_manager *nm, struct msg_processor *mp)
{
    int failures = 0;
    TEST("mesh stream: when the bound session is gone and two others to the "
         "same static remain, the stream ends SESSION_LOST and never "
         "migrates") {
        uint64_t id = UINT64_MAX;
        ASSERT(stream_multi_open_stream(m, nm, mp, &id));
        struct p2p_node *decoys[4] = {m->ia[0], m->rb[0], m->ia[2], m->rb[2]};
        stream_multi_order(nm, m, decoys, 4);

        mesh_stream_test_pump_tick();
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
        /* Nothing was sent on any other session to that peer. */
        ASSERT(!stream_test_send(id, true, "late", 4));
        ASSERT_EQ(stream_multi_decoy_frames(m, mp), (size_t)0);
        PASS();
    }
_test_next:
    return failures;
}

/* The open finds the bound session first; the two other sessions to the
 * same static stay in the table behind it. */
static void stream_multi_bound_first(struct stream_multi *m,
                                     struct net_manager *nm)
{
    const size_t k = STREAM_MULTI_BOUND;
    struct p2p_node *table[6] = {m->ia[k], m->rb[k], m->ia[0],
                                 m->rb[0], m->ia[2], m->rb[2]};
    stream_multi_order(nm, m, table, 6);
}

/* Holds every even id up to the sixteenth toward the peer on the two
 * sessions an open on the bound session does not use: the first `live` by
 * live streams, the rest by verdicts still inside their linger. Nothing
 * frees one before the case has read the id its open took: a live stream
 * ends only when its case closes it, and a verdict stays for its linger. */
static bool stream_multi_hold_elsewhere(struct stream_multi *m, size_t live)
{
    struct noise_transport_snapshot decoy[2];
    if (!p2p_node_noise_snapshot(m->ia[0], &decoy[0]) ||
        !p2p_node_noise_snapshot(m->ia[2], &decoy[1]))
        return false;
    for (size_t n = 0; n <= MESH_STREAM_PER_PEER_MAX; n++) {
        if (!mesh_stream_test_inject(
                STREAM_TEST_ECHO, m->res_pub,
                decoy[n % 2u].transcript_hash,
                decoy[n % 2u].connection_generation, true, 2u * n, 4096u,
                NULL))
            return false;
    }
    for (size_t n = live; n <= MESH_STREAM_PER_PEER_MAX; n++) {
        struct stream_test_visit v;
        memset(&v, 0, sizeof(v));
        v.id = 2u * n;
        v.local_initiator = true;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_close_visit, &v);
        if (!v.found)
            return false;
    }
    mesh_loop_discard(m->ia[0], m->iq[0], m->res[0]);
    mesh_loop_discard(m->ia[2], m->iq[2], m->res[2]);
    return true;
}

/* The open and the service's answer both ride the bound session, and no
 * other session to the peer carries a frame for them. */
static bool stream_multi_answered(struct stream_multi *m,
                                  struct msg_processor *mp)
{
    const size_t k = STREAM_MULTI_BOUND;
    return mesh_loop_pump(m->ia[k], m->iq[k], m->res[k], mp, m->rb[k]) ==
               1u &&
           mesh_loop_pump(m->rb[k], m->rq[k], m->ini[k], mp, m->ia[k]) ==
               1u &&
           g_opens == 1u && g_last_data_len == 5u &&
           memcmp(g_last_data, "re:hi", 5) == 0 &&
           stream_multi_decoy_frames(m, mp) == 0u;
}

/* A verdict holds its id on its own session only: toward the same peer on
 * another session it is not the name of anything a frame can reach. */
static int stream_test_case_verdicts_other_session(
    struct stream_multi *m, struct net_manager *nm, struct msg_processor *mp)
{
    int failures = 0;
    TEST("mesh stream: ids held toward the same static by verdicts on OTHER "
         "sessions do not spend the ids of the session an open uses") {
        stream_multi_bound_first(m, nm);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        ASSERT(stream_multi_hold_elsewhere(m, 0));

        uint64_t id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, m->res_pub,
                                   STREAM_TEST_WINDOW,
                                   (const uint8_t *)"hi", 2, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(id, (uint64_t)0);
        ASSERT(stream_multi_answered(m, mp));
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO), (size_t)2);
        PASS();
    }
_test_next:
    return failures;
}

/* A live stream keeps its id toward its peer on every session: a peer that
 * puts a stream's frames on another of its sessions here must find no
 * other stream under that id to hand them to. */
static int stream_test_case_live_other_session(
    struct stream_multi *m, struct net_manager *nm, struct msg_processor *mp)
{
    int failures = 0;
    TEST("mesh stream: an id live toward the same static on ANOTHER session "
         "is not reused, and the open takes the next one that is free") {
        stream_multi_bound_first(m, nm);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        /* Seven live stay under the per-peer cap, leaving room for exactly
         * one more stream toward the peer. */
        ASSERT(stream_multi_hold_elsewhere(m, MESH_STREAM_PER_PEER_MAX - 1u));

        uint64_t id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, m->res_pub,
                                   STREAM_TEST_WINDOW,
                                   (const uint8_t *)"hi", 2, NULL, &id),
                  MESH_STREAM_OK);
        /* Ids 0 to 12 are live toward the peer on the other sessions. The
         * two past them are verdicts there, so the first of those is the
         * first id nothing live holds. */
        ASSERT_EQ(id, (uint64_t)2u * (MESH_STREAM_PER_PEER_MAX - 1u));
        ASSERT(stream_multi_answered(m, mp));
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO),
                  (size_t)MESH_STREAM_PER_PEER_MAX + 1u);
        PASS();
    }
_test_next:
    return failures;
}

static int stream_test_case_bound_open(struct stream_multi *m,
                                       struct net_manager *nm,
                                       struct msg_processor *mp)
{
    int failures = 0;
    const size_t k = STREAM_MULTI_BOUND;
    TEST("mesh stream: stale bound OPEN emits no bytes and exact session progresses") {
        struct p2p_node *table[6] = {m->ia[0], m->rb[0], m->ia[2],
                                     m->rb[2], m->ia[k], m->rb[k]};
        stream_multi_order(nm, m, table, 6);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        struct noise_transport_snapshot exact, stale;
        ASSERT(p2p_node_noise_snapshot(m->ia[k], &exact));
        stale = exact;
        stale.connection_generation ^= 1u;
        uint64_t id = UINT64_MAX;
        ASSERT(mesh_stream_open_bound(STREAM_TEST_ECHO, m->res_pub, &stale,
                                     STREAM_TEST_WINDOW, (const uint8_t *)"hi", 2,
                                     NULL, &id) != MESH_STREAM_OK);
        ASSERT_EQ(mesh_loop_pump(m->ia[k], m->iq[k], m->res[k], mp, m->rb[k]), (size_t)0);
        ASSERT_EQ(stream_multi_decoy_frames(m, mp), (size_t)0);
        ASSERT_EQ(mesh_stream_open_bound(STREAM_TEST_ECHO, m->res_pub, &exact,
                                        STREAM_TEST_WINDOW, (const uint8_t *)"hi", 2,
                                        NULL, &id), MESH_STREAM_OK);
        ASSERT_EQ(mesh_loop_pump(m->ia[k], m->iq[k], m->res[k], mp, m->rb[k]), (size_t)1);
        ASSERT_EQ(stream_multi_decoy_frames(m, mp), (size_t)0);
        PASS();
    }
_test_next:
    mesh_loop_discard(m->rb[k], m->rq[k], m->ini[k]);
    mesh_stream_test_reset();
    return failures;
}

static void stream_test_clear_raw(struct p2p_node *node, struct send_segment *sentinel)
{
    zcl_mutex_lock(&node->cs_send);
    while (sentinel->next) {
        struct send_segment *next = sentinel->next;
        sentinel->next = next->next;
        send_segment_free(next);
    }
    node->send_tail = sentinel;
    node->send_size = 0;
    node->send_offset = 0;
    zcl_mutex_unlock(&node->cs_send);
}

int stream_test_frame_length_overflow(struct msg_processor *mp,
                                             struct p2p_node *node)
{
    int failures = 0;
    TEST("mesh stream: outbound frame length cannot wrap or exceed the limit") {
        const uint8_t byte = 0;
        struct send_segment *tail = node->send_tail;
        size_t queued = node->send_size;
        /* A wrapping sum must be refused before even allocating the message.
         * The fault also stops a regressed path before it copies SIZE_MAX. */
        zcl_alloc_fault_fail_next("stream_data");
        bool refused_early =
            !mesh_stream_test_write_frame(mp, node, &byte, 1, &byte, SIZE_MAX) &&
            zcl_alloc_fault_armed_label() &&
            !mesh_stream_test_write_frame(mp, node, &byte, SIZE_MAX, &byte, 1) &&
            zcl_alloc_fault_armed_label() &&
            !mesh_stream_test_write_frame(mp, node, &byte, 1, &byte,
                                          MESH_STREAM_FRAME_MAX) &&
            zcl_alloc_fault_armed_label();
        zcl_alloc_fault_clear();
        ASSERT(refused_early);
        ASSERT_EQ(node->send_size, queued);
        ASSERT(node->send_tail == tail);
        PASS();
    }
_test_next:
    return failures;
}

static int stream_test_case_least_queued(struct stream_multi *m,
                                         struct net_manager *nm,
                                         struct msg_processor *mp)
{
    int failures = 0;
    const size_t busy = 0, quiet = 1;
    TEST("mesh stream: choose the least queued authenticated session and bind it") {
        const uint8_t pending[] = {1, 2, 3, 4, 5, 6, 7, 8};
        struct p2p_node *list[] = {m->ia[busy], m->rb[busy], m->ia[quiet]};
        stream_multi_order(nm, m, list, 3);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        struct noise_transport_snapshot selected = {0}, expected = {0};
        ASSERT(boot_mesh_find_session_least_queued(nm, m->res_pub, &selected));
        ASSERT(p2p_node_noise_snapshot(m->ia[busy], &expected));
        ASSERT(memcmp(selected.transcript_hash, expected.transcript_hash, 32) == 0);
        p2p_node_queue_raw(m->ia[busy], pending, sizeof pending);
        ASSERT_EQ(m->ia[busy]->send_size, sizeof pending);
        ASSERT_EQ(m->ia[quiet]->send_size, (size_t)0);
        ASSERT(boot_mesh_find_session_least_queued(nm, m->res_pub, &selected));
        ASSERT(p2p_node_noise_snapshot(m->ia[quiet], &expected));
        ASSERT(memcmp(selected.remote_static, m->res_pub, 32) == 0);
        ASSERT(memcmp(selected.transcript_hash, expected.transcript_hash, 32) == 0);
        struct p2p_node *only[] = {m->ia[busy]};
        stream_multi_order(nm, m, only, 1);
        uint64_t id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open_bound(STREAM_TEST_ECHO, m->res_pub, &selected,
                    STREAM_TEST_WINDOW, (const uint8_t *)"hi", 2, NULL, &id),
                  MESH_STREAM_REFUSED_PEER_NOT_CONNECTED);
        ASSERT(boot_mesh_find_session_least_queued(nm, m->res_pub, &expected));
        ASSERT(p2p_node_noise_snapshot(m->ia[busy], &selected));
        ASSERT(memcmp(selected.transcript_hash, expected.transcript_hash, 32) == 0);
        ASSERT(p2p_node_noise_snapshot(m->ia[quiet], &selected));
        uint8_t stranger[32] = {0};
        ASSERT(!boot_mesh_find_session_least_queued(nm, stranger, &expected));
        stream_multi_order(nm, m, list, 3);
        ASSERT_EQ(mesh_stream_open_bound(STREAM_TEST_ECHO, m->res_pub, &selected,
                    STREAM_TEST_WINDOW, (const uint8_t *)"hi", 2, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(mesh_loop_pump(m->ia[quiet], m->iq[quiet], m->res[quiet], mp,
                                 m->rb[quiet]), (size_t)1);
        PASS();
    }
_test_next:
    stream_test_clear_raw(m->ia[busy], m->iq[busy]);
    mesh_loop_discard(m->rb[quiet], m->rq[quiet], m->ini[quiet]);
    mesh_stream_test_reset();
    return failures;
}

static int stream_test_case_eligibility_limit(struct stream_multi *m,
                                               struct net_manager *nm)
{
    int failures = 0;
    struct p2p_node **saved = nm->nodes;
    size_t saved_count = nm->num_nodes;
    struct p2p_node *nodes[VCS_ZCODE_DHT_SERVICE_MAX_PEERS + 1u];
    TEST("mesh stream: least-queued selection preserves the ready-node bound") {
        for (size_t i = 0; i < VCS_ZCODE_DHT_SERVICE_MAX_PEERS; i++)
            nodes[i] = m->rb[0];
        nodes[VCS_ZCODE_DHT_SERVICE_MAX_PEERS] = m->ia[0];
        nm->nodes = nodes;
        nm->num_nodes = VCS_ZCODE_DHT_SERVICE_MAX_PEERS + 1u;
        struct noise_transport_snapshot snap = {0};
        ASSERT(!boot_mesh_find_session_least_queued(nm, m->res_pub, &snap));
        nodes[VCS_ZCODE_DHT_SERVICE_MAX_PEERS - 1u] = m->ia[0];
        ASSERT(boot_mesh_find_session_least_queued(nm, m->res_pub, &snap));
        ASSERT(memcmp(snap.remote_static, m->res_pub, 32) == 0);
        PASS();
    }
_test_next:
    nm->nodes = saved;
    nm->num_nodes = saved_count;
    return failures;
}

static int stream_drr_test_sessions(struct stream_multi *m, struct net_manager *nm,
                                    struct msg_processor *mp);

int stream_test_case_multi_session(const char *dir,
                                          struct net_manager *nm,
                                          struct msg_processor *mp)
{
    int failures = 0;
    struct p2p_node **saved_nodes = nm->nodes;
    size_t saved_count = nm->num_nodes;
    struct stream_multi m;
    TEST("mesh stream: the multi-session fixture opens") {
        ASSERT(stream_multi_open(&m, nm, dir));
        PASS();
    }
    if (failures == 0) {
        failures += stream_test_case_bound_open(&m, nm, mp);
        failures += stream_test_case_bound_session_found(&m, nm, mp);
        failures += stream_test_case_bound_session_lost(&m, nm, mp);
        failures += stream_test_case_verdicts_other_session(&m, nm, mp);
        failures += stream_test_case_live_other_session(&m, nm, mp);
        failures += stream_test_case_least_queued(&m, nm, mp);
        failures += stream_test_case_eligibility_limit(&m, nm);
        failures += stream_drr_test_sessions(&m, nm, mp);
    }
_test_next:
    nm->nodes = saved_nodes;
    nm->num_nodes = saved_count;
    mesh_stream_test_reset();
    stream_multi_close(&m);
    return failures;
}

#define STREAM_TEST_BULK "test_bulk"
#define STREAM_TEST_INTERACTIVE "test_interactive"

struct stream_test_schedule {
    uint64_t order[27]; /* At most 26 bulk fixtures and one interactive stream. */
    size_t count;
    struct mesh_stream *neighbor;
    struct mesh_stream *last;
    size_t released;
};

static void stream_test_schedule_tick(struct mesh_stream *st, int64_t now,
                                      void *ctx)
{
    (void)now;
    struct stream_test_schedule *s = ctx;
    if (s->count < sizeof(s->order) / sizeof(s->order[0]))
        s->order[s->count] = st->id;
    s->count++;
    if (st->id == 0 && s->neighbor) {
        mesh_stream_close(s->neighbor, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
    }
    if (st->id == 8 && s->last)
        mesh_stream_close(s->last, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
}

static void stream_test_schedule_release_on_close(
    struct mesh_stream *st, enum mesh_stream_refusal reason,
    const uint8_t *payload, size_t len, void *ctx)
{
    (void)reason;
    (void)payload;
    (void)len;
    struct stream_test_schedule *s = ctx;
    s->released++;
    mesh_stream_release(st);
}

static bool stream_test_schedule_find_neighbors(struct mesh_stream *st,
                                                void *ctx)
{
    struct stream_test_schedule *s = ctx;
    if (st->id == 1)
        s->neighbor = st;
    if (st->id == 9)
        s->last = st;
    return true;
}

static bool stream_test_schedule_inject(
    const char *service, const struct noise_transport_snapshot *session,
    uint64_t id)
{
    return mesh_stream_test_inject(service, session->remote_static,
                                   session->transcript_hash,
                                   session->connection_generation, true, id,
                                   STREAM_TEST_WINDOW, NULL);
}

int stream_test_case_tick_fairness(struct p2p_node *a)
{
    int failures = 0;
    struct stream_test_schedule s = {0};
    TEST("mesh stream: interactive runs first and bulk rotates through "
         "late slots before requesting any new traversal") {
        mesh_stream_test_reset();
        struct noise_transport_snapshot session;
        ASSERT(p2p_node_noise_snapshot(a, &session));
        struct mesh_stream_service bulk = {
            .name = STREAM_TEST_BULK,
            .on_tick = stream_test_schedule_tick,
            .ctx = &s,
        };
        struct mesh_stream_service interactive = bulk;
        interactive.name = STREAM_TEST_INTERACTIVE;
        interactive.priority = MESH_STREAM_PRIO_INTERACTIVE;
        ASSERT(mesh_stream_service_register(&bulk));
        ASSERT(mesh_stream_service_register(&interactive));
        const size_t bulk_count = 26u;
        const size_t budget = 8u;
        for (size_t i = 0; i < bulk_count; i++)
            ASSERT(stream_test_schedule_inject(bulk.name, &session, i));
        ASSERT(stream_test_schedule_inject(interactive.name, &session,
                                           bulk_count));

        for (size_t pass = 0; pass < 8u; pass++) {
            size_t start = (pass % 4u) * budget;
            size_t turns = start + budget <= bulk_count ? budget : 2u;
            s.count = 0;
            ASSERT_EQ(mesh_stream_test_pump_tick(), turns == budget);
            ASSERT_EQ(s.count, turns + 1u);
            ASSERT_EQ(s.order[0], bulk_count);
            for (size_t i = 0; i < turns; i++)
                ASSERT_EQ(s.order[i + 1u], start + i);
        }
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    mesh_stream_service_unregister(STREAM_TEST_INTERACTIVE);
    mesh_stream_service_unregister(STREAM_TEST_BULK);
    return failures;
}

int stream_test_case_tick_close(struct mesh_term_fixture *f,
                                      struct p2p_node *a,
                                      struct send_segment *a_queue)
{
    int failures = 0;
    struct stream_test_schedule s = {0};
    TEST("mesh stream: a tick can close and release itself and neighbors "
         "without revisiting their slots or requesting a stale tick") {
        mesh_stream_test_reset();
        struct noise_transport_snapshot session;
        ASSERT(p2p_node_noise_snapshot(a, &session));
        struct mesh_stream_service bulk = {
            .name = STREAM_TEST_BULK,
            .on_tick = stream_test_schedule_tick,
            .on_close = stream_test_schedule_release_on_close,
            .ctx = &s,
        };
        ASSERT(mesh_stream_service_register(&bulk));
        for (size_t i = 0; i < 10u; i++)
            ASSERT(stream_test_schedule_inject(bulk.name, &session, i));
        mesh_stream_visit(bulk.name, stream_test_schedule_find_neighbors, &s);

        ASSERT(!mesh_stream_test_pump_tick());
        ASSERT_EQ(s.released, (size_t)3);
        ASSERT_EQ(mesh_stream_test_live_count(bulk.name), (size_t)7);
        ASSERT_EQ(s.count, (size_t)8);
        ASSERT_EQ(s.order[0], UINT64_C(0));
        for (size_t i = 1; i < s.count; i++)
            ASSERT_EQ(s.order[i], i + 1u);
        s.count = 0;
        s.last = NULL;
        ASSERT(!mesh_stream_test_pump_tick());
        ASSERT_EQ(s.count, (size_t)7);
        ASSERT_EQ(s.order[0], UINT64_C(2));
        ASSERT_EQ(s.order[6], UINT64_C(8));
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    mesh_stream_service_unregister(STREAM_TEST_BULK);
    mesh_loop_discard(a, a_queue, f->res_term);
    return failures;
}

int stream_test_case_tick_idle(struct p2p_node *a)
{
    int failures = 0;
    struct stream_test_schedule s = {0};
    TEST("mesh stream: empty and exact-budget steps request no follow-up "
         "with disconnected streams or streams that have no tick callback") {
        mesh_stream_test_reset();
        ASSERT(!mesh_stream_test_pump_tick());
        struct noise_transport_snapshot session;
        ASSERT(p2p_node_noise_snapshot(a, &session));
        struct mesh_stream_service bulk = {
            .name = STREAM_TEST_BULK,
            .on_tick = stream_test_schedule_tick,
            .ctx = &s,
        };
        ASSERT(mesh_stream_service_register(&bulk));
        struct noise_transport_snapshot disconnected = session;
        disconnected.connection_generation++;
        ASSERT(stream_test_schedule_inject(bulk.name, &disconnected, 9u));
        for (size_t i = 0; i < 8u; i++)
            ASSERT(stream_test_schedule_inject(bulk.name, &session, i));
        ASSERT(stream_test_schedule_inject(STREAM_TEST_ECHO, &session, 8u));
        ASSERT(stream_test_schedule_inject(bulk.name, &disconnected, 10u));
        for (size_t pass = 0; pass < 3u; pass++) {
            s.count = 0;
            ASSERT(!mesh_stream_test_pump_tick());
            ASSERT_EQ(s.count, (size_t)8);
        }
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    mesh_stream_service_unregister(STREAM_TEST_BULK);
    return failures;
}

static const uint8_t g_drr_test_payload[MESH_STREAM_PAYLOAD_MAX];

struct stream_drr_probe {
    uint32_t frame;
    uint32_t allowance;
    uint32_t quantum;
    unsigned calls;
    unsigned short_by_one;
    uint64_t bytes;
    bool attempt;
    bool throttled;
    bool single_frame;
    bool failed;
};

static enum mesh_stream_send_state stream_drr_test_send(
    struct mesh_stream *st, uint32_t allowance, void *ctx)
{
    (void)ctx;
    struct stream_drr_probe *probe = st->service_state;
    probe->allowance = allowance;
    probe->calls++;
    if (probe->throttled)
        return MESH_STREAM_SEND_BLOCKED;
    if (allowance + 1u == probe->frame)
        probe->short_by_one++;
    if (allowance < probe->frame && !probe->attempt)
        return MESH_STREAM_SEND_READY;
    if (!mesh_stream_send(st, g_drr_test_payload, probe->frame)) {
        probe->failed |= allowance >= probe->frame;
        return MESH_STREAM_SEND_BLOCKED;
    }
    probe->bytes += probe->frame;
    return probe->single_frame ? MESH_STREAM_SEND_IDLE : MESH_STREAM_SEND_READY;
}

static bool stream_drr_mark(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    mesh_stream_mark_send_ready(st);
    struct stream_drr_probe *probe = st->service_state;
    if (probe->quantum)
        st->quantum_bytes = probe->quantum;
    return true;
}

static bool stream_drr_inject(const struct stream_test_link *link, const char *service,
                              uint64_t id, struct stream_drr_probe *probe)
{
    struct noise_transport_snapshot session;
    if (!p2p_node_noise_snapshot(link->node, &session) ||
        !mesh_stream_test_inject(service, session.remote_static,
                                 session.transcript_hash, session.connection_generation,
                                 true, id, MESH_STREAM_INITIAL_WINDOW, probe))
        return false;
    mesh_stream_visit(service, stream_drr_mark, NULL);
    return true;
}

static bool stream_drr_take(const struct stream_test_link *link, uint64_t *id)
{
    uint8_t frame[MESH_STREAM_FRAME_MAX], kind = 0;
    bool more = false;
    *id = UINT64_MAX;
    size_t len = mesh_loop_take(link->node, link->queue, link->peer_transport,
                                frame, sizeof(frame), &more);
    if (!more)
        return true;
    const size_t header = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 2u;
    if (len <= header ||
        !mesh_stream_test_read_header(frame, len, &kind, id) ||
        kind != MESH_STREAM_KIND_DATA)
        return false;
    uint8_t window[32];
    size_t window_len = stream_test_window_frame(*id, (uint32_t)(len - header),
                                                 window, sizeof(window));
    return window_len && mesh_stream_frame(link->mp, link->node, window, window_len, NULL);
}

static bool stream_drr_turn(const struct stream_test_link *link, uint64_t *id)
{
    (void)mesh_stream_dispatch_send();
    return stream_drr_take(link, id);
}

static bool stream_drr_balanced(uint64_t small, uint64_t large)
{
    uint64_t total = small + large;
    uint64_t delta = small < large ? large - small : small - large;
    return 40u * delta <= total &&
           100u * total * total >= 198u * (small * small + large * large);
}

static int stream_drr_test_short(const struct stream_test_link *first,
                                 const struct stream_test_link *second)
{
    int failures = 0;
    struct stream_drr_probe a = {.frame = 1500, .quantum = 1499,
                                 .attempt = true, .single_frame = true};
    struct stream_drr_probe b = {.frame = 512, .single_frame = true};
    TEST("mesh stream DRR: one byte short yields to B then retries A without WINDOW") {
        ASSERT(stream_drr_inject(first, STREAM_TEST_BULK, 0, &a));
        ASSERT(stream_drr_inject(second, STREAM_TEST_BULK, 2, &b));
        ASSERT(mesh_stream_dispatch_send());
        ASSERT_EQ(a.short_by_one, 1u);
        ASSERT_EQ(a.bytes + b.bytes, UINT64_C(0));
        ASSERT(mesh_stream_dispatch_send());
        ASSERT_EQ(b.bytes, UINT64_C(512));
        ASSERT_EQ(a.calls, 1u);
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT_EQ(a.bytes, UINT64_C(1500));
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT_EQ(a.calls, 2u);
        ASSERT_EQ(b.calls, 1u);
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    mesh_loop_discard(first->node, first->queue, first->peer_transport);
    mesh_loop_discard(second->node, second->queue, second->peer_transport);
    return failures;
}

static int stream_drr_test_sessions(struct stream_multi *m, struct net_manager *nm,
                                    struct msg_processor *mp)
{
    int failures = 0;
    const struct mesh_stream_service bulk = {
        .name = STREAM_TEST_BULK, .on_send_ready = stream_drr_test_send,
    };
    struct stream_drr_probe small = {.frame = 512};
    struct stream_drr_probe large = {.frame = (uint32_t)MESH_STREAM_PAYLOAD_MAX};
    const struct stream_test_link first = {mp, m->ia[0], m->iq[0], m->res[0]};
    const struct stream_test_link second = {mp, m->ia[1], m->iq[1], m->res[1]};
    struct p2p_node *nodes[] = {first.node, second.node};
    TEST("mesh stream DRR: independent sessions share bytes with 512 and 65280 byte frames") {
        mesh_stream_test_reset();
        stream_multi_order(nm, m, nodes, 2);
        ASSERT(mesh_stream_service_register(&bulk));
        failures += stream_drr_test_short(&first, &second);
        ASSERT(stream_drr_inject(&first, bulk.name, 0, &small));
        ASSERT(stream_drr_inject(&second, bulk.name, 2, &large));
        for (unsigned n = 0; n < 4096; n++) {
            uint64_t id;
            ASSERT(stream_drr_turn(&first, &id));
            ASSERT(id == UINT64_MAX || id == 0);
            ASSERT(stream_drr_take(&second, &id));
            ASSERT(id == UINT64_MAX || id == 2);
        }
        ASSERT(!small.failed && !large.failed);
        ASSERT(large.bytes > 20u * MESH_STREAM_PAYLOAD_MAX);
        ASSERT(stream_drr_balanced(small.bytes, large.bytes));
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    mesh_stream_service_unregister(bulk.name);
    return failures;
}

static int stream_drr_test_fair(const struct stream_test_link *link, bool priority)
{
    int failures = 0;
    struct stream_drr_probe small = {.frame = 512};
    struct stream_drr_probe large = {.frame = (uint32_t)MESH_STREAM_PAYLOAD_MAX};
    const char *small_service = priority ? STREAM_TEST_INTERACTIVE : STREAM_TEST_BULK;
    TEST(priority ? "mesh stream DRR: interactive goes first and bulk gets a bounded turn"
                  : "mesh stream DRR: 512 and 65280 byte bulk frames share bytes equally") {
        ASSERT(stream_drr_inject(link, STREAM_TEST_BULK, 2, &large));
        ASSERT(stream_drr_inject(link, small_service, 0, &small));
        uint64_t id = UINT64_MAX;
        ASSERT(stream_drr_turn(link, &id));
        if (priority)
            ASSERT_EQ(id, UINT64_C(0));
        uint64_t last_bulk_at = 0;
        for (unsigned n = 1; n < 4096; n++) {
            ASSERT(stream_drr_turn(link, &id));
            if (priority && id == 2) {
                ASSERT(small.bytes - last_bulk_at <= MESH_STREAM_PAYLOAD_MAX);
                last_bulk_at = small.bytes;
            }
        }
        ASSERT(!small.failed && !large.failed);
        ASSERT(large.bytes > 20u * MESH_STREAM_PAYLOAD_MAX);
        ASSERT(stream_drr_balanced(small.bytes, large.bytes));
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    mesh_loop_discard(link->node, link->queue, link->peer_transport);
    return failures;
}

static int stream_drr_test_idle(const struct stream_test_link *link)
{
    int failures = 0;
    struct stream_drr_probe probe = {.frame = 512, .single_frame = true};
    TEST("mesh stream DRR: idle clears deficit and a failed admission spends none") {
        ASSERT(stream_drr_inject(link, STREAM_TEST_BULK, 0, &probe));
        uint64_t id;
        ASSERT(stream_drr_turn(link, &id));
        ASSERT_EQ(id, UINT64_C(0));
        ASSERT_EQ(probe.allowance, (uint32_t)MESH_STREAM_PAYLOAD_MAX);
        ASSERT(!mesh_stream_dispatch_send());
        mesh_stream_visit(STREAM_TEST_BULK, stream_drr_mark, NULL);
        zcl_alloc_fault_fail_next("stream_data");
        ASSERT(stream_drr_turn(link, &id));
        ASSERT_EQ(id, UINT64_MAX);
        ASSERT(probe.failed);
        ASSERT_EQ(probe.bytes, UINT64_C(512));
        mesh_stream_visit(STREAM_TEST_BULK, stream_drr_mark, NULL);
        ASSERT(stream_drr_turn(link, &id));
        ASSERT_EQ(id, UINT64_C(0));
        ASSERT_EQ(probe.allowance, (uint32_t)MESH_STREAM_PAYLOAD_MAX);
        ASSERT_EQ(probe.bytes, UINT64_C(1024));
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    mesh_loop_discard(link->node, link->queue, link->peer_transport);
    return failures;
}

static bool stream_drr_exhaust(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    st->send_credit = 0;
    return true;
}

static bool stream_drr_window(const struct stream_test_link *link, uint32_t credit)
{
    uint8_t window[32];
    size_t len = stream_test_window_frame(0, credit, window, sizeof(window));
    return len && mesh_stream_frame(link->mp, link->node, window, len, NULL);
}

static int stream_drr_test_credit(const struct stream_test_link *link)
{
    int failures = 0;
    struct stream_drr_probe p = {.frame = 1500, .quantum = 512,
                                 .attempt = true, .single_frame = true};
    TEST("mesh stream DRR: zero and partial credit park until sufficient WINDOW") {
        ASSERT(stream_drr_inject(link, STREAM_TEST_BULK, 0, &p));
        mesh_stream_visit(STREAM_TEST_BULK, stream_drr_exhaust, NULL);
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT_EQ(p.calls, 0u);
        ASSERT(stream_drr_window(link, 1499));
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT_EQ(p.calls, 1u);
        ASSERT_EQ(p.bytes, UINT64_C(0));
        ASSERT(stream_drr_window(link, 1));
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT_EQ(p.calls, 2u);
        ASSERT_EQ(p.bytes, UINT64_C(1500));
        ASSERT(!mesh_stream_dispatch_send());
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    mesh_loop_discard(link->node, link->queue, link->peer_transport);
    return failures;
}

static int stream_drr_test_large(const struct stream_test_link *link)
{
    int failures = 0;
    struct stream_drr_probe p = {.frame = 1500, .quantum = 512};
    TEST("mesh stream DRR: idle jumbo charges three rounds and respects policy and allocation") {
        ASSERT(stream_drr_inject(link, STREAM_TEST_BULK, 0, &p));
        ASSERT(mesh_stream_dispatch_send());
        ASSERT_EQ(p.bytes, UINT64_C(1500));
        p.frame = 36;
        ASSERT(mesh_stream_dispatch_send());
        ASSERT_EQ(p.allowance, 36u);
        ASSERT_EQ(p.bytes, UINT64_C(1536));
        p.frame = 1500;
        p.throttled = true;
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT_EQ(p.calls, 3u);
        p.throttled = false;
        mesh_stream_test_reset();
        ASSERT(stream_drr_inject(link, STREAM_TEST_BULK, 2, &p));
        zcl_alloc_fault_fail_next("stream_data");
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT(p.failed);
        ASSERT(!mesh_stream_dispatch_send());
        ASSERT_EQ(p.calls, 4u);
        ASSERT_EQ(p.bytes, UINT64_C(1536));
        PASS();
    }
_test_next:
    zcl_alloc_fault_clear();
    mesh_stream_test_reset();
    mesh_loop_discard(link->node, link->queue, link->peer_transport);
    return failures;
}

static int stream_drr_test_boundary(const struct stream_test_link *link)
{
    int failures = 0;
    struct stream_drr_probe interactive = {.frame = 673, .attempt = true};
    struct stream_drr_probe bulk = {.frame = (uint32_t)MESH_STREAM_PAYLOAD_MAX};
    TEST("mesh stream DRR: one-byte interactive shortfalls preserve Jain fairness") {
        ASSERT(stream_drr_inject(link, STREAM_TEST_BULK, 2, &bulk));
        ASSERT(stream_drr_inject(link, STREAM_TEST_INTERACTIVE, 0, &interactive));
        unsigned gap = 0, longest = 0;
        for (unsigned i = 0; i < 4096 && bulk.bytes < 32u * MESH_STREAM_PAYLOAD_MAX; i++) {
            uint64_t id;
            ASSERT(stream_drr_turn(link, &id));
            gap = id == 0 ? 0 : gap + 1u;
            if (gap > longest)
                longest = gap;
        }
        ASSERT(!interactive.failed && !bulk.failed);
        ASSERT_EQ(bulk.bytes, 32u * MESH_STREAM_PAYLOAD_MAX);
        ASSERT(interactive.short_by_one >= 32u);
        ASSERT(longest <= 4u);
        ASSERT(stream_drr_balanced(interactive.bytes, bulk.bytes));
        printf(" DRR interactive=%llu bulk=%llu max_gap=%u short=%u ",
               (unsigned long long)interactive.bytes, (unsigned long long)bulk.bytes,
               longest, interactive.short_by_one);
        PASS();
    }
_test_next:
    mesh_stream_test_reset();
    mesh_loop_discard(link->node, link->queue, link->peer_transport);
    return failures;
}

int stream_drr_test(const struct stream_test_link *link)
{
    int failures = 0;
    struct mesh_stream_service bulk = {
        .name = STREAM_TEST_BULK, .on_send_ready = stream_drr_test_send,
    };
    struct mesh_stream_service interactive = bulk;
    interactive.name = STREAM_TEST_INTERACTIVE;
    interactive.priority = MESH_STREAM_PRIO_INTERACTIVE;
    TEST("mesh stream DRR: the scheduler accepts pull producers in both classes") {
        ASSERT(mesh_stream_service_register(&bulk));
        ASSERT(mesh_stream_service_register(&interactive));
        failures += stream_drr_test_fair(link, false);
        failures += stream_drr_test_fair(link, true);
        failures += stream_drr_test_idle(link);
        failures += stream_drr_test_credit(link);
        failures += stream_drr_test_large(link);
        failures += stream_drr_test_boundary(link);
        if (failures)
            goto _test_next;
        PASS();
    }
_test_next:
    mesh_stream_service_unregister(interactive.name);
    mesh_stream_service_unregister(bulk.name);
    return failures;
}
