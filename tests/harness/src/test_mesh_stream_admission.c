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

/* ── Many peers on one loopback link ─────────────────────────────────── */

/* A hand-set clock for OPEN cadence and the send-queue timestamps taken
 * while exercising it. Advance both hands with each test step. */
int64_t g_stream_test_wall_s;

static int64_t stream_test_now_wall_ms(void *self)
{
    (void)self;
    return g_stream_test_wall_s * 1000;
}

static int64_t stream_test_now_monotonic_ns(void *self)
{
    (void)self;
    return g_stream_test_wall_s * 1000000000LL;
}

const clock_iface_t g_stream_test_clock = {
    .now_monotonic_ns = stream_test_now_monotonic_ns,
    .now_wall_ms = stream_test_now_wall_ms,
    .self = NULL,
};

void stream_test_peer_key(uint8_t out[32], uint8_t n)
{
    memset(out, (int)(0x40u + n), 32);
}

/* The responder end of the loopback link, for answers a test reads back. */

/* One OPEN of `service` from the stand-in peer `peer`, delivered to the
 * responder. Returns the reason byte of the CLOSE the responder answered
 * with, or -1 when it answered nothing (the stream was admitted). */
int stream_test_open_as(const struct stream_test_link *lk,
                               const uint8_t peer[32], uint64_t id,
                               const char *service)
{
    uint8_t frame[MESH_LOOP_WIRE_MAX];
    size_t frame_len = mesh_stream_test_open_frame(
        id, STREAM_TEST_WINDOW, service, NULL, 0, frame, sizeof(frame));
    if (frame_len == 0)
        return -2;
    if (!mesh_stream_test_frame_as(lk->mp, lk->node, peer, frame, frame_len))
        return -2;
    uint8_t answer[MESH_LOOP_WIRE_MAX];
    bool more = false;
    size_t answer_len = mesh_loop_take(lk->node, lk->queue,
                                       lk->peer_transport, answer,
                                       sizeof(answer), &more);
    if (!more)
        return -1;
    uint8_t kind = 0;
    if (!mesh_stream_test_read_header(answer, answer_len, &kind, NULL) ||
        kind != MESH_STREAM_KIND_CLOSE)
        return -2;
    return answer[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u];
}

/* A live pairing row for a stand-in peer, valid over any clock the test
 * installs. */
bool stream_test_pair_stand_in(struct mesh_term_fixture *f,
                                      const uint8_t peer[32], uint8_t n)
{
    struct db_mesh_pairing row;
    memset(&row, 0, sizeof(row));
    memcpy(row.network_genesis, f->genesis, 32);
    memset(row.peer_master_pubkey, (int)(0x80u + n), 32);
    memcpy(row.peer_noise_pubkey, peer, 32);
    row.capability_mask = MESH_PAIRING_CAP_TERMINAL_EXEC;
    row.delegation_sequence = 1;
    row.paired_at = STREAM_TEST_PAIRED_AT;
    row.expires_at = STREAM_TEST_PAIRING_EXPIRES;
    if (!mesh_pairing_id_derive(row.network_genesis, row.peer_master_pubkey,
                                row.peer_noise_pubkey, row.pairing_id))
        return false;
    return db_mesh_pairing_insert(&f->ndb, &row);
}

bool stream_test_end_all_visit(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
    return true;
}

static bool stream_test_release_all_visit(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
    mesh_stream_release(st);
    return true;
}

static bool stream_test_count_ended_visit(struct mesh_stream *st, void *ctx)
{
    if (st->ended)
        (*(size_t *)ctx)++;
    return true;
}

/* Case runners called from the group below; each owns its failure count
 * and its own teardown, so the group's own branching stays small. */

int stream_test_case_ninth_paired(struct mesh_term_fixture *f,
                                         struct p2p_node *a,
                                         struct send_segment *a_queue,
                                         struct msg_processor *mp,
                                         struct p2p_node *b,
                                         struct send_segment *b_queue)
{
    int failures = 0;
    TEST("mesh stream: a ninth paired peer opens when both cadence tables "
         "are full in the same second") {
        mesh_loop_discard(a, a_queue, f->res_term);
        mesh_loop_discard(b, b_queue, f->term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        ASSERT(stream_test_register(STREAM_TEST_GUARD,
                                    MESH_PAIRING_CAP_TERMINAL_EXEC));
        struct stream_test_link lk = {mp, b, b_queue, f->term_peer.ini};
        g_stream_test_wall_s = INT64_C(3000000);
        clock_set_default(&g_stream_test_clock);
        for (uint8_t n = 0; n <= MESH_STREAM_PER_PEER_MAX; n++) {
            uint8_t peer[32];
            stream_test_peer_key(peer, (uint8_t)(60u + n));
            ASSERT(stream_test_pair_stand_in(f, peer, (uint8_t)(60u + n)));
        }

        /* Eight paired peers take every paired slot of this second. */
        for (uint8_t n = 0; n < MESH_STREAM_PER_PEER_MAX; n++) {
            uint8_t peer[32];
            stream_test_peer_key(peer, (uint8_t)(60u + n));
            ASSERT_EQ(stream_test_open_as(&lk, peer, 0, STREAM_TEST_GUARD),
                      -1);
        }
        /* Eight strangers take every unpaired slot of the same second. */
        for (uint8_t n = 21; n < 21u + MESH_STREAM_PER_PEER_MAX; n++) {
            uint8_t stranger[32];
            stream_test_peer_key(stranger, n);
            ASSERT_EQ(stream_test_open_as(&lk, stranger, 0,
                                          STREAM_TEST_GUARD),
                      MESH_STREAM_REFUSED_PEER_UNPAIRED);
        }
        /* The ninth paired peer has no slot in either table and is
         * still served. */
        uint8_t ninth[32];
        stream_test_peer_key(ninth, (uint8_t)(60u + MESH_STREAM_PER_PEER_MAX));
        ASSERT_EQ(stream_test_open_as(&lk, ninth, 0, STREAM_TEST_GUARD), -1);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD),
                  (size_t)(MESH_STREAM_PER_PEER_MAX + 1u));
        PASS();
    }
_test_next:
    clock_reset_default();
    mesh_stream_service_unregister(STREAM_TEST_GUARD);
    return failures;
}

int stream_test_case_live_tiers(struct mesh_term_fixture *f,
                                      const struct stream_test_link *lk)
{
    int failures = 0;
    TEST("mesh stream: a saturated paired peer leaves room for other peers") {
        mesh_stream_test_reset();
        ASSERT(stream_test_register(STREAM_TEST_GUARD,
                                    MESH_PAIRING_CAP_TERMINAL_EXEC));
        uint8_t paired_a[32], paired_b[32], unpaired[32];
        stream_test_peer_key(paired_a, 83);
        stream_test_peer_key(unpaired, 84);
        stream_test_peer_key(paired_b, 85);
        ASSERT(stream_test_pair_stand_in(f, paired_a, 83));
        ASSERT(stream_test_pair_stand_in(f, paired_b, 85));
        g_stream_test_wall_s = INT64_C(3400000);
        clock_set_default(&g_stream_test_clock);

        for (uint64_t i = 0; i < MESH_STREAM_PAIRED_PER_PEER_MAX; i++)
            ASSERT_EQ(stream_test_open_as(lk, paired_a, 2u * i,
                                          STREAM_TEST_GUARD), -1);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD),
                  (size_t)MESH_STREAM_PAIRED_PER_PEER_MAX);
        ASSERT_EQ(stream_test_open_as(lk, paired_b, 0, STREAM_TEST_GUARD), -1);
        ASSERT_EQ(stream_test_open_as(lk, paired_b, 2, STREAM_TEST_GUARD), -1);
        ASSERT_EQ(stream_test_open_as(lk, paired_a,
                                      2u * MESH_STREAM_PAIRED_PER_PEER_MAX,
                                      STREAM_TEST_GUARD),
                  MESH_STREAM_REFUSED_CAP);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_GUARD),
                  (size_t)MESH_STREAM_PAIRED_PER_PEER_MAX + 2u);

        for (uint64_t i = 0; i < MESH_STREAM_PER_PEER_MAX; i++)
            ASSERT_EQ(stream_test_open_as(lk, unpaired, 2u * i,
                                          STREAM_TEST_ECHO), -1);
        g_stream_test_wall_s++;
        ASSERT_EQ(stream_test_open_as(lk, unpaired, 2u * MESH_STREAM_PER_PEER_MAX,
                                      STREAM_TEST_ECHO),
                  MESH_STREAM_REFUSED_CAP);
        ASSERT_EQ(mesh_stream_test_live_count(STREAM_TEST_ECHO),
                  (size_t)MESH_STREAM_PER_PEER_MAX);
        PASS();
    }
_test_next:
    clock_reset_default();
    mesh_stream_test_reset();
    mesh_stream_service_unregister(STREAM_TEST_GUARD);
    return failures;
}

int stream_test_case_paired_cadence_tier(struct mesh_term_fixture *f,
                                                struct p2p_node *a,
                                                struct send_segment *a_queue,
                                                struct msg_processor *mp,
                                                struct p2p_node *b,
                                                struct send_segment *b_queue)
{
    int failures = 0;
    static const char k_compile_svc[] = "test_paired_cap";
    TEST("mesh stream: paired peer sustains 256 OPENs/s while unpaired stays "
         "at 8/s and denied pairing demotes immediately") {
        mesh_loop_discard(a, a_queue, f->res_term);
        mesh_loop_discard(b, b_queue, f->term_peer.ini);
        mesh_stream_test_reset();
        stream_test_counters_reset();
        ASSERT(stream_test_register(STREAM_TEST_GUARD,
                                    MESH_PAIRING_CAP_TERMINAL_EXEC));
        ASSERT(stream_test_register(k_compile_svc, MESH_PAIRING_CAP_COMPILE));
        struct stream_test_link lk = {mp, b, b_queue, f->term_peer.ini};
        uint8_t paired[32], unpaired[32];
        stream_test_peer_key(paired, 80);
        stream_test_peer_key(unpaired, 81);
        ASSERT(stream_test_pair_stand_in(f, paired, 80));
        g_stream_test_wall_s = INT64_C(3500000);
        clock_set_default(&g_stream_test_clock);

        /* Paired peer opens and completes MESH_STREAM_PAIRED_OPEN_RATE_PER_SECOND
         * streams in a single second; the next OPEN is rate-refused. */
        for (uint32_t i = 0; i < MESH_STREAM_PAIRED_OPEN_RATE_PER_SECOND; i++) {
            ASSERT_EQ(stream_test_open_as(&lk, paired, (uint64_t)(2u * i),
                                          STREAM_TEST_GUARD),
                      -1);
            mesh_stream_visit(STREAM_TEST_GUARD,
                                 stream_test_release_all_visit, NULL);
            mesh_loop_discard(b, b_queue, f->term_peer.ini);
        }
        ASSERT_EQ(stream_test_open_as(
                      &lk, paired,
                      (uint64_t)(2u * MESH_STREAM_PAIRED_OPEN_RATE_PER_SECOND),
                      STREAM_TEST_GUARD),
                  MESH_STREAM_REFUSED_RATE);

        /* Unpaired peer remains strictly capped at 8 OPENs/s. */
        for (uint32_t i = 0; i < MESH_STREAM_OPEN_RATE_PER_SECOND; i++) {
            ASSERT_EQ(stream_test_open_as(&lk, unpaired, (uint64_t)(2u * i),
                                          STREAM_TEST_ECHO),
                      -1);
            mesh_stream_visit(STREAM_TEST_ECHO,
                                 stream_test_release_all_visit, NULL);
            mesh_loop_discard(b, b_queue, f->term_peer.ini);
        }
        ASSERT_EQ(stream_test_open_as(
                      &lk, unpaired,
                      (uint64_t)(2u * MESH_STREAM_OPEN_RATE_PER_SECOND),
                      STREAM_TEST_ECHO),
                  MESH_STREAM_REFUSED_RATE);

        /* Next second: paired peer uses 9 OPENs, then hits an unauthorized
         * capability -> demoted with count preserved -> next OPEN refused by
         * unpaired 8/s cap immediately without resetting the second's budget. */
        g_stream_test_wall_s++;
        for (uint32_t i = 0; i <= MESH_STREAM_OPEN_RATE_PER_SECOND; i++) {
            ASSERT_EQ(stream_test_open_as(&lk, paired, (uint64_t)(2u * i),
                                          STREAM_TEST_GUARD),
                      -1);
            mesh_stream_visit(STREAM_TEST_GUARD,
                                 stream_test_release_all_visit, NULL);
            mesh_loop_discard(b, b_queue, f->term_peer.ini);
        }
        ASSERT_EQ(stream_test_open_as(&lk, paired, 200u, k_compile_svc),
                  MESH_STREAM_REFUSED_PEER_UNPAIRED);
        ASSERT_EQ(stream_test_open_as(&lk, paired, 202u, STREAM_TEST_GUARD),
                  MESH_STREAM_REFUSED_RATE);
        PASS();
    }
_test_next:
    clock_reset_default();
    mesh_stream_service_unregister(k_compile_svc);
    mesh_stream_service_unregister(STREAM_TEST_GUARD);
    return failures;
}

/* `held` local opens toward the responder on the session `a` holds, ids
 * 0, 2, 4, ..., all ended: verdicts inside their linger, each still
 * holding its id on that session. The frames their ending wrote are
 * dropped, so the queue keeps nothing of theirs. */
static bool stream_test_hold_verdicts(struct mesh_term_fixture *f,
                                      struct p2p_node *a,
                                      struct send_segment *a_queue,
                                      size_t held)
{
    struct noise_transport_snapshot session;
    if (!p2p_node_noise_snapshot(a, &session))
        return false;
    for (size_t n = 0; n < held; n++) {
        if (!mesh_stream_test_inject(STREAM_TEST_ECHO, f->resp_noise_pub,
                                     session.transcript_hash,
                                     session.connection_generation, true,
                                     2u * (uint64_t)n, 4096u, NULL))
            return false;
    }
    mesh_stream_visit(STREAM_TEST_ECHO, stream_test_end_all_visit, NULL);
    mesh_loop_discard(a, a_queue, f->res_term);
    return true;
}

int stream_test_case_failed_open_keeps_ended(
    struct mesh_term_fixture *f, struct p2p_node *a,
    struct send_segment *a_queue, struct p2p_node *b,
    struct send_segment *b_queue)
{
    int failures = 0;
    TEST("mesh stream: a local open that fails after picking an ended slot "
         "leaves that slot and its verdict in place") {
        mesh_loop_discard(a, a_queue, f->res_term);
        mesh_loop_discard(b, b_queue, f->term_peer.ini);
        mesh_stream_test_reset();
        /* Every id the local open can name is held toward the responder on
         * the session it will use, so the table is all verdicts and the
         * open has nothing left to pick. */
        ASSERT(stream_test_hold_verdicts(f, a, a_queue,
                                         MESH_STREAM_TABLE_MAX));
        stream_test_counters_reset();

        uint64_t local_id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f->resp_noise_pub,
                                   STREAM_TEST_WINDOW, NULL, 0, NULL,
                                   &local_id),
                  MESH_STREAM_REFUSED_ID_IN_USE);
        ASSERT_EQ(g_releases, (size_t)0);
        size_t ended = 0;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_count_ended_visit,
                          &ended);
        ASSERT_EQ(ended, (size_t)MESH_STREAM_TABLE_MAX);
        PASS();
    }
_test_next:
    return failures;
}

/* An id is named per session: a frame arrives on one session, and a verdict
 * keeps its id through the linger so a late frame can never reach a new
 * stream under an old name. That hold is the session's own. */
int stream_test_case_ended_id_kept(struct mesh_term_fixture *f,
                                          struct p2p_node *a,
                                          struct send_segment *a_queue,
                                          struct msg_processor *mp,
                                          struct p2p_node *b,
                                          struct send_segment *b_queue)
{
    int failures = 0;
    TEST("mesh stream: an id an ended verdict still holds on the session an "
         "open uses is not reused while it lingers") {
        mesh_loop_discard(a, a_queue, f->res_term);
        mesh_loop_discard(b, b_queue, f->term_peer.ini);
        mesh_stream_test_reset();
        ASSERT(stream_test_hold_verdicts(f, a, a_queue, 1));
        stream_test_counters_reset();

        /* The open takes a free slot and the next id, and leaves the
         * verdict in place. */
        uint64_t id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f->resp_noise_pub,
                                   STREAM_TEST_WINDOW,
                                   (const uint8_t *)"hi", 2, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(id, (uint64_t)2);
        ASSERT_EQ(g_releases, (size_t)0);
        size_t ended = 0;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_count_ended_visit,
                          &ended);
        ASSERT_EQ(ended, (size_t)1);
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f->res_term, mp, b), (size_t)1);
        ASSERT_EQ(mesh_loop_pump(b, b_queue, f->term_peer.ini, mp, a),
                  (size_t)1);
        ASSERT_EQ(g_opens, (size_t)1);
        ASSERT(memcmp(g_last_data, "re:hi", 5) == 0);
        PASS();
    }
_test_next:
    return failures;
}

/* The board lane asks a peer for a page every five seconds, and each
 * answer keeps its id through a linger of sixty: about thirteen ids held
 * at once on one session, by a lane doing exactly what it was told. */
int stream_test_case_verdicts_leave_room(struct mesh_term_fixture *f,
                                                struct p2p_node *a,
                                                struct send_segment *a_queue,
                                                struct msg_processor *mp,
                                                struct p2p_node *b,
                                                struct send_segment *b_queue)
{
    int failures = 0;
    TEST("mesh stream: ended verdicts of a session leave an open an id "
         "until they fill the table") {
        mesh_loop_discard(a, a_queue, f->res_term);
        mesh_loop_discard(b, b_queue, f->term_peer.ini);
        mesh_stream_test_reset();
        ASSERT(stream_test_hold_verdicts(f, a, a_queue, 13));
        stream_test_counters_reset();

        /* Thirteen ids taken, so the open takes the fourteenth and the
         * verdicts keep theirs. */
        uint64_t id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f->resp_noise_pub,
                                   STREAM_TEST_WINDOW,
                                   (const uint8_t *)"hi", 2, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(id, (uint64_t)26);
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f->res_term, mp, b), (size_t)1);
        ASSERT_EQ(mesh_loop_pump(b, b_queue, f->term_peer.ini, mp, a),
                  (size_t)1);
        ASSERT_EQ(g_opens, (size_t)1);
        ASSERT(memcmp(g_last_data, "re:hi", 5) == 0);
        size_t ended = 0;
        mesh_stream_visit(STREAM_TEST_ECHO, stream_test_count_ended_visit,
                          &ended);
        ASSERT_EQ(ended, (size_t)13);
        ASSERT_EQ(g_releases, (size_t)0);

        /* One candidate per slot the table holds: while a slot is free
         * the last candidate is there to take. */
        mesh_loop_discard(a, a_queue, f->res_term);
        mesh_loop_discard(b, b_queue, f->term_peer.ini);
        mesh_stream_test_reset();
        ASSERT(stream_test_hold_verdicts(f, a, a_queue,
                                         MESH_STREAM_TABLE_MAX - 1u));
        id = UINT64_MAX;
        ASSERT_EQ(mesh_stream_open(STREAM_TEST_ECHO, f->resp_noise_pub,
                                   STREAM_TEST_WINDOW, NULL, 0, NULL, &id),
                  MESH_STREAM_OK);
        ASSERT_EQ(id, (uint64_t)(2u * (MESH_STREAM_TABLE_MAX - 1u)));
        PASS();
    }
_test_next:
    return failures;
}
