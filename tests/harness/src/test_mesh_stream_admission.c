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
#include "models/database_lifetime.h"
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

static int stream_pairing_trace(unsigned event, void *ctx, void *stmt, void *sql)
{
    (void)event;
    (void)sql;
    /* Hits run the version fence only. Count every other traced statement. */
    if (strcmp(sqlite3_sql(stmt), "PRAGMA main.data_version") != 0)
        (*(size_t *)ctx)++;
    return 0;
}

struct stream_pairing_churn {
    struct node_db *writer;
    const char *pairing_id;
    int64_t expires_at;
    size_t writes;
    bool failed;
};

static int stream_pairing_churn_trace(unsigned event, void *ctx, void *stmt, void *detail)
{
    (void)event;
    (void)detail;
    struct stream_pairing_churn *churn = ctx;
    if (strstr(sqlite3_sql(stmt), "WHERE peer_noise_pubkey=?") != NULL) {
        ++churn->writes;
        if (!db_mesh_pairing_extend(churn->writer, churn->pairing_id, ++churn->expires_at))
            churn->failed = true;
    }
    return 0;
}

struct stream_pairing_commit_probe {
    struct mesh_stream *stream;
    const struct mesh_stream_service *service;
    int64_t now;
    bool saw_write;
    bool saw_commit;
    bool write_uncached;
    bool commit_denied;
};

static int stream_pairing_writer_trace(unsigned event, void *ctx, void *stmt, void *detail)
{
    (void)detail;
    struct stream_pairing_commit_probe *probe = ctx;
    const char *sql = sqlite3_sql(stmt);
    if (event == SQLITE_TRACE_STMT && strncmp(sql, "UPDATE mesh_pairings", 20) == 0) {
        probe->saw_write = true;
        probe->write_uncached = mesh_pairing_mutation_epoch() == 0 &&
            mesh_stream_feature_pairing_current(probe->stream, probe->service, probe->now) &&
            probe->stream->pairing_cache.epoch == 0 &&
            probe->stream->pairing_cache.expires_at == 0;
    }
    if (event == SQLITE_TRACE_PROFILE && strcmp(sql, "COMMIT") == 0) {
        probe->saw_commit = true;
        probe->commit_denied = mesh_pairing_mutation_epoch() == 0 &&
            !mesh_stream_feature_pairing_current(probe->stream, probe->service, probe->now);
    }
    return 0;
}

static bool stream_pairing_uncached_live(struct mesh_stream *st,
                                        const struct mesh_stream_service *service,
                                        sqlite3 *db, int64_t now)
{
    struct stream_data_authority authority;
    mesh_stream_build_data_authority(st, service, &authority);
    return mesh_stream_data_pairing_current(&authority) &&
           mesh_stream_feature_pairing_current(st, service, now) &&
           st->pairing_cache.db == db && st->pairing_cache.epoch == 0 &&
           st->pairing_cache.expires_at == 0;
}

static int stream_test_journal_result(void *ctx, int count, char **values, char **columns)
{
    (void)columns;
    return count != 1 || !values[0] || strcmp(values[0], ctx) != 0;
}

static bool stream_test_journal_mode(struct node_db *ndb, const char *sql, char *mode)
{
    /* The isolated fixture owns its WAL/SHM files and may retire them. */
    struct db_lifetime_scope scope;
    db_lifetime_scope_enter(&scope, ndb->lifetime_owner, DB_LIFETIME_BACKING_OWNER,
                            ndb->lifetime_generation);
    int rc = sqlite3_exec(ndb->db, sql, stream_test_journal_result, mode, NULL);
    db_lifetime_scope_leave(&scope);
    return rc == SQLITE_OK;
}

static int stream_test_pairing_busy_close(struct mesh_term_fixture *f,
    struct mesh_stream *st, const struct mesh_stream_service *service, int64_t now)
{
    int failures = 0;
    struct node_db ndb = {0};
    sqlite3_stmt *reader = NULL;
    struct db_service *dbsvc = app_runtime_db_service();
    TEST("mesh stream pairing reader survives a busy checked close") {
        ASSERT(node_db_open(&ndb, f->ndb.path));
        sqlite3 *committed = ndb.pairing_ro_db;
        ASSERT(committed != NULL);
        dbsvc->node_db = &ndb;
        ASSERT(mesh_stream_feature_pairing_current(st, service, now));

        /* Leave a SELECT active to pin the snapshot and block sqlite3_close. */
        ASSERT_EQ(sqlite3_prepare_v2(ndb.db, "SELECT pairing_id FROM mesh_pairings",
                                    -1, &reader, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(reader), SQLITE_ROW);
        ASSERT_EQ(sqlite3_txn_state(ndb.db, "main"), SQLITE_TXN_READ);
        ASSERT(!node_db_close_checked(&ndb));
        ASSERT(ndb.open && ndb.db != NULL);
        ASSERT_EQ(sqlite3_txn_state(ndb.db, "main"), SQLITE_TXN_READ);
        ASSERT(ndb.pairing_ro_db == committed);
        ASSERT(stream_pairing_uncached_live(st, service, ndb.db, now));

        int rc = sqlite3_finalize(reader);
        reader = NULL;
        ASSERT_EQ(rc, SQLITE_OK);
        /* The primary handle still owns cached statements after the SELECT. */
        ASSERT(ndb.stmt_state_set != NULL);
        ASSERT(!node_db_close_checked(&ndb));
        ASSERT(ndb.open && ndb.pairing_ro_db == committed);
        node_db_close(&ndb);
        ASSERT(!ndb.open && ndb.pairing_ro_db == NULL);
        PASS();
    }
_test_next:
    dbsvc->node_db = &f->ndb;
    sqlite3_finalize(reader);
    if (ndb.open)
        node_db_close(&ndb);
    return failures;
}

static int stream_test_pairing_rollback_reader(struct mesh_term_fixture *f,
    struct mesh_stream *st, const struct mesh_stream_service *service,
    const struct db_mesh_pairing *row, int64_t now)
{
    int failures = 0;
    struct node_db ndb = {0};
    struct db_service *dbsvc = app_runtime_db_service();
    char path[sizeof(f->ndb.path)];
    TEST("mesh stream pairing reader: rollback journal and failed binding") {
        int n = snprintf(path, sizeof(path), "%s.pairing-bind", f->ndb.path);
        ASSERT(n > 0 && (size_t)n < sizeof(path));
        ASSERT(node_db_open(&ndb, path));
        ASSERT(ndb.pairing_ro_db != NULL);
        ASSERT(db_mesh_pairing_insert(&ndb, row));
        /* Switch out of WAL with only the writer open, then bind in DELETE mode. */
        ASSERT_EQ(sqlite3_close(ndb.pairing_ro_db), SQLITE_OK);
        ndb.pairing_ro_db = NULL;
        ASSERT(stream_test_journal_mode(&ndb, "PRAGMA journal_mode=DELETE", "delete"));
        db_mesh_pairing_bind_reader(&ndb);
        ASSERT(ndb.pairing_ro_db != NULL);
        dbsvc->node_db = &ndb;
        ASSERT(mesh_stream_feature_pairing_current(st, service, now));
        struct stream_data_authority authority;
        mesh_stream_build_data_authority(st, service, &authority);
        ASSERT_EQ(sqlite3_exec(ndb.db, "BEGIN IMMEDIATE;"
                  "UPDATE node_state SET value=X'01' WHERE key='pairing_reader_bind'",
                  NULL, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_txn_state(ndb.db, "main"), SQLITE_TXN_WRITE);
        ASSERT(stream_pairing_uncached_live(st, service, ndb.db, now));
        ASSERT_EQ(sqlite3_exec(ndb.db, "ROLLBACK; BEGIN EXCLUSIVE", NULL, NULL, NULL), SQLITE_OK);
        ASSERT(!mesh_stream_feature_pairing_current(st, service, now));
        ASSERT(!mesh_stream_data_pairing_current(&authority));
        ASSERT_EQ(sqlite3_exec(ndb.db, "ROLLBACK", NULL, NULL, NULL), SQLITE_OK);

        /* Refuse the bind write on open. Once the trigger is gone, the file
         * is readable again, but pinned checks still have no bound reader. */
        ASSERT_EQ(sqlite3_exec(ndb.db,
            "CREATE TRIGGER refuse_pairing_bind BEFORE INSERT ON node_state "
            "WHEN NEW.key='pairing_reader_bind' BEGIN SELECT RAISE(ABORT,'bind refused'); END",
            NULL, NULL, NULL), SQLITE_OK);
        node_db_close(&ndb);
        ASSERT(node_db_open(&ndb, path));
        ASSERT(ndb.pairing_ro_db == NULL);
        ASSERT_EQ(sqlite3_exec(ndb.db, "DROP TRIGGER refuse_pairing_bind", NULL, NULL, NULL),
                  SQLITE_OK);
        ASSERT(mesh_stream_feature_pairing_current(st, service, now));
        mesh_stream_build_data_authority(st, service, &authority);
        ASSERT_EQ(sqlite3_exec(ndb.db, "BEGIN; SELECT value FROM node_state",
                              NULL, NULL, NULL), SQLITE_OK);
        struct db_mesh_pairing local;
        ASSERT(db_mesh_pairing_find_live_noise(&ndb, st->peer_static, now, &local));
        ASSERT(!mesh_stream_feature_pairing(st, service, now, &local));
        ASSERT(!mesh_stream_feature_pairing_current(st, service, now));
        ASSERT(!mesh_stream_data_pairing_current(&authority));
        ASSERT(ndb.pairing_ro_db == NULL);
        PASS();
    }
_test_next:
    dbsvc->node_db = &f->ndb;
    node_db_close(&ndb);
    return failures;
}

static int stream_test_pairing_pinned(struct mesh_term_fixture *f,
                                      struct mesh_stream *st,
                                      const struct mesh_stream_service *service,
                                      const struct db_mesh_pairing *row, int64_t now)
{
    int failures = 0;
    sqlite3 *db = f->ndb.db, *writer = NULL;
    sqlite3_stmt *reader = NULL;
    struct stream_data_authority authority;
    struct mesh_stream new_stream = {0};
    TEST("mesh stream pairing cache: pinned readers check local and committed authority") {
        ASSERT_EQ(sqlite3_exec(db, "CREATE TABLE stream_txn_probe (value INTEGER);"
                                  "INSERT INTO stream_txn_probe VALUES (1)",
                              NULL, NULL, NULL), SQLITE_OK);
        ASSERT(f->ndb.pairing_ro_db != NULL);

        ASSERT_EQ(sqlite3_open_v2(sqlite3_db_filename(db, "main"), &writer,
                                 SQLITE_OPEN_READWRITE, NULL), SQLITE_OK);
        ASSERT(mesh_stream_feature_pairing_current(st, service, now));
        mesh_stream_build_data_authority(st, service, &authority);
        ASSERT_EQ(sqlite3_exec(db, "BEGIN IMMEDIATE; UPDATE stream_txn_probe SET value=2",
                              NULL, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_txn_state(db, "main"), SQLITE_TXN_WRITE);
        ASSERT(stream_pairing_uncached_live(st, service, db, now));
        uint64_t epoch = mesh_pairing_mutation_epoch();
        char revoke[256];
        snprintf(revoke, sizeof(revoke),
                 "UPDATE mesh_pairings SET revoked_at=%lld, revocation_generation=1 "
                 "WHERE pairing_id='%s'", (long long)now, row->pairing_id);
        ASSERT_EQ(sqlite3_exec(db, revoke, NULL, NULL, NULL), SQLITE_OK);
        ASSERT(!mesh_stream_feature_pairing_current(st, service, now));
        ASSERT(!mesh_stream_data_pairing_current(&authority));
        ASSERT_EQ(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL), SQLITE_OK);

        /* A pairing inserted in this transaction cannot negotiate a feature. */
        ASSERT_EQ(sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL), SQLITE_OK);
        stream_test_peer_key(new_stream.peer_static, 93);
        ASSERT(stream_test_pair_stand_in(f, new_stream.peer_static, 93));
        struct db_mesh_pairing local;
        ASSERT(db_mesh_pairing_find_live_noise(&f->ndb, new_stream.peer_static, now, &local));
        ASSERT(!mesh_stream_feature_pairing(&new_stream, service, now, &local));
        ASSERT(node_db_rollback(&f->ndb));

        ASSERT(mesh_stream_feature_pairing_current(st, service, now));
        mesh_stream_build_data_authority(st, service, &authority);
        ASSERT_EQ(sqlite3_exec(db, "BEGIN; SELECT value FROM stream_txn_probe",
                              NULL, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_txn_state(db, "main"), SQLITE_TXN_READ);
        ASSERT(stream_pairing_uncached_live(st, service, db, now));
        ASSERT_EQ(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL), SQLITE_OK);
        ASSERT(mesh_stream_feature_pairing_current(st, service, now));
        mesh_stream_build_data_authority(st, service, &authority);

        /* An unfinished SELECT pins a snapshot even with autocommit enabled. */
        ASSERT_EQ(sqlite3_prepare_v2(db, "SELECT value FROM stream_txn_probe",
                                    -1, &reader, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(reader), SQLITE_ROW);
        ASSERT(sqlite3_get_autocommit(db));
        ASSERT_EQ(sqlite3_txn_state(db, "main"), SQLITE_TXN_READ);
        ASSERT(stream_pairing_uncached_live(st, service, db, now));
        epoch = mesh_pairing_mutation_epoch();
        ASSERT_EQ(sqlite3_exec(writer, revoke, NULL, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(mesh_pairing_mutation_epoch(), epoch);
        ASSERT(db_mesh_pairing_find_live_noise(&f->ndb, st->peer_static, now, &local));
        ASSERT(!mesh_stream_feature_pairing_current(st, service, now));
        ASSERT(!mesh_stream_data_pairing_current(&authority));
        ASSERT_EQ(sqlite3_reset(reader), SQLITE_OK);

        /* Repeat using an explicit read transaction. */
        char restore[256];
        snprintf(restore, sizeof(restore),
                 "UPDATE mesh_pairings SET revoked_at=0, revocation_generation=0 "
                 "WHERE pairing_id='%s'", row->pairing_id);
        ASSERT_EQ(sqlite3_exec(writer, restore, NULL, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_exec(db, "BEGIN; SELECT value FROM stream_txn_probe",
                              NULL, NULL, NULL), SQLITE_OK);
        ASSERT(stream_pairing_uncached_live(st, service, db, now));
        ASSERT_EQ(sqlite3_exec(writer, revoke, NULL, NULL, NULL), SQLITE_OK);
        ASSERT(db_mesh_pairing_find_live_noise(&f->ndb, st->peer_static, now, &local));
        ASSERT(!mesh_stream_feature_pairing_current(st, service, now));
        ASSERT(!mesh_stream_data_pairing_current(&authority));
        ASSERT_EQ(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_exec(writer, restore, NULL, NULL, NULL), SQLITE_OK);
        PASS();
    }
_test_next:
    sqlite3_finalize(reader);
    if (!sqlite3_get_autocommit(db))
        (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    sqlite3_close(writer);
    return failures;
}

int stream_test_pairing_cache(struct mesh_term_fixture *f)
{
    int failures = 0;
    const int64_t now = STREAM_TEST_PAIRED_AT + 1;
    const struct mesh_stream_service service = {
        .priority = MESH_STREAM_PRIO_BULK,
        .allow_extended_window = true,
        .required_pairing_capability = MESH_PAIRING_CAP_TERMINAL_EXEC,
    };
    uint8_t other_peer[32];
    struct mesh_stream st = {0};
    struct db_mesh_pairing row, other_row;
    struct node_db writer = {0};
    struct stream_pairing_churn churn = {
        .writer = &writer, .pairing_id = other_row.pairing_id,
    };
    sqlite3 *db = f->ndb.db;
    size_t statements = 0;
    TEST("mesh stream pairing cache: no lookup on hits and immediate invalidation") {
        stream_test_peer_key(st.peer_static, 91);
        ASSERT(stream_test_pair_stand_in(f, st.peer_static, 91));
        ASSERT(db_mesh_pairing_find_live_noise(&f->ndb, st.peer_static, now, &row));
        mesh_stream_record_feature(&st, &row, false);
        ASSERT_EQ(stream_test_pairing_busy_close(f, &st, &service, now), 0);
        ASSERT_EQ(stream_test_pairing_rollback_reader(f, &st, &service, &row, now), 0);
        ASSERT_EQ(stream_test_pairing_pinned(f, &st, &service, &row, now), 0);
        ASSERT(node_db_open_existing_runtime(&writer, sqlite3_db_filename(db, "main"),
                                             "mesh stream pairing cache test"));
        ASSERT(writer.pairing_ro_db == NULL);
        ASSERT_EQ(sqlite3_total_changes64(writer.db), 0);
        ASSERT_EQ(sqlite3_trace_v2(db, SQLITE_TRACE_STMT, stream_pairing_trace,
                                   &statements), SQLITE_OK);
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));
        ASSERT(f->ndb.stmt_data_version &&
               sqlite3_db_handle(f->ndb.stmt_data_version) == f->ndb.pairing_ro_db);
        ASSERT(statements > 0);
        statements = 0;
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));
        ASSERT_EQ(statements, (size_t)0);

        ASSERT_EQ(sqlite3_exec(db, "BEGIN", NULL, NULL, NULL), SQLITE_OK);
        statements = 0;
        ASSERT(stream_pairing_uncached_live(&st, &service, db, now));
        ASSERT(statements > 0);
        ASSERT_EQ(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL), SQLITE_OK);
        statements = 0;
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));
        ASSERT(statements > 0);
        statements = 0;
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));
        struct stream_data_authority warm;
        mesh_stream_build_data_authority(&st, &service, &warm);
        ASSERT(mesh_stream_data_pairing_current(&warm));
        ASSERT_EQ(statements, (size_t)0);

        ASSERT(mesh_stream_feature_pairing_current(&st, &service, row.expires_at - 1));
        ASSERT(!mesh_stream_feature_pairing_current(&st, &service, row.expires_at));
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));

        /* The other handle's ActiveRecord write leaves this handle's count alone. */
        int64_t changes = sqlite3_total_changes64(db);
        statements = 0;
        ASSERT(db_mesh_pairing_extend(&writer, row.pairing_id, row.expires_at + 100));
        ASSERT_EQ(sqlite3_total_changes64(db), changes);
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));
        ASSERT(statements > 0);
        ASSERT_EQ(st.pairing_cache.expires_at, row.expires_at + 100);

        char sql[256];
        snprintf(sql, sizeof(sql),
                 "UPDATE mesh_pairings SET expires_at=%lld WHERE pairing_id='%s'",
                 (long long)now, row.pairing_id);
        uint64_t epoch = mesh_pairing_mutation_epoch();
        ASSERT_EQ(sqlite3_exec(writer.db, sql, NULL, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(mesh_pairing_mutation_epoch(), epoch);
        ASSERT_EQ(sqlite3_total_changes64(db), changes);
        ASSERT(!mesh_stream_feature_pairing_current(&st, &service, now));

        snprintf(sql, sizeof(sql),
                 "UPDATE \"MeSh_PaIrInGs\" SET expires_at=%lld WHERE pairing_id='%s'",
                 (long long)row.expires_at, row.pairing_id);
        ASSERT(node_db_exec(&writer, sql));
        ASSERT(mesh_pairing_mutation_epoch() != epoch);
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));

        snprintf(sql, sizeof(sql),
                 "UPDATE mesh_pairings SET expires_at=%lld WHERE pairing_id='%s'",
                 (long long)now, row.pairing_id);
        epoch = mesh_pairing_mutation_epoch();
        ASSERT_EQ(sqlite3_exec(db, sql, NULL, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(mesh_pairing_mutation_epoch(), epoch);
        ASSERT(!mesh_stream_feature_pairing_current(&st, &service, now));

        snprintf(sql, sizeof(sql),
                 "UPDATE mesh_pairings SET expires_at=%lld WHERE pairing_id='%s'",
                 (long long)row.expires_at, row.pairing_id);
        ASSERT_EQ(sqlite3_exec(db, sql, NULL, NULL, NULL), SQLITE_OK);
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));

        stream_test_peer_key(other_peer, 92);
        ASSERT(stream_test_pair_stand_in(f, other_peer, 92));
        ASSERT(db_mesh_pairing_find_live_noise(&f->ndb, other_peer, now, &other_row));
        struct stream_pairing_commit_probe probe = {
            .stream = &st, .service = &service, .now = now,
        };
        ASSERT_EQ(sqlite3_trace_v2(writer.db, SQLITE_TRACE_STMT | SQLITE_TRACE_PROFILE,
                                   stream_pairing_writer_trace, &probe), SQLITE_OK);
        ASSERT(db_mesh_pairing_extend(&writer, other_row.pairing_id, other_row.expires_at + 100));
        ASSERT(probe.saw_write && probe.write_uncached);
        ASSERT_EQ(sqlite3_trace_v2(writer.db, 0, NULL, NULL), SQLITE_OK);
        ASSERT(mesh_pairing_mutation_epoch() != 0);
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));
        ASSERT_EQ(st.pairing_cache.epoch, mesh_pairing_mutation_epoch());
        ASSERT_EQ(st.pairing_cache.expires_at, row.expires_at);

        /* Commit another peer's write during each live lookup. Exercise the
         * retry and uncached authorization at stream check and send enqueue. */
        churn.expires_at = other_row.expires_at + 101;
        ASSERT(db_mesh_pairing_extend(&writer, other_row.pairing_id, churn.expires_at));
        ASSERT_EQ(sqlite3_trace_v2(db, SQLITE_TRACE_STMT, stream_pairing_churn_trace,
                                   &churn), SQLITE_OK);
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));
        ASSERT(!churn.failed);
        ASSERT_EQ(churn.writes, (size_t)2);
        ASSERT_EQ(st.pairing_cache.epoch, 0u);
        ASSERT_EQ(st.pairing_cache.expires_at, 0);
        struct stream_data_authority authority;
        mesh_stream_build_data_authority(&st, &service, &authority);
        ASSERT(mesh_stream_data_pairing_current(&authority));
        ASSERT(!churn.failed);
        ASSERT_EQ(churn.writes, (size_t)4);
        ASSERT_EQ(sqlite3_trace_v2(db, 0, NULL, NULL), SQLITE_OK);
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));
        ASSERT_EQ(st.pairing_cache.epoch, mesh_pairing_mutation_epoch());
        ASSERT_EQ(st.pairing_cache.expires_at, row.expires_at);

        changes = sqlite3_total_changes64(db);
        probe = (struct stream_pairing_commit_probe){
            .stream = &st, .service = &service, .now = now,
        };
        /* Use the native SQL transaction boundary without an AR hook queue.
         * The statement's immediate callback cannot invalidate a later COMMIT. */
        ASSERT(node_db_exec(&writer, "BEGIN IMMEDIATE"));
        ASSERT_EQ(sqlite3_trace_v2(writer.db, SQLITE_TRACE_STMT | SQLITE_TRACE_PROFILE,
                                   stream_pairing_writer_trace, &probe), SQLITE_OK);
        ASSERT(db_mesh_pairing_revoke(&writer, row.pairing_id, now));
        ASSERT(probe.saw_write && probe.write_uncached);
        ASSERT(mesh_stream_feature_pairing_current(&st, &service, now));
        ASSERT(st.pairing_cache.epoch != 0);
        ASSERT(node_db_commit(&writer));
        ASSERT(probe.saw_commit && probe.commit_denied);
        ASSERT_EQ(sqlite3_total_changes64(db), changes);
        ASSERT(!mesh_stream_feature_pairing_current(&st, &service, now));
        ASSERT_EQ(st.pairing_cache.expires_at, 0);
        ASSERT(!mesh_stream_data_pairing_current(&authority));
        PASS();
    }
_test_next:
    (void)sqlite3_trace_v2(db, 0, NULL, NULL);
    if (!sqlite3_get_autocommit(db))
        (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    if (writer.open) {
        (void)sqlite3_trace_v2(writer.db, 0, NULL, NULL);
        node_db_close(&writer);
    }
    return failures;
}

int stream_test_memory_data_version(void)
{
    int failures = 0;
    struct mesh_term_fixture fixture = {0};
    struct node_db *ndb = &fixture.ndb;
    struct db_service *dbsvc = app_runtime_db_service();
    struct node_db *previous = dbsvc->node_db;
    TEST("mesh stream pairing cache: in-memory pinned grants fail closed") {
        ASSERT(node_db_open(ndb, ":memory:"));
        ASSERT(ndb->pairing_ro_db == NULL);
        dbsvc->node_db = ndb;
        mesh_term_fill32(fixture.genesis, 1);
        int64_t first, second;
        /* The fixture owns the handle exclusively. */
        ASSERT(node_db_read_data_version(ndb, &first));
        sqlite3_stmt *stmt = ndb->stmt_data_version;
        ASSERT(stmt && !sqlite3_stmt_busy(stmt));
        ASSERT(node_db_read_data_version(ndb, &second));
        ASSERT_EQ(first, second);
        ASSERT(ndb->stmt_data_version == stmt && !sqlite3_stmt_busy(stmt));

        const struct mesh_stream_service service = {
            .priority = MESH_STREAM_PRIO_BULK, .allow_extended_window = true,
            .required_pairing_capability = MESH_PAIRING_CAP_TERMINAL_EXEC,
        };
        const int64_t now = STREAM_TEST_PAIRED_AT + 1;
        struct mesh_stream st = {0};
        stream_test_peer_key(st.peer_static, 94);
        ASSERT(node_db_begin(ndb));
        ASSERT(stream_test_pair_stand_in(&fixture, st.peer_static, 94));
        ASSERT_EQ(sqlite3_txn_state(ndb->db, "main"), SQLITE_TXN_WRITE);
        struct db_mesh_pairing row;
        ASSERT(db_mesh_pairing_find_live_noise(ndb, st.peer_static, now, &row));
        ASSERT(!mesh_stream_feature_pairing(&st, &service, now, &row));
        ASSERT(node_db_commit(ndb));
        ASSERT(mesh_stream_feature_pairing(&st, &service, now, &row));
        node_db_close(ndb);
        ASSERT(ndb->stmt_data_version == NULL);
        PASS();
    }
_test_next:
    dbsvc->node_db = previous;
    if (ndb->open && !sqlite3_get_autocommit(ndb->db))
        (void)node_db_rollback(ndb);
    node_db_close(ndb);
    return failures;
}
