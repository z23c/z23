/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Peer-vote retention tests for quorum_oracle_service. A vote is current
 * accepted-header evidence for one peer, not an append-only header history:
 * repeated tip advances by one busy peer must never evict another peer's live
 * mesh evidence before the declared TTL. */

#include "test/test_core.h"

#include "chain/chain.h"
#include "controllers/wallet_helpers.h"
#include "core/uint256.h"
#include "json/json.h"
#include "platform/clock.h"
#include "services/quorum_oracle_service.h"
#include "services/zclassicd_oracle_service.h"
#include "validation/main_state.h"

#include <limits.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

/* Exercise the rolling-anchor commit gate with an isolated active chain. */
bool ra_quorum_allows_commit(int height);

static const char qot_hash_a[] =
    "11111111111111111111111111111111"
    "11111111111111111111111111111111";
static const char qot_hash_b[] =
    "22222222222222222222222222222222"
    "22222222222222222222222222222222";
static const char qot_hash_c[] =
    "33333333333333333333333333333333"
    "33333333333333333333333333333333";
static const char qot_invalid_hash[65] = "not-a-hash";
static const char qot_nonhex_hash[] =
    "11111111111111111111111111111111"
    "1111111111111111111111111111111g";

static _Atomic int64_t qot_wall_ms;
static _Atomic int64_t qot_monotonic_ns;

static int64_t qot_read_wall_ms(void *self)
{
    (void)self;
    return atomic_load(&qot_wall_ms);
}

static int64_t qot_read_monotonic_ns(void *self)
{
    (void)self;
    return atomic_load(&qot_monotonic_ns);
}

static int test_invalid_quorum_threshold(const char *name, int threshold)
{
    int failures = 0;
    TEST_CASE(name)
    {
        struct quorum_oracle_result probe;
        quorum_oracle_config_reset_for_test();
        quorum_oracle_init(&(struct quorum_oracle_config){.min_agree = threshold});
        quorum_oracle_record_peer_header_vote(7, INT_MAX, qot_hash_a);
        struct zcl_result result = quorum_oracle_probe(INT_MAX, &probe);
        quorum_oracle_config_reset_for_test();
        quorum_oracle_peer_votes_reset_for_test();
        ASSERT(!result.ok);
        ASSERT_EQ(probe.verdict, QO_VERDICT_NO_DATA);
        ASSERT_EQ(probe.agreeing_sources, 0);
        ASSERT_EQ(probe.winning_hash_hex[0], '\0');
    } TEST_END
    return failures;
}

static int test_empty_and_valid_quorum(void)
{
    int failures = 0;
    TEST_CASE("quorum oracle requires evidence even at a valid threshold of one")
    {
        quorum_oracle_config_reset_for_test();
        quorum_oracle_init(&(struct quorum_oracle_config){.min_agree = 1});
        struct quorum_oracle_result empty;
        struct zcl_result empty_status = quorum_oracle_probe(INT_MAX, &empty);
        quorum_oracle_record_peer_header_vote(7, INT_MAX, qot_nonhex_hash);
        struct quorum_oracle_result malformed;
        struct zcl_result malformed_status = quorum_oracle_probe(INT_MAX, &malformed);
        quorum_oracle_record_peer_header_vote(7, INT_MAX, qot_hash_a);
        struct quorum_oracle_result valid;
        struct zcl_result valid_status = quorum_oracle_probe(INT_MAX, &valid);
        quorum_oracle_config_reset_for_test();
        quorum_oracle_peer_votes_reset_for_test();
        ASSERT_RESULT_OK(empty_status);
        ASSERT_EQ(empty.verdict, QO_VERDICT_NO_DATA);
        ASSERT_RESULT_OK(malformed_status);
        ASSERT_EQ(malformed.verdict, QO_VERDICT_NO_DATA);
        ASSERT_EQ(malformed.winning_hash_hex[0], '\0');
        ASSERT_RESULT_OK(valid_status);
        ASSERT_EQ(valid.verdict, QO_VERDICT_QUORUM_MATCH);
        ASSERT_EQ(valid.agreeing_sources, 1);
        ASSERT_STR_EQ(valid.winning_hash_hex, qot_hash_a);
    } TEST_END
    return failures;
}

static int test_duplicate_peer_cannot_break_tie(void)
{
    int failures = 0;
    TEST_CASE("quorum oracle repeated peer identity cannot break a witness tie")
    {
        quorum_oracle_peer_votes_reset_for_test();
        for (int i = 0; i < 64; i++)
            quorum_oracle_record_peer_header_vote(7, INT_MAX, qot_hash_a);
        struct quorum_oracle_result probe;
        struct zcl_result result = quorum_oracle_probe(INT_MAX, &probe);
        ASSERT_RESULT_OK(result);
        ASSERT_EQ(probe.by_source[QO_SRC_PEER].peer_count, 1);
        ASSERT(probe.verdict != QO_VERDICT_QUORUM_MATCH);

        quorum_oracle_record_peer_header_vote(8, INT_MAX, qot_hash_b);
        result = quorum_oracle_probe(INT_MAX, &probe);
        ASSERT_RESULT_OK(result);
        ASSERT(probe.by_source[QO_SRC_PEER].present);
        ASSERT(!probe.by_source[QO_SRC_PEER].error);
        ASSERT_EQ(probe.verdict, QO_VERDICT_QUORUM_SPLIT);
        ASSERT_EQ(probe.agreeing_sources, 0);

        quorum_oracle_record_peer_header_vote(9, INT_MAX, qot_hash_a);
        result = quorum_oracle_probe(INT_MAX, &probe);
        ASSERT_RESULT_OK(result);
        ASSERT_EQ(probe.by_source[QO_SRC_PEER].peer_count, 2);
        ASSERT_STR_EQ(probe.by_source[QO_SRC_PEER].hash_hex, qot_hash_a);
    } TEST_END
    return failures;
}

static int test_peer_tie_blocks_rolling_anchor(void)
{
    int failures = 0;
    TEST_CASE("quorum oracle blocks a rolling anchor when peers tie against local")
    {
        quorum_oracle_peer_votes_reset_for_test();
        struct main_state ms = {0};
        struct block_index block;
        struct uint256 hash;
        uint256_set_hex(&hash, qot_hash_a);
        block_index_init(&block);
        block.phashBlock = &hash;
        block.nHeight = 0;
        active_chain_init(&ms.chain_active);
        active_chain_move_window_tip(&ms.chain_active, &block);
        struct main_state *previous = g_wallet_ctx.main_state;
        g_wallet_ctx.main_state = &ms;
        bool absent_allows = ra_quorum_allows_commit(0);
        quorum_oracle_record_peer_header_vote(7, 0, qot_hash_a);
        quorum_oracle_record_peer_header_vote(8, 0, qot_hash_b);
        struct quorum_oracle_result probe;
        struct zcl_result result = quorum_oracle_probe(0, &probe);
        bool tied_allows = ra_quorum_allows_commit(0);
        g_wallet_ctx.main_state = previous;
        active_chain_free(&ms.chain_active);
        quorum_oracle_peer_votes_reset_for_test();
        ASSERT_RESULT_OK(result);
        ASSERT(absent_allows);
        ASSERT(!tied_allows);
        ASSERT_STR_EQ(probe.by_source[QO_SRC_LOCAL].hash_hex, qot_hash_a);
        ASSERT_STR_EQ(probe.by_source[QO_SRC_PEER].hash_hex, qot_hash_b);
    } TEST_END
    return failures;
}

static int test_invalid_witness_time(const char *name, int64_t offset_ms,
                                     int64_t elapsed_ns)
{
    static const clock_iface_t clock = {
        .now_monotonic_ns = qot_read_monotonic_ns,
        .now_wall_ms = qot_read_wall_ms,
    };
    const int64_t recorded_ms = INT64_C(1800000000000);
    int failures = 0;
    TEST_CASE(name)
    {
        quorum_oracle_peer_votes_reset_for_test();
        atomic_store(&qot_wall_ms, recorded_ms);
        atomic_store(&qot_monotonic_ns, INT64_C(1000000000));
        const clock_iface_t *previous = clock_default();
        clock_set_default(&clock);
        quorum_oracle_record_peer_header_vote(7, INT_MAX, qot_hash_a);
        quorum_oracle_record_peer_header_vote(8, INT_MAX, qot_nonhex_hash);

        atomic_fetch_add(&qot_monotonic_ns, elapsed_ns);
        atomic_store(&qot_wall_ms, recorded_ms + offset_ms);
        struct qo_peer_vote_view votes[QO_PEER_VOTE_VIEW_MAX];
        int initial = quorum_oracle_peer_votes_snapshot(votes, QO_PEER_VOTE_VIEW_MAX);
        atomic_store(&qot_wall_ms, recorded_ms + (offset_ms < 0 ? offset_ms : 1000));
        struct quorum_oracle_result probe;
        struct zcl_result result = quorum_oracle_probe(INT_MAX, &probe);
        int copied = quorum_oracle_peer_votes_snapshot(votes, QO_PEER_VOTE_VIEW_MAX);
        clock_set_default(previous);
        ASSERT_RESULT_OK(result);
        ASSERT(!probe.by_source[QO_SRC_PEER].present);
        ASSERT(probe.verdict != QO_VERDICT_QUORUM_MATCH);
        ASSERT_EQ(initial, 0);
        ASSERT_EQ(copied, 0);
    } TEST_END
    return failures;
}

static const struct json_value *qot_vote_for_peer(
    const struct json_value *dump, uint32_t peer_id)
{
    const struct json_value *votes = json_get(dump, "peer_votes");
    if (!votes || votes->type != JSON_ARR)
        return NULL;
    for (size_t i = 0; i < json_size(votes); i++) {
        const struct json_value *vote = json_at(votes, i);
        if (json_get_int(json_get(vote, "source_id")) == (int64_t)peer_id)
            return vote;
    }
    return NULL;
}

static int test_peer_tip_updates_do_not_evict_other_peers(void)
{
    int failures = 0;
    TEST_CASE("quorum oracle retains one monotonic latest vote per peer")
    {
        quorum_oracle_peer_votes_reset_for_test();

        /* The old per-(peer,height) ring filled all 64 slots here. Adding
         * peer 8 then evicted only peer 7's oldest height, leaving 63 stale
         * rows for peer 7 and making live_peer_votes lie about uniqueness. */
        for (int height = 1; height <= 64; height++)
            quorum_oracle_record_peer_header_vote(7, height, qot_hash_a);
        quorum_oracle_record_peer_header_vote(8, 100, qot_hash_b);

        struct json_value dump = {0};
        ASSERT(quorum_oracle_dump_state_json(&dump, NULL));
        ASSERT_EQ(json_get_int(json_get(&dump, "live_peer_votes")), 2);
        ASSERT_EQ(json_size(json_get(&dump, "peer_votes")), (size_t)2);

        const struct json_value *p7 = qot_vote_for_peer(&dump, 7);
        const struct json_value *p8 = qot_vote_for_peer(&dump, 8);
        ASSERT(p7 != NULL);
        ASSERT(p8 != NULL);
        ASSERT_EQ(json_get_int(json_get(p7, "height")), 64);
        ASSERT_STR_EQ(json_get_str(json_get(p7, "hash")), qot_hash_a);
        ASSERT_EQ(json_get_int(json_get(p8, "height")), 100);
        json_free(&dump);

        /* Bounded historical repair must not downgrade or refresh the live
         * tip vote. Same-height evidence may replace its hash (a reorg), and
         * a higher accepted header advances it normally. */
        quorum_oracle_record_peer_header_vote(7, 32, qot_hash_b);
        quorum_oracle_record_peer_header_vote(7, 64, qot_hash_b);
        quorum_oracle_record_peer_header_vote(7, 65, qot_hash_c);

        json_init(&dump);
        ASSERT(quorum_oracle_dump_state_json(&dump, NULL));
        ASSERT_EQ(json_get_int(json_get(&dump, "live_peer_votes")), 2);
        p7 = qot_vote_for_peer(&dump, 7);
        ASSERT(p7 != NULL);
        ASSERT_EQ(json_get_int(json_get(p7, "height")), 65);
        ASSERT_STR_EQ(json_get_str(json_get(p7, "hash")), qot_hash_c);
        json_free(&dump);
    } TEST_END
    return failures;
}

static int test_invalid_votes_never_allocate_slots(void)
{
    int failures = 0;
    TEST_CASE("quorum oracle invalid votes allocate no peer evidence")
    {
        quorum_oracle_peer_votes_reset_for_test();
        quorum_oracle_record_peer_header_vote(0, 1, qot_hash_a);
        quorum_oracle_record_peer_header_vote(9, -1, qot_hash_a);
        quorum_oracle_record_peer_header_vote(9, 1, qot_invalid_hash);
        quorum_oracle_record_peer_header_vote(9, 1, qot_nonhex_hash);

        struct json_value dump = {0};
        ASSERT(quorum_oracle_dump_state_json(&dump, NULL));
        ASSERT_EQ(json_get_int(json_get(&dump, "live_peer_votes")), 0);
        ASSERT_EQ(json_size(json_get(&dump, "peer_votes")), (size_t)0);
        json_free(&dump);
    } TEST_END
    return failures;
}

int test_quorum_oracle(void)
{
    printf("\n=== Quorum oracle peer-vote tests ===\n");
    /* A deliberately nonnumeric host is rejected before any socket dial. */
    const struct zclassicd_oracle_config rpc = {
        .rpc_host = "invalid-test-host", .rpc_user = "test", .rpc_password = "test",
    };
    struct zcl_result setup = zclassicd_oracle_init(&rpc);
    if (!setup.ok) {
        printf("FAIL: quorum oracle RPC fixture: %s\n", setup.message);
        return 1;
    }
    int failures = 0;
    failures += test_invalid_quorum_threshold("quorum oracle rejects a zero threshold", 0);
    failures += test_invalid_quorum_threshold("quorum oracle rejects a negative threshold", -1);
    failures += test_invalid_quorum_threshold("quorum oracle rejects k above n", QO_SRC_NUM + 1);
    failures += test_empty_and_valid_quorum();
    failures += test_duplicate_peer_cannot_break_tie();
    failures += test_peer_tie_blocks_rolling_anchor();
    failures += test_invalid_witness_time("quorum oracle expiry survives wall clock rollback",
                                          1801000, INT64_C(1801000000000));
    failures += test_invalid_witness_time("quorum oracle excludes future witnesses", -1000, 0);
    failures += test_peer_tip_updates_do_not_evict_other_peers();
    failures += test_invalid_votes_never_allocate_slots();
    quorum_oracle_peer_votes_reset_for_test();
    zclassicd_oracle_reset_for_test();
    return failures;
}
