/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Tests for headers-first sync refinement: exponential backoff on stale
 * peers, tighter getheaders intervals, locator construction. */

#include "test/test_core.h"
#include "chain/pow.h"
#include "net/net.h"
#include "platform/time_compat.h"
#include "sync/sync_planner.h"
#include <limits.h>

/* Helper: build a minimal p2p_node for testing sync decisions. */
static struct p2p_node make_test_node(int starting_height, int64_t last_gh_time)
{
    struct p2p_node n;
    memset(&n, 0, sizeof(n));
    n.id = 1;
    n.state = PEER_SYNCING_HEADERS;
    n.starting_height = starting_height;
    n.last_getheaders_time = last_gh_time;
    n.inbound = false;
    n.getheaders_stale_count = 0;
    return n;
}

/* Checks 1-4: request interval per sync mode (IBD, catching up, at tip)
 * and stale-count backoff growth. */
static int header_sync_check_request_intervals(void)
{
    int failures = 0;

    /* ── 1. IBD base interval is 10s ──────────────────────── */
    printf("header_sync: IBD far-lead base interval 10s... ");
    {
        struct p2p_node n = make_test_node(100000, 0);
        bool ok = syncsvc_should_request_headers(&n, 100, 11);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 2. Catching-up interval tightened to 30s ─────────── */
    printf("header_sync: catching-up interval 30s... ");
    {
        struct p2p_node n = make_test_node(1000, 0);
        /* at height 990 (within 144 of starting_height, not IBD) */
        bool at_25 = syncsvc_should_request_headers(&n, 990, 25);
        bool at_35 = syncsvc_should_request_headers(&n, 990, 35);
        bool ok = !at_25 && at_35;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 3. At-tip interval remains 120s ──────────────────── */
    printf("header_sync: at-tip interval 120s... ");
    {
        struct p2p_node n = make_test_node(1000, 0);
        bool at_100 = syncsvc_should_request_headers(&n, 1000, 100);
        bool at_125 = syncsvc_should_request_headers(&n, 1000, 125);
        bool ok = !at_100 && at_125;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 4. Stale count increases backoff ─────────────────── */
    printf("header_sync: stale count increases backoff... ");
    {
        struct p2p_node n = make_test_node(1000, 0);
        /* At tip, base=120. stale_count=2 → 120 * 4 = 480s */
        n.getheaders_stale_count = 2;
        bool at_400 = syncsvc_should_request_headers(&n, 1000, 400);
        bool at_500 = syncsvc_should_request_headers(&n, 1000, 500);
        bool ok = !at_400 && at_500;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

/* Checks 5-9: backoff cap, stale-count bookkeeping on received
 * batches, and peer eligibility for header requests. */
static int header_sync_check_backoff_and_peer_gating(void)
{
    int failures = 0;

    /* ── 5. Backoff caps at 600s ──────────────────────────── */
    printf("header_sync: backoff caps at 600s... ");
    {
        struct p2p_node n = make_test_node(1000, 0);
        n.getheaders_stale_count = 10;  /* would be 120 * 1024 without cap */
        bool at_590 = syncsvc_should_request_headers(&n, 1000, 590);
        bool at_610 = syncsvc_should_request_headers(&n, 1000, 610);
        bool ok = !at_590 && at_610;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 6. note_headers_received resets stale count ──────── */
    printf("header_sync: good headers reset stale count... ");
    {
        struct p2p_node n = make_test_node(1000, 0);
        n.getheaders_stale_count = 5;
        syncsvc_note_headers_received(&n, 10);
        bool ok = (n.getheaders_stale_count == 0);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 7. note_headers_received increments on empty ─────── */
    printf("header_sync: empty headers increment stale count... ");
    {
        struct p2p_node n = make_test_node(1000, 0);
        syncsvc_note_headers_received(&n, 0);
        syncsvc_note_headers_received(&n, 0);
        bool ok = (n.getheaders_stale_count == 2);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 8. Inbound peers never get header requests ───────── */
    printf("header_sync: inbound peers never requested... ");
    {
        struct p2p_node n = make_test_node(1000, 0);
        n.inbound = true;
        bool ok = !syncsvc_should_request_headers(&n, 100, 9999);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 9. Peer state below SYNCING_HEADERS not requested ── */
    printf("header_sync: pre-sync state not requested... ");
    {
        struct p2p_node n = make_test_node(1000, 0);
        n.state = PEER_ACTIVE;  /* not yet syncing */
        bool ok = !syncsvc_should_request_headers(&n, 100, 9999);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

/* Checks 10-13: periodic getheaders planning, header batch
 * evaluation, and the IBD detection threshold. */
static int header_sync_check_planning_and_batch_evaluation(void)
{
    int failures = 0;

    /* ── 10. plan_periodic_getheaders sets should_send ────── */
    printf("header_sync: plan periodic getheaders... ");
    {
        struct p2p_node n = make_test_node(10000, 0);
        struct sync_getheaders_action action;
        syncsvc_plan_periodic_getheaders(&action, &n, 100, 15);
        bool ok = action.should_send;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 11. evaluate_header_batch: full batch requests more ─ */
    printf("header_sync: full batch requests more headers... ");
    {
        struct sync_header_batch batch;
        struct block_index dummy;
        memset(&dummy, 0, sizeof(dummy));
        struct uint256 hash;
        memset(&hash, 0xAB, sizeof(hash));
        dummy.phashBlock = &hash;

        syncsvc_evaluate_header_batch(&batch, 160, 160, &dummy);
        bool ok = batch.should_request_more_headers;
        ok = ok && batch.should_emit_received;
        ok = ok && !batch.should_warn_all_rejected;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 12. evaluate_header_batch: all rejected warns ────── */
    printf("header_sync: all-rejected batch warns... ");
    {
        struct sync_header_batch batch;
        syncsvc_evaluate_header_batch(&batch, 0, 50, NULL);
        bool ok = batch.should_warn_all_rejected;
        ok = ok && !batch.should_emit_received;
        ok = ok && !batch.should_request_more_headers;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 13. IBD detection threshold at 144 blocks ────────── */
    printf("header_sync: IBD detection threshold... ");
    {
        struct p2p_node n = make_test_node(1000, 0);
        bool in_ibd = syncsvc_is_initial_block_download(&n, 800);
        bool not_ibd = syncsvc_is_initial_block_download(&n, 900);
        bool ok = in_ibd && !not_ibd;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

/* Checks 14-17: locator construction, request timestamping, the
 * first IBD backoff step, and snapshot-anchor release. */
static int header_sync_check_locator_timing_and_anchor_release(void)
{
    int failures = 0;

    /* ── 14. Locator builds from chain with dense tip ─────── */
    printf("header_sync: locator includes genesis hash... ");
    {
        struct uint256 genesis;
        memset(&genesis, 0x01, sizeof(genesis));

        struct block_locator loc;
        struct zcl_result _r = syncsvc_build_getheaders_locator(&loc, NULL, NULL, NULL, &genesis);
        bool ok = _r.ok;
        ok = ok && (loc.num_hashes == 1);
        ok = ok && uint256_eq(&loc.vhave[0], &genesis);
        if (ok) {
            block_locator_free(&loc);
            printf("OK\n");
        } else { printf("FAIL\n"); failures++; }
    }

    /* ── 15. note_headers_requested updates timestamp ─────── */
    printf("header_sync: note_headers_requested updates time... ");
    {
        struct p2p_node n = make_test_node(1000, 0);
        syncsvc_note_headers_requested(&n, 12345);
        bool ok = (n.last_getheaders_time == 12345);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 16. IBD stale backoff starts small ───────────────── */
    printf("header_sync: IBD stale backoff starts small... ");
    {
        struct p2p_node n = make_test_node(100000, 0);
        /* IBD base=10, stale_count=1 → 10*2=20s */
        n.getheaders_stale_count = 1;
        bool at_15 = syncsvc_should_request_headers(&n, 100, 15);
        bool at_25 = syncsvc_should_request_headers(&n, 100, 25);
        bool ok = !at_15 && at_25;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 16b. Near-lead IBD re-asks after 1s, stale backoff intact ─ */
    printf("header_sync: near-lead IBD interval 1s with backoff... ");
    {
        struct p2p_node n = make_test_node(10000, 100);
        bool at_100 = syncsvc_should_request_headers(&n, 100, 100);
        bool at_102 = syncsvc_should_request_headers(&n, 100, 102);
        n.getheaders_stale_count = 2;  /* 1 * 4 = 4s */
        bool stale_103 = syncsvc_should_request_headers(&n, 100, 103);
        bool stale_105 = syncsvc_should_request_headers(&n, 100, 105);
        struct p2p_node far = make_test_node(100 + 16384, 100);
        bool far_101 = syncsvc_should_request_headers(&far, 100, 101);
        bool ok = !at_100 && at_102 && !stale_103 && stale_105 && !far_101;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 16c. Fresh peer after a drop is asked at once ────── */
    printf("header_sync: fresh IBD peer asked at once... ");
    {
        struct p2p_node n = make_test_node(10000, 0);
        bool ok = syncsvc_should_request_headers(&n, 100, 1700000000);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ── 17. Snapshot anchors release at finality depth ───── */
    printf("header_sync: snapshot anchor releases at finality depth... ");
    {
        struct block_index anchor, h9, h10;
        memset(&anchor, 0, sizeof(anchor));
        memset(&h9, 0, sizeof(h9));
        memset(&h10, 0, sizeof(h10));

        anchor.nHeight = 2000;
        h9.nHeight = 2009;
        h10.nHeight = 2010;

        bool too_early = syncsvc_should_release_snapshot_anchor(&anchor, &h9);
        bool at_finality = syncsvc_should_release_snapshot_anchor(&anchor, &h10);
        bool ok = !too_early && at_finality;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

/* Replayed full batches suppress the periodic re-kick: a loopback peer
 * answering every getheaders with known headers must not also be re-kicked
 * every 5 s, which would start a new request chain per interval. */
static int header_sync_replay_suppresses_rekick(void)
{
    int failures = 0;
    printf("header_sync: replayed batches suppress periodic re-kick... ");
    {
        int64_t W = (int64_t)platform_time_wall_time_t();
        struct p2p_node n = make_test_node(100000, W - 100);
        net_addr_set_ipv4(&n.addr.svc.addr,
                          (const unsigned char[4]){127, 0, 0, 1});
        int rekicks = 0;
        for (int round = 0; round < 40; round++)
            syncsvc_note_headers_received(&n, 0); /* known-header replay */
        for (int64_t t = W; t <= W + 4; t++) {
            if (syncsvc_should_request_headers(&n, 100, t)) {
                rekicks++;
                syncsvc_note_headers_requested(&n, t);
            }
        }
        bool busy_bounded = (rekicks == 0);
        /* Quiet peer: re-kicked once after the 5 s loopback interval. */
        bool quiet_kick = syncsvc_should_request_headers(&n, 100, W + 6);
        syncsvc_note_headers_requested(&n, W + 6);
        bool no_double = !syncsvc_should_request_headers(&n, 100, W + 8);
        /* Forcing via last_getheaders_time = 0 still re-kicks. */
        atomic_store(&n.last_getheaders_time, 0);
        bool forced = syncsvc_should_request_headers(&n, 100, W + 8);
        /* Usefulness clock is untouched by replays. */
        bool useful_untouched = (n.last_useful_headers_time == 0);
        bool ok = busy_bounded && quiet_kick && no_double && forced &&
                  useful_untouched;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int header_sync_unknown_height_far_peer(void)
{
    /* INT_MAX is peer-supplied; -1 means no local height yet. */
    printf("header_sync: unknown height with INT_MAX peer uses far interval... ");
    struct p2p_node n = make_test_node(INT_MAX, 100);
    bool early = syncsvc_should_request_headers(&n, -1, 102);
    bool due = syncsvc_should_request_headers(&n, -1, 111);
    if (!early && due) { printf("OK\n"); return 0; }
    printf("FAIL\n");
    return 1;
}

static bool header_batch_has_no_action(const struct sync_header_batch *batch)
{
    return !batch->should_warn_all_rejected &&
           !batch->should_emit_received &&
           !batch->should_request_more_headers &&
           !batch->should_probe_after_reject;
}

static int header_sync_rejects_malformed_batches(void)
{
    static const struct {
        size_t accepted;
        uint64_t total;
    } bad[] = {
        {1, 0}, {0, 2001}, {2001, 2001}, {SIZE_MAX, UINT64_MAX}
    };
    struct block_index tip = {0};
    struct block_index candidate = {0};
    struct uint256 hash = {0};
    struct uint256 out_hashes[2];
    int32_t out_heights[2];
    int failed = 0;

    tip.phashBlock = &hash;
    tip.nHeight = 1;
    candidate.phashBlock = &hash;
    candidate.nHeight = 2;
    candidate.pprev = &tip;

    printf("header_sync: malformed and oversized batches have no actions... ");
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        struct sync_header_batch batch;
        struct sync_header_processing_plan plan;

        syncsvc_evaluate_header_batch(&batch, bad[i].accepted, bad[i].total,
                                      &candidate);
        syncsvc_plan_header_processing(&plan, bad[i].accepted, bad[i].total,
                                       &candidate, SYNC_HEADERS_DOWNLOAD,
                                       &candidate, &tip, 1, out_hashes,
                                       out_heights, 2);
        if (!header_batch_has_no_action(&batch) ||
            plan.download.has_candidate || plan.should_set_sync_state ||
            plan.should_queue_needed_blocks)
            failed = 1;
    }

    struct sync_header_batch legacy;
    syncsvc_evaluate_header_batch(&legacy, 5, 2000, &candidate);
    bool legacy_ok = legacy.should_emit_received &&
                     legacy.should_request_more_headers;
    if (!failed && legacy_ok) {
        printf("OK\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

static int header_sync_rejects_invalid_ancestry(void)
{
    struct block_index active = {0};
    struct block_index fork = {0};
    struct block_index candidate = {0};
    struct block_index increasing = {0};
    struct uint256 h0 = {0};
    struct uint256 h1 = {0};
    struct uint256 h2 = {0};
    struct uint256 h3 = {0};

    h0.data[0] = 1;
    h1.data[0] = 2;
    h2.data[0] = 3;
    h3.data[0] = 4;
    active.nHeight = 1;
    active.phashBlock = &h1;
    fork.nHeight = 1;
    fork.phashBlock = &h2;
    candidate.nHeight = 2;
    candidate.phashBlock = &h3;
    candidate.pprev = &fork;

    printf("header_sync: mismatched and increasing ancestry rejected... ");
    bool mismatch_rejected =
        !syncsvc_headers_chain_from_tip(&candidate, &active, 1);
    fork.phashBlock = &h1;
    bool exact_match_accepted =
        syncsvc_headers_chain_from_tip(&candidate, &active, 1);

    active.nHeight = 0;
    active.phashBlock = &h0;
    increasing.nHeight = 3;
    increasing.phashBlock = &h2;
    increasing.pprev = &active;
    candidate.pprev = &increasing;
    bool increasing_rejected =
        !syncsvc_headers_chain_from_tip(&candidate, &active, 0);

    bool ok = mismatch_rejected && exact_match_accepted && increasing_rejected;
    printf("%s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static int header_sync_rejects_negative_locator_tip(void)
{
    struct block_index invalid = {0};
    struct uint256 invalid_hash = {0};
    struct uint256 genesis = {0};
    struct block_locator loc;

    invalid_hash.data[0] = 0xAA;
    genesis.data[0] = 0x01;
    invalid.phashBlock = &invalid_hash;
    invalid.nHeight = -1;
    block_locator_init(&loc);

    printf("header_sync: negative locator tip falls back to genesis... ");
    struct zcl_result r = syncsvc_build_getheaders_locator(
        &loc, NULL, &invalid, NULL, &genesis);
    bool ok = r.ok && loc.num_hashes == 1 && loc.vhave &&
              uint256_eq(&loc.vhave[0], &genesis);
    block_locator_free(&loc);
    printf("%s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static int header_sync_rejects_invalid_request_times(void)
{
    struct p2p_node n = make_test_node(1000, 500);

    printf("header_sync: backward and invalid request clocks fail closed... ");
    bool backward = !syncsvc_should_request_headers(&n, 1000, 499);
    syncsvc_note_headers_requested(&n, -1);
    bool negative_note_rejected = n.last_getheaders_time == 500;
    n.last_getheaders_time = -500;
    bool negative_last = !syncsvc_should_request_headers(&n, 1000, 0);
    n.last_getheaders_time = 0;
    bool negative_now = !syncsvc_should_request_headers(&n, 1000, -1);
    bool max_now_due = syncsvc_should_request_headers(&n, 1000, INT64_MAX);
    bool ok = backward && negative_note_rejected && negative_last &&
              negative_now && max_now_due;
    printf("%s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static int header_sync_rejects_invalid_peer_id(void)
{
    struct p2p_node n = make_test_node(1000, 0);
    n.id = -1;

    printf("header_sync: negative peer IDs cannot mutate sync state... ");
    bool no_request = !syncsvc_should_request_headers(&n, 1000, 1000);
    syncsvc_note_headers_requested(&n, 100);
    bool request_untouched = n.last_getheaders_time == 0;
    syncsvc_note_headers_received(&n, 1);
    bool delivery_untouched = n.total_headers_delivered == 0;
    bool ok = no_request && request_untouched && delivery_untouched;
    printf("%s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

int test_header_sync(void)
{
    int failures = 0;

    failures += header_sync_check_request_intervals();
    failures += header_sync_check_backoff_and_peer_gating();
    failures += header_sync_check_planning_and_batch_evaluation();
    failures += header_sync_check_locator_timing_and_anchor_release();
    failures += header_sync_unknown_height_far_peer();
    failures += header_sync_replay_suppresses_rekick();
    failures += header_sync_rejects_malformed_batches();
    failures += header_sync_rejects_invalid_ancestry();
    failures += header_sync_rejects_negative_locator_tip();
    failures += header_sync_rejects_invalid_request_times();
    failures += header_sync_rejects_invalid_peer_id();

    return failures;
}
