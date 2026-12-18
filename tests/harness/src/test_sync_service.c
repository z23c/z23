/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Tests for sync service policy extraction. */

#ifndef _GNU_SOURCE
/* memfd_create: the MAP_SHARED scratch mapping the locator residency probe
 * sheds with MADV_DONTNEED (test_supervised_process.c does the same). */
#define _GNU_SOURCE
#endif
#include "platform/time_compat.h"
#include "test/test_core.h"
#include "test/test_block_map.h"
#include "net/net.h"
#include "net/header_corroboration.h"
#include "controllers/diagnostics_controller.h"
#include "controllers/diagnostics_internal.h"
#include "json/json.h"
#include "services/sync_benchmark_service.h"
#include "sync/sync_planner.h"
#include "sync/sync_state.h"
#include "validation/main_state.h"
#include "net/download.h"
#include "services/utxo_recovery_service.h"
#include "jobs/reducer_frontier.h"
#include "chain/checkpoints.h"
#include "util/blocker.h"
#include "util/safe_alloc.h"
#include <string.h>
#include <limits.h>
#include <time.h>
#include <stdlib.h>
#include "chain/chain.h"
#if defined(__linux__)
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

/* Test-only rearm of block_sync_service.c's three sync_benchmark one-shot
 * guards (TAIL_DOWNLOAD begun / TAIL_FOLD begun / sovereign recorded) — that
 * file's public surface is the sealed core/ header sync/sync_planner.h, so
 * this hook is declared here instead, the same pattern other test files in
 * this suite already use for test-only entry points. */
extern void syncsvc_sync_benchmark_reset_for_testing(void);

/* The configured-inbound identity-binding regression lives in
 * test_sync_service_configured_inbound.c (same group). */
int check_sync_service_configured_inbound(void);

static int test_sync_service_begin_sync(void)
{
    int failures = 0;

    TEST("sync_service begins outbound header sync") {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.id = 7;
        node.state = PEER_ACTIVE;
        node.inbound = false;
        node.starting_height = 1000;

        sync_set_state(SYNC_IDLE, "reset");
        ASSERT(syncsvc_begin_peer_sync(&node, 0, 0));
        ASSERT(node.state == PEER_SYNCING_HEADERS);
        ASSERT(sync_get_state() == SYNC_HEADERS_DOWNLOAD);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_rejects_inbound_sync(void)
{
    int failures = 0;

    TEST("sync_service does not start sync for inbound peer") {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.id = 9;
        node.state = PEER_ACTIVE;
        node.inbound = true;

        sync_set_state(SYNC_IDLE, "reset");
        ASSERT(!syncsvc_begin_peer_sync(&node, 0, 0));
        ASSERT(node.state == PEER_ACTIVE);
        ASSERT(sync_get_state() == SYNC_IDLE);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_keeps_caught_up_peers_active(void)
{
    int failures = 0;

    TEST("sync_service keeps caught-up outbound peers active") {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.id = 11;
        node.state = PEER_ACTIVE;
        node.inbound = false;
        node.starting_height = 1000;

        ASSERT(!syncsvc_should_begin_peer_sync(&node, 1000, 1000,
                                               SYNC_AT_TIP));
        ASSERT(!syncsvc_begin_peer_sync(&node, 1000, 1000));
        ASSERT(node.state == PEER_ACTIVE);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_begins_when_peer_one_block_ahead(void)
{
    int failures = 0;

    TEST("sync_service begins when active peer is one block ahead") {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.id = 13;
        node.state = PEER_ACTIVE;
        node.inbound = false;
        node.starting_height = 1001;

        ASSERT(syncsvc_should_begin_peer_sync(&node, 1000, 1000,
                                              SYNC_AT_TIP));
        ASSERT(!syncsvc_should_mark_peer_caught_up(&node, 1000, 1000));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_probes_equal_peer_after_restart(void)
{
    int failures = 0;

    TEST("sync_service probes an equal-height outbound peer after restart") {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.id = 14;
        node.state = PEER_ACTIVE;
        node.inbound = false;
        node.starting_height = 1000;

        sync_set_state(SYNC_IDLE, "equal-peer restart reset");
        ASSERT(sync_set_state(SYNC_FINDING_PEERS,
                              "equal-peer restart P2P started"));
        ASSERT(syncsvc_begin_peer_sync(&node, 1000, 1000));
        ASSERT(node.state == PEER_SYNCING_HEADERS);
        ASSERT(sync_get_state() == SYNC_HEADERS_DOWNLOAD);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_probes_zero_height_onion_once(void)
{
    int failures = 0;

    TEST("sync_service probes a zero-height ZCL23 onion edge exactly once") {
        struct p2p_node onion;
        struct p2p_node clearnet;

        memset(&onion, 0, sizeof(onion));
        onion.id = 15;
        onion.state = PEER_ACTIVE;
        onion.starting_height = 0;
        onion.services = NODE_NETWORK | NODE_ZCL23;
        onion.addr.svc.addr.has_torv3 = true;

        ASSERT(syncsvc_should_begin_peer_sync(&onion, 3225916, 3225916,
                                              SYNC_AT_TIP));
        ASSERT(syncsvc_begin_peer_sync(&onion, 3225916, 3225916));
        ASSERT(onion.state == PEER_SYNCING_HEADERS);
        ASSERT(!syncsvc_should_mark_peer_caught_up(&onion, 3225916,
                                                   3225916));
        ASSERT(syncsvc_should_request_headers(&onion, 3225916, 121));

        syncsvc_note_headers_requested(&onion, 121);
        ASSERT(syncsvc_should_mark_peer_caught_up(&onion, 3225916,
                                                  3225916));
        ASSERT(syncsvc_peer_is_behind(&onion, 3225916));
        ASSERT(!syncsvc_should_request_headers(&onion, 3225916, 1000));
        onion.state = PEER_ACTIVE;
        ASSERT(!syncsvc_should_begin_peer_sync(&onion, 3225916, 3225916,
                                               SYNC_AT_TIP));

        /* The exception is onion- and native-ZCL23-specific.  A generic
         * zero-height clearnet peer remains proven substantially behind. */
        memset(&clearnet, 0, sizeof(clearnet));
        clearnet.id = 16;
        clearnet.state = PEER_ACTIVE;
        clearnet.starting_height = 0;
        clearnet.services = NODE_NETWORK | NODE_ZCL23;
        net_addr_set_ipv4(&clearnet.addr.svc.addr,
                          (const unsigned char[4]){203, 0, 113, 16});
        ASSERT(!syncsvc_should_begin_peer_sync(&clearnet, 3225916, 3225916,
                                               SYNC_AT_TIP));
        ASSERT(syncsvc_peer_is_behind(&clearnet, 3225916));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_marks_caught_up_syncing_peers_active(void)
{
    int failures = 0;

    TEST("sync_service marks caught-up syncing peers active") {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.id = 12;
        node.state = PEER_SYNCING_HEADERS;
        node.inbound = false;
        node.starting_height = 1000;

        ASSERT(syncsvc_should_mark_peer_caught_up(&node, 1000, 1000));
        ASSERT(!syncsvc_should_mark_peer_caught_up(&node, 999, 1000));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_request_policy(void)
{
    int failures = 0;

    TEST("sync_service header request interval depends on IBD") {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.state = PEER_SYNCING_HEADERS;
        node.starting_height = 1000;
        node.last_getheaders_time = 100;

        /* IBD, peer lead under SYNCSVC_IBD_NEAR_LEAD: 1s interval */
        ASSERT(syncsvc_is_initial_block_download(&node, 500));
        ASSERT(!syncsvc_should_request_headers(&node, 500, 101));
        ASSERT(syncsvc_should_request_headers(&node, 500, 102));

        /* IBD, far lead: 10s interval */
        node.starting_height = 100500;
        ASSERT(!syncsvc_should_request_headers(&node, 500, 109));
        ASSERT(syncsvc_should_request_headers(&node, 500, 111));
        node.starting_height = 1000;

        /* Catching up (not IBD, but behind peer): 30s interval */
        ASSERT(!syncsvc_is_initial_block_download(&node, 900));
        ASSERT(!syncsvc_should_request_headers(&node, 900, 129));
        ASSERT(syncsvc_should_request_headers(&node, 900, 131));

        /* At tip (caught up to peer starting_height): 120s interval */
        ASSERT(!syncsvc_should_request_headers(&node, 1000, 219));
        ASSERT(syncsvc_should_request_headers(&node, 1000, 221));
        ASSERT(!syncsvc_should_request_headers(&node, 1500, 219));
        ASSERT(syncsvc_should_request_headers(&node, 1500, 221));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_band_hole_forces_ibd_interval(void)
{
    int failures = 0;

    TEST("sync_service forces the IBD getheaders interval while a header "
         "band hole is open, regardless of at-tip appearance") {
        struct p2p_node node;
        struct blocker_record br;

        memset(&node, 0, sizeof(node));
        node.state = PEER_SYNCING_HEADERS;
        node.starting_height = 1000;
        node.last_getheaders_time = 100;

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();

        /* Baseline: our_height == starting_height reads "at tip" — no band
         * hole recorded, so the slow 120s at-tip cadence applies (same
         * truth table as test_sync_service_request_policy). */
        ASSERT(!syncsvc_header_band_hole_open());
        ASSERT(!syncsvc_should_request_headers(&node, 1000, 219));
        ASSERT(syncsvc_should_request_headers(&node, 1000, 221));

        /* S8: band hole open (the typed blocker is recorded) — the same
         * "at tip" node/height inputs must now use the 10s IBD interval,
         * not the 120s at-tip cadence. Request side only. */
        ASSERT(blocker_init(&br, HEADER_BAND_BLOCKER_ID, "unit",
                            BLOCKER_DEPENDENCY, "unit fixture"));
        ASSERT(blocker_set(&br) >= 0);
        ASSERT(syncsvc_header_band_hole_open());

        ASSERT(!syncsvc_should_request_headers(&node, 1000, 109));
        ASSERT(syncsvc_should_request_headers(&node, 1000, 111));

        /* Band closed (blocker cleared): behavior reverts to the normal
         * at-tip cadence on the very next call — no lingering state. */
        blocker_clear(HEADER_BAND_BLOCKER_ID);
        ASSERT(!syncsvc_header_band_hole_open());
        ASSERT(!syncsvc_should_request_headers(&node, 1000, 219));
        ASSERT(syncsvc_should_request_headers(&node, 1000, 221));

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_periodic_getheaders_action(void)
{
    int failures = 0;

    TEST("sync_service plans periodic getheaders resend action") {
        struct p2p_node node;
        struct sync_getheaders_action action;

        memset(&node, 0, sizeof(node));
        memset(&action, 0, sizeof(action));
        node.state = PEER_SYNCING_HEADERS;
        node.starting_height = 100500; /* far lead: the 10 s IBD base */
        node.last_getheaders_time = 100;

        syncsvc_plan_periodic_getheaders(&action, &node, 500, 109);
        ASSERT(!action.should_send);

        syncsvc_plan_periodic_getheaders(&action, &node, 500, 111);
        ASSERT(action.should_send);
        ASSERT(action.anchor == SYNC_HEADER_REQUEST_TIP);
        ASSERT(action.should_log);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_invalid_block_getheaders_action(void)
{
    int failures = 0;

    TEST("sync_service plans invalid-block getheaders retry during sync") {
        struct sync_getheaders_action action;

        memset(&action, 0, sizeof(action));
        syncsvc_plan_invalid_block_getheaders(&action, SYNC_BLOCKS_DOWNLOAD);
        ASSERT(action.should_send);
        ASSERT(action.anchor == SYNC_HEADER_REQUEST_TIP);
        ASSERT(!action.should_log);

        memset(&action, 0, sizeof(action));
        syncsvc_plan_invalid_block_getheaders(&action, SYNC_AT_TIP);
        ASSERT(!action.should_send);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_headers_log_throttle(void)
{
    int failures = 0;

    TEST("sync_service throttles accepted-header logging during deep IBD") {
        struct p2p_node node;
        struct block_index tip;
        struct uint256 h = {0};

        memset(&node, 0, sizeof(node));
        memset(&tip, 0, sizeof(tip));
        h.data[0] = 9;
        node.starting_height = 5000;
        tip.phashBlock = &h;
        tip.nHeight = 2000;

        ASSERT(syncsvc_should_log_accepted_headers(&node, &tip));
        ASSERT(!syncsvc_should_log_accepted_headers(&node, &tip));
        ASSERT(!syncsvc_should_log_accepted_headers(&node, &tip));

        tip.nHeight = 4999;
        ASSERT(syncsvc_should_log_accepted_headers(&node, &tip));
        ASSERT(syncsvc_should_log_accepted_headers(&node, NULL));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_header_batch_followup(void)
{
    int failures = 0;

    TEST("sync_service evaluates header batch follow-up decisions") {
        struct sync_header_batch batch;
        struct block_index tip;
        struct uint256 h = {0};

        memset(&batch, 0, sizeof(batch));
        memset(&tip, 0, sizeof(tip));
        h.data[0] = 14;
        tip.phashBlock = &h;

        syncsvc_evaluate_header_batch(&batch, 0, 3, NULL);
        ASSERT(batch.should_warn_all_rejected);
        ASSERT(!batch.should_emit_received);
        ASSERT(!batch.should_request_more_headers);
        /* All-rejected batches arm the recovery probe (the call site keys
         * on bad-prevblk and applies the per-peer rate limit). */
        ASSERT(batch.should_probe_after_reject);

        syncsvc_evaluate_header_batch(&batch, 0, 0, NULL);
        ASSERT(!batch.should_warn_all_rejected);
        ASSERT(!batch.should_probe_after_reject);

        syncsvc_evaluate_header_batch(&batch, 5, 5, &tip);
        ASSERT(!batch.should_warn_all_rejected);
        ASSERT(batch.should_emit_received);
        ASSERT(!batch.should_request_more_headers);
        ASSERT(!batch.should_probe_after_reject);

        syncsvc_evaluate_header_batch(&batch, 5, 2000, &tip);
        ASSERT(!batch.should_warn_all_rejected);
        ASSERT(batch.should_emit_received);
        ASSERT(batch.should_request_more_headers);
        ASSERT(!batch.should_probe_after_reject);

        tip.phashBlock = NULL;
        syncsvc_evaluate_header_batch(&batch, 2, 2000, &tip);
        ASSERT(batch.should_emit_received);
        ASSERT(!batch.should_request_more_headers);
        ASSERT(!batch.should_probe_after_reject);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_reject_probe_rate_limit(void)
{
    int failures = 0;

    TEST("sync_service rate-limits the all-rejected recovery probe") {
        /* Never probed (0 / unset) → probe allowed. */
        ASSERT(syncsvc_should_probe_after_reject(1000, 0));
        /* Inside the interval → suppressed. */
        ASSERT(!syncsvc_should_probe_after_reject(
            1000, 1000 - SYNC_REJECT_PROBE_INTERVAL_SECS + 1));
        ASSERT(!syncsvc_should_probe_after_reject(1000, 1000));
        /* At and past the interval → allowed. */
        ASSERT(syncsvc_should_probe_after_reject(
            1000, 1000 - SYNC_REJECT_PROBE_INTERVAL_SECS));
        ASSERT(syncsvc_should_probe_after_reject(1000, 500));
        ASSERT(!syncsvc_should_probe_after_reject(999, 1000));
        ASSERT(!syncsvc_should_probe_after_reject(INT64_MIN, 1));
        ASSERT(syncsvc_should_probe_after_reject(INT64_MAX, 1));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_reject_probe_pending(void)
{
    int failures = 0;

    TEST("sync_service arms and disarms the reject-probe pending flag") {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));

        /* All-rejected bad-prevblk batch arms pending. */
        syncsvc_note_header_batch_outcome(&node, 0, true);
        ASSERT(node.reject_probe_pending);

        /* Periodic re-probe: pending with a fresh probe stamp → suppressed
         * inside the rate-limit window. */
        node.last_reject_probe_time = 1000;
        ASSERT(!syncsvc_should_fire_reject_probe(&node, 1001));
        /* Interval elapsed → fires. */
        ASSERT(syncsvc_should_fire_reject_probe(
            &node, 1000 + SYNC_REJECT_PROBE_INTERVAL_SECS));
        ASSERT(!syncsvc_should_fire_reject_probe(&node, 999));
        ASSERT(atomic_load(&node.last_reject_probe_time) == 999);
        ASSERT(!syncsvc_should_fire_reject_probe(
            &node, 999 + SYNC_REJECT_PROBE_INTERVAL_SECS - 1));
        ASSERT(syncsvc_should_fire_reject_probe(
            &node, 999 + SYNC_REJECT_PROBE_INTERVAL_SECS));
        /* Never probed (stamp 0) → fires immediately. */
        node.last_reject_probe_time = 0;
        ASSERT(syncsvc_should_fire_reject_probe(&node, 42));

        /* All-rejected batch WITHOUT bad-prevblk does not arm. */
        node.reject_probe_pending = false;
        syncsvc_note_header_batch_outcome(&node, 0, false);
        ASSERT(!node.reject_probe_pending);
        ASSERT(!syncsvc_should_fire_reject_probe(&node, 100000));

        /* Any accepted header disarms — even with bad-prevblk rejects in
         * the same batch, the conversation is connected again. */
        node.reject_probe_pending = true;
        syncsvc_note_header_batch_outcome(&node, 3, true);
        ASSERT(!node.reject_probe_pending);
        ASSERT(!syncsvc_should_fire_reject_probe(&node, 100000));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_block_file_scan_trigger(void)
{
    int failures = 0;

    TEST("sync_service only triggers post-header block-file scan once past threshold") {
        struct block_index tip;

        memset(&tip, 0, sizeof(tip));

        tip.nHeight = 1000;
        ASSERT(!syncsvc_should_scan_block_files_after_headers(1, &tip));

        tip.nHeight = 1001;
        ASSERT(syncsvc_should_scan_block_files_after_headers(1, &tip));
        ASSERT(!syncsvc_should_scan_block_files_after_headers(1, &tip));
        ASSERT(!syncsvc_should_scan_block_files_after_headers(0, &tip));
        ASSERT(!syncsvc_should_scan_block_files_after_headers(1, NULL));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_block_assignment_plan(void)
{
    int failures = 0;

    TEST("sync_service plans block assignment based on peer readiness and load") {
        struct p2p_node node;
        struct sync_block_assignment plan;

        memset(&node, 0, sizeof(node));
        memset(&plan, 0, sizeof(plan));

        /* our_height=100000; peer ahead so the behind-gate keeps it
         * eligible (the gate only excludes peers proven SUBSTANTIALLY —
         * >SYNC_PEER_BEHIND_TOLERANCE blocks — behind us). */
        node.starting_height = 100200;
        const int our_height = 100000;

        /* Earlier cases in this group leave HEADERS_DOWNLOAD; pin at-tip
         * so the WAN 64/16 pair is what this test measures. */
        (void)sync_set_state(SYNC_IDLE, "assignment plan at-tip");
        ASSERT(sync_get_state() == SYNC_IDLE);
        ASSERT(dl_get_max_in_flight_per_peer() == DL_MAX_IN_FLIGHT_PER_PEER);

        syncsvc_plan_block_assignment(&plan, &node, 0, our_height);
        ASSERT(!plan.should_assign);

        node.state = PEER_HANDSHAKE_COMPLETE;
        syncsvc_plan_block_assignment(&plan, &node, 0, our_height);
        ASSERT(plan.should_assign);
        ASSERT(plan.max_assign == 64);

        syncsvc_plan_block_assignment(&plan, &node,
                                      (DL_MAX_IN_FLIGHT_PER_PEER / 2) + 1,
                                      our_height);
        ASSERT(plan.should_assign);
        ASSERT(plan.max_assign == 16);

        (void)sync_set_state(SYNC_FINDING_PEERS, "assignment plan ibd");
        (void)sync_set_state(SYNC_HEADERS_DOWNLOAD, "assignment plan ibd");
        (void)sync_set_state(SYNC_BLOCKS_DOWNLOAD, "assignment plan ibd");
        ASSERT(sync_get_state() == SYNC_BLOCKS_DOWNLOAD);
        ASSERT(dl_get_max_in_flight_per_peer() == DL_MAX_IN_FLIGHT_PER_PEER_IBD);
        syncsvc_plan_block_assignment(&plan, &node, 0, our_height);
        ASSERT(plan.should_assign);
        ASSERT(plan.max_assign == 128);
        syncsvc_plan_block_assignment(&plan, &node,
                                      (DL_MAX_IN_FLIGHT_PER_PEER_IBD / 2) + 1,
                                      our_height);
        ASSERT(plan.should_assign);
        ASSERT(plan.max_assign == 64);
        (void)sync_set_state(SYNC_IDLE, "assignment plan restore");

        /* Behind-gate: a peer within the tolerance band is NOT gated (it
         * may be a long-lived at-tip peer with a stale-low handshake h). */
        node.starting_height = our_height;   /* exactly at our height */
        syncsvc_plan_block_assignment(&plan, &node, 0, our_height);
        ASSERT(plan.should_assign);
        node.starting_height = our_height - SYNC_PEER_BEHIND_TOLERANCE;
        syncsvc_plan_block_assignment(&plan, &node, 0, our_height);
        ASSERT(plan.should_assign);   /* exactly at the band edge: kept */
        /* Substantially behind (past the band): gated, no assignment. */
        node.starting_height = our_height - SYNC_PEER_BEHIND_TOLERANCE - 1;
        syncsvc_plan_block_assignment(&plan, &node, 0, our_height);
        ASSERT(!plan.should_assign);
        /* VERSION carries a signed peer-supplied height. Adding the band
         * must not overflow and misclassify an INT_MAX claim as behind. */
        node.starting_height = INT_MAX;
        ASSERT(!syncsvc_peer_is_behind(&node, our_height));
        syncsvc_plan_block_assignment(&plan, &node, 0, our_height);
        ASSERT(plan.should_assign);
        node.starting_height = -1;   /* unknown height: stays eligible */
        syncsvc_plan_block_assignment(&plan, &node, 0, our_height);
        ASSERT(plan.should_assign);
        PASS();
    } _test_next:;
    if (sync_get_state() != SYNC_IDLE)
        (void)sync_set_state(SYNC_IDLE, "assignment plan restore");
    return failures;
}

static int test_sync_service_assigns_peer_blocks(void)
{
    int failures = 0;

    TEST("sync_service assigns queued blocks through download manager") {
        struct p2p_node node;
        struct download_manager dm;
        struct sync_block_batch batch;
        struct uint256 queued[2];
        int32_t heights[2] = {10, 11};
        struct uint256 assigned[DL_WINDOW_SIZE];

        memset(&node, 0, sizeof(node));
        memset(&batch, 0, sizeof(batch));
        memset(queued, 0, sizeof(queued));
        memset(assigned, 0, sizeof(assigned));
        node.id = 3;
        node.state = PEER_HANDSHAKE_COMPLETE;
        node.starting_height = 200;   /* ahead of our_height below */
        queued[0].data[0] = 1;
        queued[1].data[0] = 2;

        dl_init(&dm);
        ASSERT(dl_queue_blocks(&dm, queued, heights, 2) == 2);

        syncsvc_assign_peer_blocks(&batch, &dm, &node, assigned,
                                   DL_WINDOW_SIZE, /*our_height=*/100);
        ASSERT(batch.should_assign);
        ASSERT(batch.in_flight_before == 0);
        ASSERT(batch.assigned == 2);
        ASSERT(uint256_eq(&assigned[0], &queued[0]));
        ASSERT(uint256_eq(&assigned[1], &queued[1]));

        /* One empty-queue result records the peer's dependency generation;
         * later message cycles remain parked until queue/window state moves. */
        syncsvc_assign_peer_blocks(&batch, &dm, &node, assigned,
                                   DL_WINDOW_SIZE, /*our_height=*/100);
        struct dl_diagnostics before_park;
        dl_get_diagnostics(&dm, &before_park);
        ASSERT(before_park.assign_attempts == 2);
        ASSERT(before_park.last_assign_result == DL_ASSIGN_NO_QUEUE);

        syncsvc_assign_peer_blocks(&batch, &dm, &node, assigned,
                                   DL_WINDOW_SIZE, /*our_height=*/100);
        struct dl_diagnostics after_park;
        dl_get_diagnostics(&dm, &after_park);
        ASSERT(batch.should_assign);
        ASSERT(batch.assigned == 0);
        ASSERT(after_park.assign_attempts == before_park.assign_attempts);
        ASSERT(after_park.assign_zero_results ==
               before_park.assign_zero_results);

        dl_free(&dm);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_rejects_malformed_block_assignment(void)
{
    int failures = 0;

    TEST("sync_service refuses malformed peer ids without consuming queue entries") {
        struct p2p_node node = {0};
        struct download_manager dm;
        struct sync_block_assignment plan;
        struct sync_block_batch batch;
        struct uint256 hash = {0};
        struct uint256 assigned[DL_WINDOW_SIZE];
        int32_t height = 10;
        uint64_t requested, received, timed_out, in_flight, queued;

        node.id = -1;
        node.state = PEER_HANDSHAKE_COMPLETE;
        node.starting_height = 200;
        hash.data[0] = 1;
        dl_init(&dm);
        ASSERT(dl_queue_blocks(&dm, &hash, &height, 1) == 1);

        syncsvc_plan_block_assignment(&plan, &node, 0, 100);
        ASSERT(!plan.should_assign);
        syncsvc_assign_peer_blocks(&batch, &dm, &node, assigned,
                                   DL_WINDOW_SIZE, 100);
        ASSERT(!batch.should_assign);
        ASSERT(batch.assigned == 0);
        dl_get_stats(&dm, &requested, &received, &timed_out, &in_flight,
                     &queued);
        ASSERT(in_flight == 0);
        ASSERT(queued == 1);
        ASSERT(dm.num_peers == 0);
        dl_free(&dm);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_disconnect_failover_requeues_window(void)
{
    int failures = 0;

    TEST("sync_service fails over a disconnected peer window without leaks") {
        struct p2p_node stalled = {0}, replacement = {0};
        struct download_manager dm;
        struct sync_block_batch batch;
        struct uint256 hashes[3] = {0};
        struct uint256 assigned[DL_WINDOW_SIZE];
        int32_t heights[3] = {10, 11, 12};
        struct dl_diagnostics diagnostics;
        uint64_t requested, received, timed_out, in_flight, queued;

        stalled.id = 31;
        stalled.state = PEER_HANDSHAKE_COMPLETE;
        stalled.starting_height = 200;
        replacement.id = 32;
        replacement.state = PEER_HANDSHAKE_COMPLETE;
        replacement.starting_height = 200;
        for (size_t i = 0; i < 3; ++i)
            hashes[i].data[0] = (uint8_t)(i + 1);
        dl_init(&dm);
        ASSERT(dl_queue_blocks(&dm, hashes, heights, 3) == 3);

        syncsvc_assign_peer_blocks(&batch, &dm, &stalled, assigned, 2, 100);
        ASSERT(batch.assigned == 2);
        ASSERT(dl_peer_in_flight(&dm, (uint32_t)stalled.id) == 2);
        ASSERT(dl_peer_disconnected(&dm, (uint32_t)stalled.id) == 2);
        ASSERT(dl_peer_in_flight(&dm, (uint32_t)stalled.id) == 0);
        dl_get_stats(&dm, &requested, &received, &timed_out, &in_flight,
                     &queued);
        ASSERT(in_flight == 0);
        ASSERT(queued == 3);

        syncsvc_assign_peer_blocks(&batch, &dm, &replacement, assigned, 3, 100);
        ASSERT(batch.assigned == 3);
        ASSERT(dl_peer_in_flight(&dm, (uint32_t)replacement.id) == 3);
        dl_get_diagnostics(&dm, &diagnostics);
        ASSERT(diagnostics.total_orphaned == 2);
        ASSERT(diagnostics.accounting_drift == 0);
        dl_free(&dm);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_body_stall_disconnect(void)
{
    int failures = 0;

    TEST("body-stall discipline disconnects a header-only peer with no bodies") {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.id = 5;
        node.state = PEER_SYNCING_HEADERS;
        node.starting_height = 200000;   /* far ahead: we still need bodies */
        int our_height = 100000;         /* < starting_height - 144 ⇒ IBD */
        int64_t now = 1000000;
        node.time_connected = now - (SYNC_BODY_STALL_TIMEOUT_SECS + 5);

        /* A peer that served headers but returned zero bodies while
         * SYNC_BODY_STALL_MIN_TIMEOUTS block requests expired unfilled,
         * connected past the stall window: fail over off it. */
        ASSERT(syncsvc_should_disconnect_body_stalled_peer(
                   &node, our_height, /*received=*/0,
                   /*timed_out=*/SYNC_BODY_STALL_MIN_TIMEOUTS, now));

        /* Delivered at least one body ⇒ the peer can serve; keep it. */
        ASSERT(!syncsvc_should_disconnect_body_stalled_peer(
                   &node, our_height, /*received=*/1,
                   SYNC_BODY_STALL_MIN_TIMEOUTS, now));

        /* Not enough requests have timed out yet ⇒ not a deadbeat. */
        ASSERT(!syncsvc_should_disconnect_body_stalled_peer(
                   &node, our_height, 0,
                   SYNC_BODY_STALL_MIN_TIMEOUTS - 1, now));

        /* Inside the grace window (freshly connected) ⇒ keep it. */
        node.time_connected = now - (SYNC_BODY_STALL_TIMEOUT_SECS - 1);
        ASSERT(!syncsvc_should_disconnect_body_stalled_peer(
                   &node, our_height, 0, SYNC_BODY_STALL_MIN_TIMEOUTS, now));
        node.time_connected = now - (SYNC_BODY_STALL_TIMEOUT_SECS + 5);

        /* At/near tip (not IBD) a peer legitimately delivers no bodies. */
        ASSERT(!syncsvc_should_disconnect_body_stalled_peer(
                   &node, /*our_height=*/199999, 0,
                   SYNC_BODY_STALL_MIN_TIMEOUTS, now));

        /* Pre-handshake peer is never judged. */
        node.state = PEER_VERSION_SENT;
        ASSERT(!syncsvc_should_disconnect_body_stalled_peer(
                   &node, our_height, 0, SYNC_BODY_STALL_MIN_TIMEOUTS, now));
        node.state = PEER_SYNCING_HEADERS;

        /* Null node is a safe no-op. */
        ASSERT(!syncsvc_should_disconnect_body_stalled_peer(
                   NULL, our_height, 0, SYNC_BODY_STALL_MIN_TIMEOUTS, now));

        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_body_dark_disconnect(void)
{
    int failures = 0;

    TEST("body-dark discipline disconnects a peer that delivered then went silent") {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.id = 6;
        node.state = PEER_SYNCING_HEADERS;
        node.starting_height = 200000;   /* far ahead: we still need bodies */
        int our_height = 100000;         /* < starting_height - 144 ⇒ IBD */
        int64_t now = 1000000;
        /* Its most recent body arrived a full stall window + 5s ago (dark). */
        int64_t last_body = now - (SYNC_BODY_STALL_TIMEOUT_SECS + 5);

        /* Delivered >= 1 body, then SYNC_BODY_STALL_MIN_TIMEOUTS getdata
         * expired unfilled while the body cursor sat stale past the window:
         * fail over off it. This is the exact delivered-then-dark case
         * Rule C (syncsvc_should_disconnect_body_stalled_peer) exempts. */
        ASSERT(syncsvc_should_disconnect_body_dark_peer(
                   &node, our_height, /*received=*/5,
                   /*timed_out=*/SYNC_BODY_STALL_MIN_TIMEOUTS, last_body, now));

        /* Complement of Rule C: a peer that NEVER delivered a body is Rule
         * C's case, not this one. received == 0 ⇒ this predicate stays
         * false, guaranteeing the two never both fire on one peer (no
         * double-eviction). */
        ASSERT(!syncsvc_should_disconnect_body_dark_peer(
                   &node, our_height, /*received=*/0,
                   SYNC_BODY_STALL_MIN_TIMEOUTS, last_body, now));

        /* Legitimately in-flight requests (below the timed-out floor) ⇒ the
         * peer is not a deadbeat; keep it even though its cursor is stale. */
        ASSERT(!syncsvc_should_disconnect_body_dark_peer(
                   &node, our_height, 5,
                   SYNC_BODY_STALL_MIN_TIMEOUTS - 1, last_body, now));

        /* Body cursor still fresh (a body arrived within the window) ⇒ the
         * peer is actively serving; keep it regardless of timeouts. */
        ASSERT(!syncsvc_should_disconnect_body_dark_peer(
                   &node, our_height, 5, SYNC_BODY_STALL_MIN_TIMEOUTS,
                   now - (SYNC_BODY_STALL_TIMEOUT_SECS - 1), now));

        /* Zero/unknown cursor is never judged (defensive). */
        ASSERT(!syncsvc_should_disconnect_body_dark_peer(
                   &node, our_height, 5, SYNC_BODY_STALL_MIN_TIMEOUTS, 0, now));

        /* At/near tip (not IBD) a peer legitimately delivers no bodies. */
        ASSERT(!syncsvc_should_disconnect_body_dark_peer(
                   &node, /*our_height=*/199999, 5,
                   SYNC_BODY_STALL_MIN_TIMEOUTS, last_body, now));

        /* Pre-handshake peer is never judged. */
        node.state = PEER_VERSION_SENT;
        ASSERT(!syncsvc_should_disconnect_body_dark_peer(
                   &node, our_height, 5, SYNC_BODY_STALL_MIN_TIMEOUTS,
                   last_body, now));
        node.state = PEER_SYNCING_HEADERS;

        /* Null node is a safe no-op. */
        ASSERT(!syncsvc_should_disconnect_body_dark_peer(
                   NULL, our_height, 5, SYNC_BODY_STALL_MIN_TIMEOUTS,
                   last_body, now));

        ASSERT(syncsvc_should_disconnect_body_dark_peer(
                   &node, our_height, 5, SYNC_BODY_STALL_MIN_TIMEOUTS,
                   last_body, last_body + SYNC_BODY_STALL_TIMEOUT_SECS));
        ASSERT(!syncsvc_should_disconnect_body_dark_peer(
                   &node, our_height, 5, SYNC_BODY_STALL_MIN_TIMEOUTS,
                   last_body, last_body - 1));
        ASSERT(!syncsvc_should_disconnect_body_dark_peer(
                   &node, our_height, 5, SYNC_BODY_STALL_MIN_TIMEOUTS,
                   1, INT64_MIN));

        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_collects_needed_blocks_oldest_first(void)
{
    int failures = 0;

    TEST("sync_service collects missing blocks from accepted headers oldest-first") {
        struct uint256 h0 = {0}, h1 = {0}, h2 = {0}, h3 = {0};
        struct block_index genesis, tip, next, leaf;
        struct sync_needed_blocks result;
        struct uint256 hashes[4];
        int32_t heights[4];

        memset(&genesis, 0, sizeof(genesis));
        memset(&tip, 0, sizeof(tip));
        memset(&next, 0, sizeof(next));
        memset(&leaf, 0, sizeof(leaf));
        memset(&result, 0, sizeof(result));
        memset(hashes, 0, sizeof(hashes));
        memset(heights, 0, sizeof(heights));
        block_index_init(&genesis);
        block_index_init(&tip);
        block_index_init(&next);
        block_index_init(&leaf);

        h0.data[0] = 1; h1.data[0] = 2; h2.data[0] = 3; h3.data[0] = 4;
        genesis.phashBlock = &h0; genesis.nHeight = 0;
        tip.phashBlock = &h1; tip.nHeight = 1; tip.pprev = &genesis;
        next.phashBlock = &h2; next.nHeight = 2; next.pprev = &tip;
        leaf.phashBlock = &h3; leaf.nHeight = 3; leaf.pprev = &next;

        syncsvc_collect_needed_blocks(&result, &leaf, &tip, 1,
                                      hashes, heights, 4);
        ASSERT(result.chains_from_tip);
        ASSERT(!result.should_activate_chain);
        ASSERT(result.count == 2);
        ASSERT(uint256_eq(&hashes[0], &h2));
        ASSERT(uint256_eq(&hashes[1], &h3));
        ASSERT(heights[0] == 2);
        ASSERT(heights[1] == 3);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_collects_needed_blocks_activation(void)
{
    int failures = 0;

    TEST("sync_service requests chain activation when accepted headers already have data") {
        struct uint256 h0 = {0}, h1 = {0}, h2 = {0};
        struct block_index genesis, tip, have_data;
        struct sync_needed_blocks result;
        struct uint256 hashes[2];
        int32_t heights[2];

        memset(&genesis, 0, sizeof(genesis));
        memset(&tip, 0, sizeof(tip));
        memset(&have_data, 0, sizeof(have_data));
        memset(&result, 0, sizeof(result));
        memset(hashes, 0, sizeof(hashes));
        memset(heights, 0, sizeof(heights));
        block_index_init(&genesis);
        block_index_init(&tip);
        block_index_init(&have_data);

        h0.data[0] = 10; h1.data[0] = 11; h2.data[0] = 12;
        genesis.phashBlock = &h0; genesis.nHeight = 0;
        tip.phashBlock = &h1; tip.nHeight = 1; tip.pprev = &genesis;
        have_data.phashBlock = &h2; have_data.nHeight = 2; have_data.pprev = &tip;
        have_data.nStatus = BLOCK_HAVE_DATA;

        syncsvc_collect_needed_blocks(&result, &have_data, &tip, 1,
                                      hashes, heights, 2);
        ASSERT(result.chains_from_tip);
        ASSERT(result.should_activate_chain);
        ASSERT(result.count == 0);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_collects_needed_blocks_rejects_forks(void)
{
    int failures = 0;

    TEST("sync_service refuses needed-block collection for forked headers") {
        struct uint256 h0 = {0}, h1 = {0}, h2 = {0};
        struct block_index genesis, tip, fork;
        struct sync_needed_blocks result;
        struct uint256 hashes[2];
        int32_t heights[2];

        memset(&genesis, 0, sizeof(genesis));
        memset(&tip, 0, sizeof(tip));
        memset(&fork, 0, sizeof(fork));
        memset(&result, 0, sizeof(result));
        memset(hashes, 0, sizeof(hashes));
        memset(heights, 0, sizeof(heights));
        block_index_init(&genesis);
        block_index_init(&tip);
        block_index_init(&fork);

        h0.data[0] = 20; h1.data[0] = 21; h2.data[0] = 22;
        genesis.phashBlock = &h0; genesis.nHeight = 0;
        tip.phashBlock = &h1; tip.nHeight = 1; tip.pprev = &genesis;
        fork.phashBlock = &h2; fork.nHeight = 2; fork.pprev = &genesis;

        syncsvc_collect_needed_blocks(&result, &fork, &tip, 1,
                                      hashes, heights, 2);
        ASSERT(!result.chains_from_tip);
        ASSERT(!result.should_activate_chain);
        ASSERT(result.count == 0);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_plans_header_download(void)
{
    int failures = 0;

    TEST("sync_service plans header download transition and needed blocks together") {
        struct uint256 h0 = {0}, h1 = {0}, h2 = {0}, h3 = {0};
        struct block_index genesis, tip, next, leaf;
        struct sync_header_download_plan plan;
        struct uint256 hashes[4];
        int32_t heights[4];

        memset(&genesis, 0, sizeof(genesis));
        memset(&tip, 0, sizeof(tip));
        memset(&next, 0, sizeof(next));
        memset(&leaf, 0, sizeof(leaf));
        memset(&plan, 0, sizeof(plan));
        memset(hashes, 0, sizeof(hashes));
        memset(heights, 0, sizeof(heights));
        block_index_init(&genesis);
        block_index_init(&tip);
        block_index_init(&next);
        block_index_init(&leaf);

        h0.data[0] = 30; h1.data[0] = 31; h2.data[0] = 32; h3.data[0] = 33;
        genesis.phashBlock = &h0; genesis.nHeight = 0;
        tip.phashBlock = &h1; tip.nHeight = 1; tip.pprev = &genesis;
        next.phashBlock = &h2; next.nHeight = 2; next.pprev = &tip;
        leaf.phashBlock = &h3; leaf.nHeight = 3; leaf.pprev = &next;

        syncsvc_plan_header_download(&plan, SYNC_HEADERS_DOWNLOAD,
                                     &leaf, &tip, 1,
                                     hashes, heights, 4);
        ASSERT(plan.has_candidate);
        ASSERT(plan.should_begin_blocks_download);
        ASSERT(plan.needed_blocks.chains_from_tip);
        ASSERT(plan.needed_blocks.count == 2);
        ASSERT(uint256_eq(&hashes[0], &h2));
        ASSERT(uint256_eq(&hashes[1], &h3));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_plans_header_processing(void)
{
    int failures = 0;

    TEST("sync_service plans header-processing follow-up as one composite step") {
        struct uint256 h0 = {0}, h1 = {0}, h2 = {0};
        struct block_index genesis, tip, next;
        struct sync_header_processing_plan plan;
        struct uint256 hashes[2];
        int32_t heights[2];

        memset(&genesis, 0, sizeof(genesis));
        memset(&tip, 0, sizeof(tip));
        memset(&next, 0, sizeof(next));
        memset(&plan, 0, sizeof(plan));
        memset(hashes, 0, sizeof(hashes));
        memset(heights, 0, sizeof(heights));
        block_index_init(&genesis);
        block_index_init(&tip);
        block_index_init(&next);

        h0.data[0] = 40; h1.data[0] = 41; h2.data[0] = 42;
        genesis.phashBlock = &h0; genesis.nHeight = 0;
        tip.phashBlock = &h1; tip.nHeight = 1; tip.pprev = &genesis;
        next.phashBlock = &h2; next.nHeight = 2; next.pprev = &tip;

        syncsvc_plan_header_processing(&plan, 1, 2000, &next,
                                       SYNC_HEADERS_DOWNLOAD,
                                       &next, &tip, 1,
                                       hashes, heights, 2);
        ASSERT(plan.batch.should_emit_received);
        ASSERT(plan.batch.should_request_more_headers);
        ASSERT(!plan.should_scan_block_files);
        ASSERT(plan.download.has_candidate);
        ASSERT(plan.download.should_begin_blocks_download);
        ASSERT(plan.should_set_sync_state);
        ASSERT(plan.next_sync_state == SYNC_BLOCKS_DOWNLOAD);
        ASSERT(plan.should_queue_needed_blocks);
        ASSERT(plan.queue_count == 1);
        ASSERT(!plan.should_activate_chain);
        ASSERT(plan.download.needed_blocks.count == 1);
        ASSERT(uint256_eq(&hashes[0], &h2));

        /* A parsed empty answer to the warm-start equal-height probe closes
         * the header phase without inventing either a block or an at-tip
         * verdict.  The live node may remain BLOCKS_DOWNLOAD while its body
         * history is intentionally incomplete. */
        syncsvc_plan_header_processing(&plan, 0, 0, NULL,
                                       SYNC_HEADERS_DOWNLOAD,
                                       NULL, &tip, 1,
                                       hashes, heights, 2);
        ASSERT(!plan.batch.should_emit_received);
        ASSERT(!plan.download.has_candidate);
        ASSERT(plan.should_set_sync_state);
        ASSERT(plan.next_sync_state == SYNC_BLOCKS_DOWNLOAD);
        ASSERT(!plan.should_queue_needed_blocks);
        ASSERT(plan.queue_count == 0);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_plans_header_processing_activation_from_disk(void)
{
    int failures = 0;

    TEST("sync_service plans activation instead of queueing when header-followed blocks are already on disk") {
        struct uint256 h0 = {0}, h1 = {0}, h2 = {0}, h3 = {0};
        struct block_index genesis, tip, next, leaf;
        struct sync_header_processing_plan plan;
        struct uint256 hashes[4];
        int32_t heights[4];
        struct sync_chain_activation activation;

        memset(&genesis, 0, sizeof(genesis));
        memset(&tip, 0, sizeof(tip));
        memset(&next, 0, sizeof(next));
        memset(&leaf, 0, sizeof(leaf));
        memset(&plan, 0, sizeof(plan));
        memset(&activation, 0, sizeof(activation));
        memset(hashes, 0, sizeof(hashes));
        memset(heights, 0, sizeof(heights));
        block_index_init(&genesis);
        block_index_init(&tip);
        block_index_init(&next);
        block_index_init(&leaf);

        h0.data[0] = 43; h1.data[0] = 44; h2.data[0] = 45; h3.data[0] = 46;
        genesis.phashBlock = &h0; genesis.nHeight = 0;
        tip.phashBlock = &h1; tip.nHeight = 1; tip.pprev = &genesis;
        next.phashBlock = &h2; next.nHeight = 2; next.pprev = &tip;
        leaf.phashBlock = &h3; leaf.nHeight = 3; leaf.pprev = &next;
        next.nStatus = BLOCK_HAVE_DATA;
        leaf.nStatus = BLOCK_HAVE_DATA;

        syncsvc_plan_header_processing(&plan, 2, 2, &leaf,
                                       SYNC_HEADERS_DOWNLOAD,
                                       &leaf, &tip, 1,
                                       hashes, heights, 4);
        ASSERT(plan.batch.should_emit_received);
        ASSERT(!plan.batch.should_request_more_headers);
        ASSERT(plan.download.has_candidate);
        ASSERT(plan.download.should_begin_blocks_download);
        ASSERT(plan.download.needed_blocks.chains_from_tip);
        ASSERT(plan.download.needed_blocks.should_activate_chain);
        ASSERT(plan.download.needed_blocks.count == 0);
        ASSERT(plan.should_set_sync_state);
        ASSERT(plan.next_sync_state == SYNC_BLOCKS_DOWNLOAD);
        ASSERT(!plan.should_queue_needed_blocks);
        ASSERT(plan.queue_count == 0);
        ASSERT(plan.should_activate_chain);
        syncsvc_build_header_processing_activation(&activation, &plan);
        ASSERT(activation.should_activate);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_restarts_low_header_batches_from_tip(void)
{
    int failures = 0;

    TEST("sync_service treats below-tip header batches from far-ahead peers as non-progress") {
        struct block_index low;

        memset(&low, 0, sizeof(low));
        block_index_init(&low);
        low.nHeight = 2757;

        ASSERT(syncsvc_should_restart_headers_from_tip(
            160, &low, 3087298, 3107754, false));
        ASSERT(!syncsvc_should_restart_headers_from_tip(
            160, &low, 3087298, 3087300, false));
        ASSERT(!syncsvc_should_restart_headers_from_tip(
            0, &low, 3087298, 3107754, false));
        ASSERT(!syncsvc_should_restart_headers_from_tip(
            160, &low, INT_MAX - 50, INT_MAX, false));
        ASSERT(syncsvc_should_restart_headers_from_tip(
            160, &low, INT_MAX - 200, INT_MAX, false));
        PASS();
    } _test_next:;

    return failures;
}

/* ── Header band backfill fixtures ──────────────────────────────────
 * Segments MUST root at get_sha3_utxo_checkpoint()->height + 1 (or the
 * compiled REDUCER_FRONTIER_TRUSTED_ANCHOR fallback): the trust-rooted
 * walker treats lower-height roots as trusted, so low fixtures would
 * false-pass. blocker_reset_for_testing() wraps each case (the blocker
 * registry is process-global). */

static int32_t band_anchor_height(void)
{
    const struct sha3_utxo_checkpoint *cp = get_sha3_utxo_checkpoint();
    return cp ? cp->height : REDUCER_FRONTIER_TRUSTED_ANCHOR;
}

static void band_make_block(struct block_index *bi, int32_t height,
                            struct block_index *prev, uint64_t work,
                            uint8_t tag)
{
    block_index_init(bi);
    bi->hashBlock.data[0] = tag;
    bi->hashBlock.data[1] = (uint8_t)(height & 0xff);
    bi->hashBlock.data[2] = (uint8_t)((height >> 8) & 0xff);
    bi->phashBlock = &bi->hashBlock;
    bi->nHeight = height;
    bi->pprev = prev;
    arith_uint256_set_u64(&bi->nChainWork, work);
}

static int test_sync_service_band_continue_is_progress_not_restart(void)
{
    int failures = 0;

    TEST("sync_service treats frontier-extending band batches as progress") {
        struct active_chain chain;
        struct block_index f0, f1, f2, low_fork;
        struct block_index is[6];
        const int32_t anchor = band_anchor_height();

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();
        active_chain_init(&chain);

        /* Trust-rooted frontier segment rooted at anchor+1. */
        band_make_block(&f0, anchor + 1, NULL, 1, 0x10);
        band_make_block(&f1, anchor + 2, &f0, 2, 0x11);
        band_make_block(&f2, anchor + 3, &f1, 3, 0x12);
        ASSERT(active_chain_move_window_tip(&chain, &f2));

        /* Detached island above the band: contiguous internally, root
         * pprev-less at anchor+100, chainwork understated at 0. */
        for (int k = 0; k < 6; k++)
            band_make_block(&is[k], anchor + 100 + k,
                            k ? &is[k - 1] : NULL, 0, (uint8_t)(0x20 + k));
        ASSERT(active_chain_install_tip_slot(&chain, &is[5]));

        /* A low batch that extends the frontier is PROGRESS — and the
         * derivation records the band fact loudly. */
        ASSERT(syncsvc_header_band_continue(&chain, &f2));
        ASSERT(blocker_exists(HEADER_BAND_BLOCKER_ID));

        /* An island-side header is not band fill. */
        ASSERT(!syncsvc_header_band_continue(&chain, &is[1]));

        /* A detached low fork buys no restart-suppression. */
        band_make_block(&low_fork, anchor + 50, NULL, 0, 0x30);
        ASSERT(!syncsvc_header_band_continue(&chain, &low_fork));

        /* Band fill vetoes restart-from-tip; the existing truth table
         * holds when no band fill is in progress. */
        ASSERT(!syncsvc_should_restart_headers_from_tip(
            160, &f2, anchor + 105, anchor + 305, true));
        ASSERT(syncsvc_should_restart_headers_from_tip(
            160, &f2, anchor + 105, anchor + 305, false));

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();  /* cursor points at stack */
        active_chain_free(&chain);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_band_backfill_anchor_selects_frontier(void)
{
    int failures = 0;

    TEST("sync_service anchors band backfill at the contiguous frontier") {
        struct active_chain chain, rooted;
        struct block_index f0, f1, f2;
        struct block_index is[6];
        struct blocker_record br;
        const int32_t anchor = band_anchor_height();

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();
        active_chain_init(&chain);
        active_chain_init(&rooted);

        band_make_block(&f0, anchor + 1, NULL, 1, 0x10);
        band_make_block(&f1, anchor + 2, &f0, 2, 0x11);
        band_make_block(&f2, anchor + 3, &f1, 3, 0x12);
        ASSERT(active_chain_move_window_tip(&chain, &f2));
        for (int k = 0; k < 6; k++)
            band_make_block(&is[k], anchor + 100 + k,
                            k ? &is[k - 1] : NULL, 0, (uint8_t)(0x20 + k));
        ASSERT(active_chain_install_tip_slot(&chain, &is[5]));

        /* No band fact recorded → NULL (the O(1) healthy-node path). */
        ASSERT(syncsvc_header_band_backfill_anchor(&chain) == NULL);

        ASSERT(blocker_init(&br, HEADER_BAND_BLOCKER_ID, "unit",
                            BLOCKER_DEPENDENCY, "unit fixture"));
        ASSERT(blocker_set(&br) >= 0);

        /* Band fact + detached tip → the highest populated slot below
         * the island root (band slots are NULL by construction). */
        ASSERT(syncsvc_header_band_backfill_anchor(&chain) == &f2);

        /* Fully trust-rooted chain → NULL even with the fact recorded
         * (closure is after_batch's job, not the anchor selector's). */
        ASSERT(active_chain_move_window_tip(&rooted, &f2));
        ASSERT(syncsvc_header_band_backfill_anchor(&rooted) == NULL);

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();
        active_chain_free(&chain);
        active_chain_free(&rooted);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_header_band_dumpstate(void)
{
    int failures = 0;

    TEST("sync_service exposes header band backfill via dumpstate") {
        struct main_state ms;
        struct block_index f0, f1, f2;
        struct block_index is[6];
        struct blocker_record br;
        const int32_t anchor = band_anchor_height();

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();
        main_state_init(&ms);

        band_make_block(&f0, anchor + 1, NULL, 1, 0x10);
        band_make_block(&f1, anchor + 2, &f0, 2, 0x11);
        band_make_block(&f2, anchor + 3, &f1, 3, 0x12);
        ASSERT(active_chain_move_window_tip(&ms.chain_active, &f2));
        for (int k = 0; k < 6; k++)
            band_make_block(&is[k], anchor + 100 + k,
                            k ? &is[k - 1] : NULL, 0,
                            (uint8_t)(0x20 + k));
        ASSERT(active_chain_install_tip_slot(&ms.chain_active, &is[5]));
        ASSERT(blocker_init(&br, HEADER_BAND_BLOCKER_ID, "unit",
                            BLOCKER_DEPENDENCY, "unit fixture"));
        ASSERT(blocker_set(&br) >= 0);

        diagnostics_controller_set_state(&ms, "");
        struct json_value params;
        json_init(&params);
        json_set_array(&params);
        struct json_value sub;
        json_init(&sub);
        json_set_str(&sub, "header_band");
        ASSERT(json_push_back(&params, &sub));
        json_free(&sub);

        struct json_value result;
        json_init(&result);
        ASSERT(diag_rpc_dumpstate(&params, false, &result));
        const struct json_value *state = json_get(&result, "state");
        ASSERT(state != NULL && state->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(state, "state")), "backfilling");
        ASSERT(json_get_bool(json_get(state, "blocker_recorded")));
        ASSERT(json_get_bool(json_get(state, "band_open")));
        ASSERT(json_get_int(json_get(state, "active_tip_height")) ==
               anchor + 105);
        ASSERT(json_get_int(json_get(state, "island_root_height")) ==
               anchor + 100);
        ASSERT(json_get_int(json_get(state, "backfill_anchor_height")) ==
               anchor + 3);
        ASSERT(json_get_int(json_get(state, "remaining_headers")) == 97);

        json_free(&result);
        json_free(&params);
        diagnostics_controller_set_state(NULL, "");
        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();
        main_state_free(&ms);
        PASS();
    } _test_next:;

    return failures;
}

/* Defect #7 regression: a band walk that accepts
 * batches into the BLOCK INDEX without populating active-chain slots
 * pins the slot-derived kick anchor one batch back, and the
 * peer re-served the same already-known range (3,141,534..3,141,693,
 * accepted=160 newly_added=0) forever — nothing in that path populates
 * slots, so the anchor never advanced: livelock. The anchor must follow
 * the INDEX trust-rooted frontier, and an all-known batch must still
 * advance it. */
static int test_sync_service_band_anchor_follows_index_frontier(void)
{
    int failures = 0;

    TEST("band anchor follows the index frontier past stale slots (defect #7)") {
        struct active_chain chain;
        struct block_index f[8];
        struct block_index is[4];
        struct blocker_record br;
        const int32_t anchor = band_anchor_height();

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();
        active_chain_init(&chain);

        /* Trust-rooted index segment anchor+1..anchor+8; only the first
         * THREE are slotted (the boot-restored extent) — f[3..7] are
         * index-only, exactly the live shape: header acceptance inserts
         * into the index, never into chain[] slots. */
        for (int k = 0; k < 8; k++)
            band_make_block(&f[k], anchor + 1 + k, k ? &f[k - 1] : NULL,
                            (uint64_t)(k + 1), (uint8_t)(0x50 + k));
        ASSERT(active_chain_move_window_tip(&chain, &f[2]));

        /* Detached island above the band (pprev-less root). */
        for (int k = 0; k < 4; k++)
            band_make_block(&is[k], anchor + 100 + k,
                            k ? &is[k - 1] : NULL, 0, (uint8_t)(0x60 + k));
        ASSERT(active_chain_install_tip_slot(&chain, &is[3]));

        ASSERT(blocker_init(&br, HEADER_BAND_BLOCKER_ID, "unit",
                            BLOCKER_DEPENDENCY, "unit fixture"));
        ASSERT(blocker_set(&br) >= 0);

        /* Before any batch: the slot frontier (f[2]) is the only
         * authority — the boot anchor. */
        ASSERT(syncsvc_header_band_backfill_anchor(&chain) == &f[2]);

        /* The livelock batch: every header already known (newly_added==0),
         * tail f[7] trust-rooted below the island. It is still PROGRESS
         * and the anchor must advance to the INDEX frontier — re-deriving
         * the stale slot anchor makes the peer re-serve f[3]..f[7]
         * forever. */
        ASSERT(syncsvc_header_band_continue(&chain, &f[7]));
        ASSERT(syncsvc_header_band_backfill_anchor(&chain) == &f[7]);

        /* Monotone: a re-served LOWER batch (a late response to an old
         * request) must not drag the anchor back below the frontier. */
        ASSERT(syncsvc_header_band_continue(&chain, &f[5]));
        ASSERT(syncsvc_header_band_backfill_anchor(&chain) == &f[7]);

        /* The cursor is a hint, never an authority: tear f[7] off the
         * trust root (repair ladders can rewrite ancestry) and the
         * selector must drop it and fall back to the slot frontier
         * rather than serve a detached anchor. */
        f[3].pprev = NULL;
        ASSERT(syncsvc_header_band_backfill_anchor(&chain) == &f[2]);
        f[3].pprev = &f[2];    /* relink; cursor re-establishes below */
        ASSERT(syncsvc_header_band_continue(&chain, &f[4]));
        ASSERT(syncsvc_header_band_backfill_anchor(&chain) == &f[4]);

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();  /* cursor points at stack */
        active_chain_free(&chain);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_band_closed_after_relink(void)
{
    int failures = 0;

    TEST("sync_service closes the band once the island root relinks") {
        struct main_state ms;
        struct block_index f0, f1, f2, b3, i0, i1;
        struct blocker_record br;
        const int32_t anchor = band_anchor_height();

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();
        main_state_init(&ms);

        band_make_block(&f0, anchor + 1, NULL, 1, 0x40);
        band_make_block(&f1, anchor + 2, &f0, 2, 0x41);
        band_make_block(&f2, anchor + 3, &f1, 3, 0x42);
        /* The band block the peer back-filled. */
        band_make_block(&b3, anchor + 4, &f2, 4, 0x43);
        /* Island: root pprev-less, chainwork understated at 0. */
        band_make_block(&i0, anchor + 5, NULL, 0, 0x44);
        band_make_block(&i1, anchor + 6, &i0, 0, 0x45);

        ASSERT(active_chain_move_window_tip(&ms.chain_active, &b3));
        ASSERT(active_chain_install_tip_slot(&ms.chain_active, &i1));

        ASSERT(blocker_init(&br, HEADER_BAND_BLOCKER_ID, "unit",
                            BLOCKER_DEPENDENCY, "unit fixture"));
        ASSERT(blocker_set(&br) >= 0);

        /* Island root still pprev-less → band open → NO clear. */
        syncsvc_header_band_after_batch(&ms, &b3);
        ASSERT(blocker_exists(HEADER_BAND_BLOCKER_ID));

        /* The peer re-served the island root: hash-bound relink (heights
         * contiguous) — exactly what accept_block_header does live. */
        i0.pprev = &b3;
        ASSERT(arith_uint256_is_zero(&i1.nChainWork));
        /* The island root was never slotted (install_tip_slot published
         * the tip only) — the closure slot-fill must heal it. */
        ASSERT(active_chain_at(&ms.chain_active, anchor + 5) == NULL);

        syncsvc_header_band_after_batch(&ms, &i1);

        /* Closed: fact cleared + island chainwork repropagated upward
         * from the trust-rooted segment (strictly greater than the
         * understated 0 it was seeded with). */
        ASSERT(!blocker_exists(HEADER_BAND_BLOCKER_ID));
        ASSERT(!arith_uint256_is_zero(&i1.nChainWork));
        ASSERT(!arith_uint256_is_zero(&i0.nChainWork));

        /* The in-memory slot-fill healed active_chain_at across the
         * island WITHOUT disturbing the slots below it — the closure is
         * non-destructive by construction (no disk rebuild, no pprev
         * mutation, no slot ever set to NULL). */
        ASSERT(active_chain_at(&ms.chain_active, anchor + 5) == &i0);
        ASSERT(active_chain_at(&ms.chain_active, anchor + 6) == &i1);
        ASSERT(active_chain_at(&ms.chain_active, anchor + 4) == &b3);
        ASSERT(active_chain_at(&ms.chain_active, anchor + 3) == &f2);
        ASSERT(active_chain_at(&ms.chain_active, anchor + 1) == &f0);
        ASSERT(i0.pprev == &b3 && b3.pprev == &f2);

        blocker_reset_for_testing();
        syncsvc_header_band_reset_for_testing();  /* cursor points at stack */
        block_map_free(&ms.map_block_index);
        active_chain_free(&ms.chain_active);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_band_producer_derives_from_ancestry(void)
{
    int failures = 0;

    TEST("band producers derive the fact from ancestry, not the log frontier") {
        struct block_index f0, f1, f2, island;
        const int32_t anchor = band_anchor_height();

        blocker_reset_for_testing();

        /* Trust-rooted chain — the clean two-step cold-import shape:
         * imported headers are pprev-contiguous down to the trust root.
         * The retired log-frontier derivation false-recorded a band here
         * on a fresh progress db (an empty validate_headers log collapses
         * the frontier to the compiled SHA3 anchor — it does NOT abstain)
         * and the first accepted batch then fired a false closure. The
         * ancestry derivation must abstain. */
        band_make_block(&f0, anchor + 1, NULL, 1, 0x50);
        band_make_block(&f1, anchor + 2, &f0, 2, 0x51);
        band_make_block(&f2, anchor + 3, &f1, 3, 0x52);
        utxo_recovery_note_band_unrooted_tip(&f2, "unit_contiguous");
        ASSERT(!blocker_exists(HEADER_BAND_BLOCKER_ID));

        /* A pprev-less anchor installed above the trust root IS the
         * island root — the fact must be recorded. */
        band_make_block(&island, anchor + 100, NULL, 0, 0x53);
        utxo_recovery_note_band_unrooted_tip(&island, "unit_island");
        ASSERT(blocker_exists(HEADER_BAND_BLOCKER_ID));

        blocker_reset_for_testing();
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_builds_getheaders_locator_from_chain(void)
{
    int failures = 0;

    TEST("sync_service builds getheaders locator with genesis fallback and suffix") {
        struct active_chain chain;
        struct uint256 hg = {0}, h1 = {0}, h2 = {0};
        struct block_index genesis, b1, b2;
        struct block_locator loc;

        memset(&chain, 0, sizeof(chain));
        memset(&genesis, 0, sizeof(genesis));
        memset(&b1, 0, sizeof(b1));
        memset(&b2, 0, sizeof(b2));
        block_index_init(&genesis);
        block_index_init(&b1);
        block_index_init(&b2);
        active_chain_init(&chain);

        hg.data[0] = 50; h1.data[0] = 51; h2.data[0] = 52;
        genesis.phashBlock = &hg; genesis.nHeight = 0;
        b1.phashBlock = &h1; b1.nHeight = 1; b1.pprev = &genesis;
        b2.phashBlock = &h2; b2.nHeight = 2; b2.pprev = &b1;
        ASSERT(active_chain_move_window_tip(&chain, &b2));

        ASSERT(syncsvc_build_getheaders_locator(&loc, &chain, NULL, NULL, &hg).ok);
        ASSERT(loc.num_hashes >= 2);
        ASSERT(uint256_eq(&loc.vhave[0], &h2));
        ASSERT(uint256_eq(&loc.vhave[1], &h1));
        ASSERT(uint256_eq(&loc.vhave[loc.num_hashes - 1], &hg));
        block_locator_free(&loc);

        active_chain_free(&chain);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_builds_getheaders_locator_empty_chain(void)
{
    int failures = 0;

    TEST("sync_service builds genesis-only locator when chain is empty") {
        struct active_chain chain;
        struct uint256 hg = {0};
        struct block_locator loc;

        memset(&chain, 0, sizeof(chain));
        active_chain_init(&chain);
        hg.data[0] = 60;

        ASSERT(syncsvc_build_getheaders_locator(&loc, &chain, NULL, NULL, &hg).ok);
        ASSERT(loc.num_hashes == 1);
        ASSERT(uint256_eq(&loc.vhave[0], &hg));
        block_locator_free(&loc);
        active_chain_free(&chain);
        PASS();
    } _test_next:;

    return failures;
}

/* THE LINCHPIN regression: a full-index boot leaves the active_chain window
 * empty (active_chain_tip()==NULL) even though the header frontier is known.
 * The locator must anchor at that frontier (best_header_fallback), NEVER
 * collapse to a genesis-only locator that pins header sync near genesis. */
static int test_sync_service_locator_uses_best_header_when_window_empty(void)
{
    int failures = 0;

    TEST("sync_service anchors locator at best_header when active window empty") {
        struct active_chain chain;
        struct uint256 hg = {0}, h1 = {0}, h2 = {0};
        struct block_index genesis, b1, b2;
        struct block_locator loc;

        memset(&chain, 0, sizeof(chain));
        memset(&genesis, 0, sizeof(genesis));
        memset(&b1, 0, sizeof(b1));
        memset(&b2, 0, sizeof(b2));
        block_index_init(&genesis);
        block_index_init(&b1);
        block_index_init(&b2);
        active_chain_init(&chain);

        hg.data[0] = 70; h1.data[0] = 71; h2.data[0] = 72;
        genesis.phashBlock = &hg; genesis.nHeight = 0;
        b1.phashBlock = &h1; b1.nHeight = 1; b1.pprev = &genesis;
        b2.phashBlock = &h2; b2.nHeight = 2; b2.pprev = &b1;

        /* Deliberately DO NOT seat the active_chain window — active_chain_tip()
         * is NULL, exactly the full-index-boot state. b2 is the header
         * frontier (max height) supplied as the fallback anchor. */
        ASSERT(active_chain_tip(&chain) == NULL);
        ASSERT(syncsvc_build_getheaders_locator(&loc, &chain, NULL, &b2, &hg).ok);
        /* Anchored at the frontier, not a bare genesis-only locator. */
        ASSERT(loc.num_hashes >= 2);
        ASSERT(uint256_eq(&loc.vhave[0], &h2));
        ASSERT(!uint256_eq(&loc.vhave[0], &hg));
        ASSERT(uint256_eq(&loc.vhave[loc.num_hashes - 1], &hg));
        block_locator_free(&loc);

        active_chain_free(&chain);
        PASS();
    } _test_next:;

    return failures;
}

/* ---- locator by height: byte identity with the hop walk, residency ------- */

/* Reference copy of the hop-by-hop locator builder this module used before
 * the by-height rewrite. It executed every one of the `step` pprev links per
 * entry, so one locator from the tip walked the whole chain — on the
 * canonical node that refaulted the entire cold block-index arena within
 * seconds of every 300 s re-age. Kept here so the by-height builder can be
 * held to byte-identical output. Allocation labels are omitted; the public
 * builder supplies them in production. */
static bool ref_locator_grow(struct block_locator *loc, size_t *alloc)
{
    if (*alloc >= MAX_LOCATOR_HASHES)
        return false;
    size_t next_alloc = *alloc * 2;
    if (next_alloc > MAX_LOCATOR_HASHES)
        next_alloc = MAX_LOCATOR_HASHES;
    struct uint256 *nv =
        realloc(loc->vhave, next_alloc * sizeof(struct uint256));
    if (!nv)
        return false;
    loc->vhave = nv;
    *alloc = next_alloc;
    return true;
}

/* The hop itself: `step` pprev links, one entry at a time. */
static const struct block_index *ref_locator_hop(const struct block_index *walk,
                                                 int step)
{
    for (int i = 0; i < step && walk; i++)
        walk = walk->pprev;
    return walk;
}

static void ref_build_locator_by_hops(struct block_locator *loc,
                                      const struct block_index *tip)
{
    const struct block_index *walk = tip;
    size_t alloc = 0;
    size_t idx = 0;
    int step = 1;
    int counter = 0;

    if (!loc || !tip || !tip->phashBlock)
        return;

    alloc = 32;
    loc->vhave = malloc(alloc * sizeof(struct uint256));
    if (!loc->vhave)
        return;

    while (walk && walk->phashBlock && idx < MAX_LOCATOR_HASHES) {
        if (idx == alloc && !ref_locator_grow(loc, &alloc))
            break;
        loc->vhave[idx++] = *walk->phashBlock;

        const struct block_index *prev = walk;
        walk = ref_locator_hop(walk, step);
        if (walk == prev)
            break;

        if (++counter > 12 && step < 1048576)
            step *= 2;
    }

    loc->num_hashes = idx;
}

/* A synthetic chain of `n` light entries. On Linux with `shared` the entries
 * live in a MAP_SHARED memfd mapping so MADV_DONTNEED sheds them from the
 * page tables without losing a byte — the residency probe needs exactly
 * that; the identity sweep and other platforms use the heap. Entry i carries
 * nHeight i, pprev = entry i-1, phashBlock = its own hashBlock (as the flat
 * loader wires it) holding the height LE32, and skip links from
 * block_index_build_skip, so block_index_get_ancestor descends in O(log n)
 * exactly as it does on the canonical arena. */
struct locator_synth_chain {
    struct block_index *entries;
    size_t n;
    size_t bytes;
    int fd;
};

static bool locator_synth_map(struct locator_synth_chain *sc, bool shared)
{
#if defined(__linux__)
    if (shared) {
        sc->fd = memfd_create("locator-synth-chain", MFD_CLOEXEC);
        if (sc->fd < 0)
            return false;
        if (ftruncate(sc->fd, (off_t)sc->bytes) != 0) {
            close(sc->fd);
            sc->fd = -1;
            return false;
        }
        sc->entries = mmap(NULL, sc->bytes, PROT_READ | PROT_WRITE,
                           MAP_SHARED, sc->fd, 0);
        if (sc->entries == MAP_FAILED) {
            sc->entries = NULL;
            close(sc->fd);
            sc->fd = -1;
            return false;
        }
        return true;
    }
#else
    (void)shared;
#endif
    sc->entries = calloc(sc->n, sizeof(*sc->entries));
    return sc->entries != NULL;
}

static bool locator_synth_build(struct locator_synth_chain *sc, size_t n,
                                bool shared)
{
    memset(sc, 0, sizeof(*sc));
    sc->n = n;
    sc->bytes = n * sizeof(*sc->entries);
    sc->fd = -1;
    if (!locator_synth_map(sc, shared))
        return false;
    for (size_t i = 0; i < n; i++) {
        struct block_index *bi = &sc->entries[i];
        bi->nHeight = (int)i;
        bi->pprev = i ? &sc->entries[i - 1] : NULL;
        bi->phashBlock = &bi->hashBlock;
        for (int b = 0; b < 4; b++)
            bi->hashBlock.data[b] = (uint8_t)((i >> (8 * b)) & 0xff);
    }
    /* The loader's forward pass: skip links in height order. */
    for (size_t i = 0; i < n; i++)
        block_index_build_skip(&sc->entries[i]);
    return true;
}

static void locator_synth_free(struct locator_synth_chain *sc)
{
#if defined(__linux__)
    if (sc->fd >= 0) {
        munmap(sc->entries, sc->bytes);
        close(sc->fd);
        sc->fd = -1;
        sc->entries = NULL;
        return;
    }
#endif
    free(sc->entries);
    sc->entries = NULL;
}

/* Public builder against `from`: the hop walk's hashes in order, then
 * genesis appended when the walk did not already record it (the public
 * builder's suffix), or genesis alone when the walk yielded nothing. */
static bool locator_matches_hop_walk(const struct locator_synth_chain *sc,
                                     size_t from_height, size_t *out_len)
{
    const struct block_index *from = &sc->entries[from_height];
    struct uint256 genesis = sc->entries[0].hashBlock;
    struct block_locator got, ref;
    block_locator_init(&got);
    block_locator_init(&ref);
    ref_build_locator_by_hops(&ref, from);
    struct zcl_result r =
        syncsvc_build_getheaders_locator(&got, NULL, from, NULL, &genesis);

    bool has_genesis = false;
    for (size_t i = 0; i < ref.num_hashes; i++)
        has_genesis = has_genesis || uint256_eq(&ref.vhave[i], &genesis);
    size_t expect = ref.num_hashes + (has_genesis ? 0 : 1);
    if (out_len)
        *out_len = expect;
    bool ok = r.ok && got.num_hashes == expect;
    for (size_t i = 0; ok && i < ref.num_hashes; i++)
        ok = uint256_eq(&got.vhave[i], &ref.vhave[i]);
    if (ok && !has_genesis)
        ok = uint256_eq(&got.vhave[expect - 1], &genesis);
    block_locator_free(&got);
    block_locator_free(&ref);
    return ok;
}

/* One start height: hold the public builder to the reference and track the
 * longest locator seen. */
static bool locator_sweep_one(const struct locator_synth_chain *sc, size_t h,
                              size_t *checked, size_t *longest)
{
    size_t len = 0;
    bool ok = locator_matches_hop_walk(sc, h, &len);
    if (len > *longest)
        *longest = len;
    (*checked)++;
    return ok;
}

/* Every `stride`-th start height in [first, last). */
static bool locator_sweep_range(const struct locator_synth_chain *sc,
                                size_t first, size_t last, size_t stride,
                                size_t *checked, size_t *longest)
{
    bool ok = true;
    for (size_t h = first; h < last && ok; h += stride)
        ok = locator_sweep_one(sc, h, checked, longest);
    return ok;
}

static bool locator_sweep(const struct locator_synth_chain *sc, size_t *checked,
                          size_t *longest)
{
    /* Every start height 0..400: all the dense-step endings. */
    if (!locator_sweep_range(sc, 0, 401, 1, checked, longest))
        return false;
    /* Every doubling's two edges: a walk from 11 + 2^j lands a step on
     * exactly height 0 (genesis recorded by the walk), from 10 + 2^j the same
     * step overshoots to NULL and records nothing (j >= 2) — two heights
     * either side of both. */
    for (int j = 0; j < 16; j++) {
        for (int d = -2; d <= 2; d++) {
            for (int edge = 10; edge <= 11; edge++) {
                int h = edge + (1 << j) + d;
                if (h < 0 || (size_t)h >= sc->n)
                    continue;
                if (!locator_sweep_one(sc, (size_t)h, checked, longest))
                    return false;
            }
        }
    }
    /* The top 64 heights (the synced-node shape: from the tip) and a stride
     * sample across the chain. */
    if (!locator_sweep_range(sc, sc->n - 64, sc->n, 1, checked, longest))
        return false;
    return locator_sweep_range(sc, 0, sc->n, 4093, checked, longest);
}

/* No `from`, and a `from` without a hash: the public builder's genesis-only
 * path, unchanged by the rewrite. */
static bool locator_headless_cases(const struct locator_synth_chain *sc)
{
    struct uint256 genesis = sc->entries[0].hashBlock;
    struct block_index headless = sc->entries[7];
    headless.phashBlock = NULL;
    struct block_locator got;
    bool ok = true;
    for (int i = 0; i < 2 && ok; i++) {
        block_locator_init(&got);
        struct zcl_result r = syncsvc_build_getheaders_locator(
            &got, NULL, i ? &headless : NULL, NULL, &genesis);
        ok = r.ok && got.num_hashes == 1 &&
             uint256_eq(&got.vhave[0], &genesis);
        block_locator_free(&got);
    }
    return ok;
}

static int test_sync_service_locator_by_height_matches_hop_walk(void)
{
    int failures = 0;

    TEST("sync_service locator by height is byte-identical to the hop walk") {
        /* 2^17 entries: the schedule reaches a 2^16 step, so the sweep
         * covers every doubling and both genesis endings. */
        enum { N = 1 << 17 };
        struct locator_synth_chain sc;
        size_t checked = 0, longest = 0;
        bool ok = locator_synth_build(&sc, (size_t)N, false);
        ok = ok && locator_sweep(&sc, &checked, &longest);
        ok = ok && locator_headless_cases(&sc);
        if (sc.entries)
            locator_synth_free(&sc);
        printf("[test] locator by height: %zu start heights checked, longest "
               "%zu hashes\n", checked, longest);
        ASSERT(ok && checked >= 600);
        PASS();
    } _test_next:;

    return failures;
}

#if defined(__linux__)
/* Present pages over [addr, addr+len) from /proc/self/pagemap (bit 63,
 * readable unprivileged): the residency measure MADV_DONTNEED moves on a
 * MAP_SHARED mapping — mincore consults the PAGE CACHE, which keeps every
 * page resident (test_block_index_loader.c records that trap). (size_t)-1
 * on any failure so a broken probe fails the case loudly. */
static size_t locator_present_pages(const void *addr, size_t len)
{
    long page = sysconf(_SC_PAGESIZE);
    size_t page_size = page > 0 ? (size_t)page : 4096;
    uintptr_t base = (uintptr_t)addr & ~(uintptr_t)(page_size - 1);
    size_t npages = (len + page_size - 1) / page_size;
    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0)
        return (size_t)-1;
    uint64_t *entries = malloc(npages * sizeof(*entries));
    if (!entries) {
        close(fd);
        return (size_t)-1;
    }
    off_t off = (off_t)(base / page_size) * (off_t)sizeof(*entries);
    size_t present = (size_t)-1;
    if (pread(fd, entries, npages * sizeof(*entries), off) ==
        (ssize_t)(npages * sizeof(*entries))) {
        present = 0;
        for (size_t i = 0; i < npages; i++)
            present += (entries[i] >> 63) != 0;
    }
    free(entries);
    close(fd);
    return present;
}
#endif

static int test_sync_service_locator_by_height_leaves_the_cold_chain_cold(void)
{
    int failures = 0;

    TEST("sync_service locator by height leaves the shed chain shed") {
#if defined(__linux__)
        /* The canonical node's shape: a 2^17-entry chain shed from the page
         * tables (as each 300 s re-age sheds the cold arena), then ONE
         * locator from the tip. The hop walk read every page; the by-height
         * descent lands on ~55 entries — a few percent even after 64 KiB
         * fault-around. */
        enum { N = 1 << 17 };
        struct locator_synth_chain sc;
        size_t page_size = 4096, expect_len = 0;
        long page = sysconf(_SC_PAGESIZE);
        if (page > 0)
            page_size = (size_t)page;
        bool ok = locator_synth_build(&sc, (size_t)N, true);
        size_t pages = (sc.bytes + page_size - 1) / page_size;
        /* The expected locator, pinned against the reference while the chain
         * is still mapped warm (the reference reads every page). */
        ok = ok && locator_matches_hop_walk(&sc, sc.n - 1, &expect_len);
        /* Shed, and prove the probe sees the shed mapping. */
        ok = ok && madvise(sc.entries, sc.bytes, MADV_DONTNEED) == 0;
        size_t cold = ok ? locator_present_pages(sc.entries, sc.bytes)
                         : (size_t)-1;

        struct block_locator loc;
        block_locator_init(&loc);
        struct uint256 genesis = sc.entries[0].hashBlock;
        struct zcl_result r = syncsvc_build_getheaders_locator(
            &loc, NULL, &sc.entries[N - 1], NULL, &genesis);
        size_t got_len = loc.num_hashes;
        size_t touched =
            r.ok ? locator_present_pages(sc.entries, sc.bytes) : (size_t)-1;
        block_locator_free(&loc);
        if (sc.entries)
            locator_synth_free(&sc);

        printf("[test] locator residency: %zu of %zu pages present after one "
               "locator from height %d (%zu cold), %zu hashes\n",
               touched, pages, N - 1, cold, got_len);
        ASSERT(ok);
        ASSERT(cold == 0);
        ASSERT(r.ok && got_len == expect_len);
        /* RED on the hop walk: touched == pages (every page read). */
        ASSERT(touched * 4 < pages);
#else
        printf("skipped: the pagemap probe is Linux-only\n");
#endif
        PASS();
    }
#if defined(__linux__)
_test_next:;
#endif

    return failures;
}

static int test_sync_service_header_log_policy(void)
{
    int failures = 0;

    TEST("sync_service chooses header request log mode from sync state") {
        struct p2p_node node;
        struct uint256 h = {0};
        struct block_index tip;

        memset(&node, 0, sizeof(node));
        memset(&tip, 0, sizeof(tip));
        h.data[0] = 7;
        tip.phashBlock = &h;
        tip.nHeight = 50;

        ASSERT(syncsvc_header_log_mode(&node, &tip, false) ==
               SYNC_HEADER_LOG_TIP);
        ASSERT(syncsvc_header_log_mode(&node, &tip, true) ==
               SYNC_HEADER_LOG_IBD);
        ASSERT(syncsvc_header_log_mode(&node, &tip, true) ==
               SYNC_HEADER_LOG_NONE);
        ASSERT(syncsvc_header_log_mode(&node, NULL, false) ==
               SYNC_HEADER_LOG_NONE);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_progress_snapshot(void)
{
    int failures = 0;

    TEST("sync_service progress snapshot reflects download manager") {
        struct download_manager dm;
        struct sync_progress_snapshot snapshot;
        struct uint256 h;
        memset(&h, 0, sizeof(h));
        h.data[0] = 1;

        dl_init(&dm);
        ASSERT(dl_mark_requested(&dm, &h, 42, 1));
        dl_add_bytes_received(&dm, 8 * 1024 * 1024);

        syncsvc_collect_progress(&snapshot, &dm, SYNC_BLOCKS_DOWNLOAD,
                                 100, 120, 0, 1000);
        ASSERT(snapshot.should_log_progress);
        ASSERT(snapshot.requested == 1);
        ASSERT(snapshot.in_flight == 1);
        ASSERT(snapshot.chain_height == 100);
        ASSERT(snapshot.header_height == 120);
        ASSERT(snapshot.mbps_avg >= 0.0);

        dl_free(&dm);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_tip_stale_threshold(void)
{
    int failures = 0;

    TEST("sync_service marks tip stale only after threshold") {
        struct sync_progress_snapshot snapshot;

        syncsvc_collect_progress(&snapshot, NULL, SYNC_AT_TIP,
                                 200, 200, 100, 650);
        ASSERT(!snapshot.tip_stale);
        ASSERT(snapshot.tip_stale_seconds == 550);
        ASSERT(!snapshot.should_log_progress);

        syncsvc_collect_progress(&snapshot, NULL, SYNC_AT_TIP,
                                 200, 200, 100, 701);
        ASSERT(snapshot.tip_stale);
        ASSERT(snapshot.tip_stale_seconds == 601);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_tip_stale_warning_throttle(void)
{
    int failures = 0;

    TEST("sync_service throttles repeated stale-tip warnings") {
        struct sync_progress_snapshot snapshot;
        struct p2p_node node;

        memset(&snapshot, 0, sizeof(snapshot));
        memset(&node, 0, sizeof(node));
        snapshot.tip_stale = true;

        ASSERT(syncsvc_should_warn_tip_stale(&snapshot, &node, 1000));
        ASSERT(!syncsvc_should_warn_tip_stale(&snapshot, &node, 1200));
        ASSERT(syncsvc_should_warn_tip_stale(&snapshot, &node, 1301));

        node.inbound = true;
        ASSERT(!syncsvc_should_warn_tip_stale(&snapshot, &node, 1700));

        snapshot.tip_stale = false;
        node.inbound = false;
        ASSERT(!syncsvc_should_warn_tip_stale(&snapshot, &node, 2000));

        snapshot.tip_stale = true;
        ASSERT(!syncsvc_should_warn_tip_stale(&snapshot, &node, INT64_MIN));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_tip_stale_getheaders_action(void)
{
    int failures = 0;

    TEST("sync_service plans tip-stale getheaders action") {
        struct sync_progress_snapshot snapshot;
        struct p2p_node node;
        struct sync_getheaders_action action;

        memset(&snapshot, 0, sizeof(snapshot));
        memset(&node, 0, sizeof(node));
        memset(&action, 0, sizeof(action));
        snapshot.tip_stale = true;

        syncsvc_plan_tip_stale_getheaders(&action, &snapshot, &node, 5000);
        ASSERT(action.should_send);
        ASSERT(action.anchor == SYNC_HEADER_REQUEST_TIP);
        ASSERT(action.should_log);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_header_activation_policy(void)
{
    int failures = 0;

    TEST("sync_service decides chain activation from scan and header-processing results") {
        struct sync_header_processing_plan plan;
        struct sync_chain_activation activation;

        memset(&plan, 0, sizeof(plan));
        memset(&activation, 0, sizeof(activation));
        ASSERT(!syncsvc_should_activate_after_block_file_scan(0));
        ASSERT(syncsvc_should_activate_after_block_file_scan(3));
        syncsvc_build_block_file_scan_activation(&activation, 0);
        ASSERT(!activation.should_activate);
        syncsvc_build_block_file_scan_activation(&activation, 3);
        ASSERT(activation.should_activate);

        ASSERT(!syncsvc_should_activate_after_header_processing(&plan));
        plan.download.needed_blocks.should_activate_chain = true;
        plan.should_activate_chain = true;
        ASSERT(syncsvc_should_activate_after_header_processing(&plan));
        syncsvc_build_header_processing_activation(&activation, &plan);
        ASSERT(activation.should_activate);
        ASSERT(!syncsvc_should_activate_after_header_processing(NULL));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_recovery_getheaders_action(void)
{
    int failures = 0;

    TEST("sync_service plans recovery getheaders action from tip parent when available") {
        struct sync_stall_recovery recovery;
        struct sync_getheaders_action action;
        struct block_index tip, parent;

        memset(&recovery, 0, sizeof(recovery));
        memset(&action, 0, sizeof(action));
        memset(&tip, 0, sizeof(tip));
        memset(&parent, 0, sizeof(parent));

        recovery.should_recover = true;
        recovery.should_request_tip_parent = true;
        tip.pprev = &parent;

        syncsvc_plan_recovery_getheaders(&action, &recovery, &tip);
        ASSERT(action.should_send);
        ASSERT(action.anchor == SYNC_HEADER_REQUEST_TIP_PARENT);
        ASSERT(!action.should_log);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_valid_block_transition(void)
{
    int failures = 0;

    TEST("sync_service transitions to at-tip when blocks and headers catch peer height") {
        struct p2p_node node;
        struct sync_block_acceptance result;

        memset(&node, 0, sizeof(node));
        memset(&result, 0, sizeof(result));
        node.id = 5;
        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 100;

        syncsvc_note_valid_block(&result, &node, SYNC_BLOCKS_DOWNLOAD, 100, 100, 0, 0, BODY_HISTORY_COMPLETE);
        ASSERT(result.reached_peer_tip);
        ASSERT(result.should_emit_tip_updated);
        ASSERT(result.should_set_sync_state);
        ASSERT(result.next_sync_state == SYNC_AT_TIP);
        ASSERT(result.should_set_flush_policy);
        ASSERT(result.should_update_peer_state);
        ASSERT(result.next_peer_state == PEER_ACTIVE);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_valid_block_height_boundaries(void)
{
    int failures = 0;

    TEST("sync_service accepts an INT_MAX tip without signed height overflow") {
        struct p2p_node node = {0};
        struct sync_block_acceptance result;

        node.id = 23;
        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = INT_MAX;
        syncsvc_note_valid_block(&result, &node, SYNC_BLOCKS_DOWNLOAD,
                                 INT_MAX, INT_MAX - 1, 0, INT_MAX,
                                 BODY_HISTORY_COMPLETE);
        ASSERT(result.reached_peer_tip);
        ASSERT(result.should_set_sync_state);
        ASSERT(result.next_sync_state == SYNC_AT_TIP);
        ASSERT(result.should_update_peer_state);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_valid_block_waits_for_headers(void)
{
    int failures = 0;

    TEST("sync_service does not transition to at-tip while headers are still ahead") {
        struct p2p_node node;
        struct sync_block_acceptance result;

        memset(&node, 0, sizeof(node));
        memset(&result, 0, sizeof(result));
        node.id = 6;
        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 100;

        syncsvc_note_valid_block(&result, &node, SYNC_BLOCKS_DOWNLOAD, 100, 125, 0, 0, BODY_HISTORY_COMPLETE);
        ASSERT(result.reached_peer_tip);
        ASSERT(!result.should_set_sync_state);
        ASSERT(!result.should_emit_tip_updated);
        ASSERT(!result.should_update_peer_state);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_header_chain_policy(void)
{
    int failures = 0;

    TEST("sync_service recognizes headers that chain from our tip") {
        struct uint256 h0 = {0}, h1 = {0}, h2 = {0}, hf = {0};
        struct block_index genesis, tip, next, fork;

        memset(&genesis, 0, sizeof(genesis));
        memset(&tip, 0, sizeof(tip));
        memset(&next, 0, sizeof(next));
        memset(&fork, 0, sizeof(fork));
        block_index_init(&genesis);
        block_index_init(&tip);
        block_index_init(&next);
        block_index_init(&fork);

        h0.data[0] = 1; h1.data[0] = 2; h2.data[0] = 3; hf.data[0] = 4;
        genesis.phashBlock = &h0; genesis.nHeight = 0;
        tip.phashBlock = &h1; tip.nHeight = 1; tip.pprev = &genesis;
        next.phashBlock = &h2; next.nHeight = 2; next.pprev = &tip;
        fork.phashBlock = &hf; fork.nHeight = 2; fork.pprev = &genesis;

        ASSERT(syncsvc_should_begin_blocks_download(SYNC_HEADERS_DOWNLOAD,
                                                    &next, 1));
        ASSERT(syncsvc_headers_chain_from_tip(&next, &tip, 1));
        ASSERT(!syncsvc_headers_chain_from_tip(&fork, &tip, 1));
        fork.nHeight = 1;
        ASSERT(!syncsvc_headers_chain_from_tip(&fork, &tip, 1));
        fork.nChainWork.pn[0] = tip.nChainWork.pn[0];
        ASSERT(!syncsvc_headers_chain_from_tip(&fork, &tip, 1));
        fork.nChainWork.pn[0]++;
        ASSERT(syncsvc_headers_chain_from_tip(&fork, &tip, 1));
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_builds_alt_recovery_plan(void)
{
    int failures = 0;

    TEST("sync_service finds same-chain alternate blocks for stall recovery") {
        struct main_state ms;
        struct p2p_node node;
        struct sync_stall_recovery recovery;
        struct uint256 hg = {0}, h1 = {0}, h2 = {0}, h3 = {0}, h4 = {0};
        struct uint256 hf = {0};
        struct block_index g, b1, alt2, alt3, fork2, failed2;

        memset(&node, 0, sizeof(node));
        memset(&g, 0, sizeof(g));
        memset(&b1, 0, sizeof(b1));
        memset(&alt2, 0, sizeof(alt2));
        memset(&alt3, 0, sizeof(alt3));
        memset(&fork2, 0, sizeof(fork2));
        memset(&failed2, 0, sizeof(failed2));
        main_state_init(&ms);
        block_index_init(&g);
        block_index_init(&b1);
        block_index_init(&alt2);
        block_index_init(&alt3);
        block_index_init(&fork2);
        block_index_init(&failed2);

        hg.data[0] = 1; h1.data[0] = 2; h2.data[0] = 3; h3.data[0] = 4; h4.data[0] = 5;
        hf.data[0] = 6;
        g.phashBlock = &hg; g.nHeight = 0;
        b1.phashBlock = &h1; b1.nHeight = 1; b1.pprev = &g;
        alt2.phashBlock = &h2; alt2.nHeight = 2; alt2.pprev = &b1;
        alt3.phashBlock = &h3; alt3.nHeight = 3; alt3.pprev = &alt2;
        fork2.phashBlock = &h4; fork2.nHeight = 2; fork2.pprev = &g;
        failed2.phashBlock = &hf; failed2.nHeight = 2; failed2.pprev = &b1;
        failed2.nStatus = BLOCK_HAVE_DATA | BLOCK_FAILED_VALID;
        test_block_map_insert(&ms.map_block_index, &hg, &g);
        test_block_map_insert(&ms.map_block_index, &h1, &b1);
        test_block_map_insert(&ms.map_block_index, &h2, &alt2);
        test_block_map_insert(&ms.map_block_index, &h3, &alt3);
        test_block_map_insert(&ms.map_block_index, &h4, &fork2);
        test_block_map_insert(&ms.map_block_index, &hf, &failed2);
        ASSERT(active_chain_move_window_tip(&ms.chain_active, &b1));

        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 30;
        ASSERT(syncsvc_build_stall_recovery(&recovery, &ms, &node, 0, 0, 1000));
        ASSERT(recovery.should_recover);
        ASSERT(recovery.next_height == 2);
        ASSERT(recovery.alt_count == 2);
        ASSERT(recovery.should_request_tip_parent);
        ASSERT(!recovery.should_reset_tip_next);
        syncsvc_free_stall_recovery(&recovery);
        main_state_free(&ms);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_recovery_ignores_map_order(void)
{
    int failures = 0;

    TEST("stall recovery preserves earliest descendants and first-gap fallback") {
        enum { ENTRY_COUNT = 300 };
        for (int scenario = 0; scenario < 3; ++scenario) {
            struct main_state ms;
            struct p2p_node node = {0};
            struct sync_stall_recovery recovery;
            struct block_index tip = {0}, fork = {0};
            struct uint256 tip_hash = {{0}}, fork_hash = {{0}};
            struct block_index *entries = zcl_calloc(ENTRY_COUNT, sizeof(*entries), "stall fixture entries");
            struct uint256 *hashes = zcl_calloc(ENTRY_COUNT, sizeof(*hashes), "stall fixture hashes");
            ASSERT(entries != NULL);
            ASSERT(hashes != NULL);
            main_state_init(&ms);
            block_index_init(&tip);
            block_index_init(&fork);
            tip_hash.data[31] = 250;
            fork_hash.data[31] = 251;
            tip.phashBlock = &tip_hash;
            fork.phashBlock = &fork_hash;
            tip.nHeight = fork.nHeight = 100;
            ASSERT(active_chain_move_window_tip(&ms.chain_active, &tip));
            ASSERT(block_map_reserve(&ms.map_block_index, ENTRY_COUNT));
            for (size_t i = 0; i < ENTRY_COUNT; ++i) {
                /* The map's low-eight-byte hash makes these consecutive
                 * buckets: the required block is deliberately visited last. */
                uint64_t key = i + 1;
                memcpy(hashes[i].data, &key, sizeof(key));
                block_index_init(&entries[i]);
                entries[i].phashBlock = &hashes[i];
                entries[i].nHeight = scenario == 2 ? 101 : 102;
                entries[i].pprev = scenario == 1 ? &entries[ENTRY_COUNT - 1] : &fork;
                ASSERT(test_block_map_insert(&ms.map_block_index, &hashes[i], &entries[i]));
            }
            struct block_index *needed = &entries[ENTRY_COUNT - 1];
            needed->nHeight = scenario == 2 ? 102 : 101;
            needed->pprev = scenario == 2 ? &fork : &tip;
            if (scenario == 2)
                entries[ENTRY_COUNT - 2].nStatus = BLOCK_HAVE_DATA;
            size_t iter = 0, visited = 0;
            struct block_index *entry = NULL;
            while (block_map_next(&ms.map_block_index, &iter, NULL, &entry)) {
                ASSERT(entry == &entries[visited]);
                ++visited;
            }
            ASSERT(visited == ENTRY_COUNT);
            node.state = PEER_SYNCING_BLOCKS;
            node.starting_height = 1000;
            ASSERT(syncsvc_build_stall_recovery(&recovery, &ms, &node,
                                                0, 0, 3000 + scenario * 1000));
            ASSERT(recovery.alt_count == (scenario == 1 ? 64 : 1));
            ASSERT(uint256_eq(&recovery.alt_hashes[0], needed->phashBlock));
            ASSERT(recovery.alt_heights[0] == needed->nHeight);
            ASSERT(recovery.next_height == (scenario == 2 ? 102 : 101));
            syncsvc_free_stall_recovery(&recovery);
            main_state_free(&ms);
            free(hashes);
            free(entries);
        }
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_at_tip_recovery_skips_scan(void)
{
    int failures = 0;

    TEST("stall recovery nudges without scanning when best header is at the validated tip") {
        /* Production regression, canonical rhett2 node 2026-10-21: a peer's
         * starting_height is handshake-static, so a peer that connected while
         * ahead keeps the starting_height trigger armed forever after this
         * node catches up. With an empty queue, empty in-flight and
         * pindex_best_header AT the validated tip, the block-map scan can
         * find nothing above the tip — yet the node ran one full ~3.3M-entry
         * scan per 10 s throttle window for 20 h straight (~6.5% of a core,
         * 622 STALL log lines in 2 h) while synced at tip with gap 0. The
         * scan is not merely wasted: it holds the map rwlock against live
         * block intake every window. The scan is dropped; the bounded
         * TIP_PARENT re-ask survives as an O(1) nudge: a stale connect-time
         * height (common) answers nothing, genuinely missing headers (rare)
         * arrive at throttle latency instead of waiting for the periodic
         * request. */
        struct main_state ms;
        struct p2p_node node;
        struct sync_stall_recovery recovery;
        struct block_index parent, tip;
        struct uint256 parent_hash = {0}, tip_hash = {0};

        memset(&node, 0, sizeof(node));
        memset(&parent, 0, sizeof(parent));
        memset(&tip, 0, sizeof(tip));
        main_state_init(&ms);
        block_index_init(&parent);
        block_index_init(&tip);
        parent_hash.data[31] = 249;
        tip_hash.data[31] = 250;
        parent.phashBlock = &parent_hash;
        parent.nHeight = 99;
        tip.phashBlock = &tip_hash;
        tip.nHeight = 100;
        tip.pprev = &parent;
        ASSERT(active_chain_move_window_tip(&ms.chain_active, &tip));
        ASSERT(test_block_map_insert(&ms.map_block_index, &parent_hash, &parent));
        ASSERT(test_block_map_insert(&ms.map_block_index, &tip_hash, &tip));
        ms.pindex_best_header = &tip; /* tracking exists; nothing above tip */

        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 3292042; /* far ahead, handshake-static */
        ASSERT(syncsvc_build_stall_recovery(&recovery, &ms, &node,
                                            0, 0, 80000));
        /* The nudge, not the scan: no map-derived counters, no STALL log
         * line, but the bounded tip-parent re-ask is armed. should_log ==
         * false is what discriminates this from the legacy zero-candidate
         * scan (which set it true and paid the walk). */
        ASSERT(recovery.should_recover);
        ASSERT(!recovery.should_log);
        ASSERT(recovery.next_height == 101);
        ASSERT(recovery.entries_at_next == 0);
        ASSERT(recovery.alt_count == 0);
        ASSERT(recovery.should_request_tip_parent);
        syncsvc_free_stall_recovery(&recovery);

        /* Bounded: inside the throttle window nothing fires at all. */
        ASSERT(!syncsvc_build_stall_recovery(&recovery, &ms, &node,
                                             0, 0, 80005));
        main_state_free(&ms);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_recovery_fires_for_real_deficit(void)
{
    int failures = 0;

    TEST("stall recovery still fires for a real deficit under best-header tracking") {
        /* The at-tip guard must not over-suppress: with best-header tracking
         * pointing above the validated tip, an empty queue and empty
         * in-flight is a genuine stall and the recovery plan (and its scan)
         * still has to fire. This is the same fixture shape as the at-tip
         * regression but one header ahead of the tip. */
        struct main_state ms;
        struct p2p_node node;
        struct sync_stall_recovery recovery;
        struct block_index tip, ahead;
        struct uint256 tip_hash = {0}, ahead_hash = {0};

        memset(&node, 0, sizeof(node));
        memset(&tip, 0, sizeof(tip));
        memset(&ahead, 0, sizeof(ahead));
        main_state_init(&ms);
        block_index_init(&tip);
        block_index_init(&ahead);
        tip_hash.data[31] = 250;
        ahead_hash.data[31] = 251;
        tip.phashBlock = &tip_hash; tip.nHeight = 100;
        ahead.phashBlock = &ahead_hash; ahead.nHeight = 101;
        ahead.pprev = &tip;
        ASSERT(active_chain_move_window_tip(&ms.chain_active, &tip));
        ASSERT(test_block_map_insert(&ms.map_block_index, &tip_hash, &tip));
        ASSERT(test_block_map_insert(&ms.map_block_index, &ahead_hash, &ahead));
        ms.pindex_best_header = &ahead; /* a known header above the tip */

        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 1000;
        ASSERT(syncsvc_build_stall_recovery(&recovery, &ms, &node,
                                            0, 0, 90000));
        ASSERT(recovery.should_recover);
        ASSERT(recovery.next_height == 101);
        ASSERT(recovery.alt_count == 1);
        ASSERT(recovery.alt_heights[0] == 101);
        syncsvc_free_stall_recovery(&recovery);
        main_state_free(&ms);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_at_tip_recovery_fires_under_corroboration_hold(void)
{
    int failures = 0;

    TEST("at-tip stall recovery still fires while a corroboration hold withholds a better branch") {
        /* The at-tip guard's one deliberate exception (independent review
         * REJECTed the closed form): HEADER_CORROBORATION_HOLD keeps a
         * strictly-better un-corroborated switch out of pindex_best_header,
         * so best-header tracking shows "nothing above tip" while a real
         * candidate branch sits at dh >= 1. The bounded tip-parent recovery
         * must keep firing for it exactly as before the guard. Fixture: a
         * 101-block main chain (tip h=100, our active tip) and a fork
         * branch forking at h=93 (switch depth 7 > MIN_SWITCH_DEPTH 6)
         * whose tip h=105 carries more chain work. */
        enum { MAIN = 101, FORK_BASE = 94, FORK_COUNT = 12 }; /* h94..h105 */
        struct main_state ms;
        struct p2p_node node;
        struct sync_stall_recovery recovery;
        struct block_index *main = zcl_calloc(MAIN, sizeof(*main), "hold main");
        struct uint256 *hashes = zcl_calloc(MAIN + FORK_COUNT,
                                            sizeof(*hashes), "hold hashes");
        struct block_index *fork = zcl_calloc(FORK_COUNT, sizeof(*fork),
                                              "hold fork");
        ASSERT(main && hashes && fork);
        memset(&node, 0, sizeof(node));
        main_state_init(&ms);
        header_corroboration_test_reset();

        for (int i = 0; i < MAIN; i++) {
            uint64_t key = (uint64_t)i + 1;
            memcpy(hashes[i].data, &key, sizeof(key));
            block_index_init(&main[i]);
            main[i].phashBlock = &hashes[i];
            main[i].nHeight = i;
            main[i].pprev = i ? &main[i - 1] : NULL;
            ASSERT(test_block_map_insert(&ms.map_block_index, &hashes[i],
                                    &main[i]));
        }
        for (int i = 0; i < FORK_COUNT; i++) {
            uint64_t key = (uint64_t)(MAIN + i + 1);
            memcpy(hashes[MAIN + i].data, &key, sizeof(key));
            block_index_init(&fork[i]);
            fork[i].phashBlock = &hashes[MAIN + i];
            fork[i].nHeight = FORK_BASE + i;
            fork[i].pprev = i ? &fork[i - 1] : &main[FORK_BASE - 1];
            ASSERT(test_block_map_insert(&ms.map_block_index,
                                    &hashes[MAIN + i], &fork[i]));
        }
        ASSERT(active_chain_move_window_tip(&ms.chain_active,
                                            &main[MAIN - 1]));
        arith_uint256_set_u64(&main[MAIN - 1].nChainWork, 10);   /* nonzero */
        arith_uint256_set_u64(&fork[FORK_COUNT - 1].nChainWork, 20); /* better */
        ms.pindex_best_header = &main[MAIN - 1];  /* promotion WITHHELD */

        enum header_corroboration_gate g = header_corroboration_gate_switch(
            &main[MAIN - 1], &fork[FORK_COUNT - 1],
            /*checkpoint_last_height=*/0,
            /*peer_group=*/(const unsigned char *)"\x01", 1, "hold-test");
        ASSERT(g == HEADER_CORROBORATION_HOLD);
        ASSERT(header_corroboration_hold_active());

        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 2000;
        ASSERT(syncsvc_build_stall_recovery(&recovery, &ms, &node,
                                            0, 0, 100000));
        ASSERT(recovery.should_recover);
        /* The held branch's h=101 entry is visible to the probe window and
         * the bounded tip-parent getheaders request survives — the exact
         * behavior the closed guard suppressed. */
        ASSERT(recovery.next_height == 101);
        ASSERT(recovery.entries_at_next >= 1);
        ASSERT(recovery.should_request_tip_parent);
        syncsvc_free_stall_recovery(&recovery);

        header_corroboration_test_reset();
        main_state_free(&ms);
        free(main);
        free(fork);
        free(hashes);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_requests_reset_when_no_alts(void)
{
    int failures = 0;

    TEST("sync_service requests reset when no alternate blocks exist") {
        struct main_state ms;
        struct p2p_node node;
        struct sync_stall_recovery recovery;
        struct uint256 hg = {0}, h1 = {0}, h2 = {0};
        struct block_index g, b1, bad2;

        memset(&node, 0, sizeof(node));
        memset(&g, 0, sizeof(g));
        memset(&b1, 0, sizeof(b1));
        memset(&bad2, 0, sizeof(bad2));
        main_state_init(&ms);
        block_index_init(&g);
        block_index_init(&b1);
        block_index_init(&bad2);

        hg.data[0] = 11; h1.data[0] = 12; h2.data[0] = 13;
        g.phashBlock = &hg; g.nHeight = 0;
        b1.phashBlock = &h1; b1.nHeight = 1; b1.pprev = &g;
        bad2.phashBlock = &h2; bad2.nHeight = 2; bad2.pprev = &b1;
        bad2.nStatus = BLOCK_HAVE_DATA | BLOCK_FAILED_VALID;
        test_block_map_insert(&ms.map_block_index, &hg, &g);
        test_block_map_insert(&ms.map_block_index, &h1, &b1);
        test_block_map_insert(&ms.map_block_index, &h2, &bad2);
        ASSERT(active_chain_move_window_tip(&ms.chain_active, &b1));

        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 30;
        ASSERT(syncsvc_build_stall_recovery(&recovery, &ms, &node, 0, 0, 2000));
        ASSERT(recovery.should_recover);
        ASSERT(recovery.alt_count == 0);
        ASSERT(recovery.should_reset_tip_next);
        syncsvc_free_stall_recovery(&recovery);
        main_state_free(&ms);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_applies_alt_recovery(void)
{
    int failures = 0;

    TEST("sync_service apply queues alternate blocks into download manager") {
        struct main_state ms;
        struct download_manager dm;
        struct sync_stall_recovery recovery;
        struct uint256 h1 = {0}, h2 = {0};
        int cleared = -1;

        memset(&recovery, 0, sizeof(recovery));
        h1.data[0] = 21;
        h2.data[0] = 22;
        main_state_init(&ms);
        dl_init(&dm);

        recovery.alt_hashes = zcl_calloc(2, sizeof(struct uint256), "test_alt_hashes");
        recovery.alt_heights = zcl_calloc(2, sizeof(int32_t), "test_alt_heights");
        ASSERT(recovery.alt_hashes != NULL);
        ASSERT(recovery.alt_heights != NULL);
        recovery.alt_hashes[0] = h1;
        recovery.alt_hashes[1] = h2;
        recovery.alt_heights[0] = 10;
        recovery.alt_heights[1] = 11;
        recovery.alt_count = 2;

        syncsvc_apply_stall_recovery(&recovery, &ms, &dm, &cleared);
        ASSERT(cleared == 0);
        {
            uint64_t req = 0, recv = 0, tout = 0, inflight = 0, queued = 0;
            dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
            ASSERT(queued == 2);
            ASSERT(inflight == 0);
        }

        syncsvc_free_stall_recovery(&recovery);
        dl_free(&dm);
        main_state_free(&ms);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_rejects_malformed_recovery(void)
{
    int failures = 0;

    TEST("sync_service refuses oversized or inconsistent recovery arrays") {
        enum { TOO_MANY = 65 };
        struct main_state ms;
        struct download_manager dm;
        struct sync_stall_recovery recovery = {0};
        struct uint256 hashes[TOO_MANY] = {0};
        int32_t heights[TOO_MANY];
        uint64_t requested, received, timed_out, in_flight, queued;
        int cleared = -1;

        for (size_t i = 0; i < TOO_MANY; ++i) {
            hashes[i].data[0] = (uint8_t)(i + 1);
            heights[i] = (int32_t)(i + 1);
        }
        recovery.alt_hashes = hashes;
        recovery.alt_heights = heights;
        recovery.alt_count = TOO_MANY;
        main_state_init(&ms);
        dl_init(&dm);

        syncsvc_apply_stall_recovery(&recovery, &ms, &dm, &cleared);
        ASSERT(cleared == 0);
        dl_get_stats(&dm, &requested, &received, &timed_out, &in_flight,
                     &queued);
        ASSERT(queued == 0);

        recovery.alt_count = 1;
        recovery.alt_heights = NULL;
        syncsvc_apply_stall_recovery(&recovery, &ms, &dm, &cleared);
        dl_get_stats(&dm, &requested, &received, &timed_out, &in_flight,
                     &queued);
        ASSERT(queued == 0);

        recovery.alt_hashes = NULL;
        recovery.alt_heights = heights;
        syncsvc_apply_stall_recovery(&recovery, &ms, &dm, &cleared);
        dl_get_stats(&dm, &requested, &received, &timed_out, &in_flight,
                     &queued);
        ASSERT(queued == 0);
        dl_free(&dm);
        main_state_free(&ms);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_applies_reset_recovery(void)
{
    int failures = 0;

    TEST("sync_service apply preserves failed/data flags at stalled height") {
        struct main_state ms;
        struct download_manager dm;
        struct sync_stall_recovery recovery;
        struct uint256 hg = {0}, h1 = {0}, h2 = {0};
        struct block_index g, b1, stuck2;
        int cleared = 0;

        memset(&recovery, 0, sizeof(recovery));
        memset(&g, 0, sizeof(g));
        memset(&b1, 0, sizeof(b1));
        memset(&stuck2, 0, sizeof(stuck2));
        main_state_init(&ms);
        dl_init(&dm);
        block_index_init(&g);
        block_index_init(&b1);
        block_index_init(&stuck2);

        hg.data[0] = 31; h1.data[0] = 32; h2.data[0] = 33;
        g.phashBlock = &hg; g.nHeight = 0;
        b1.phashBlock = &h1; b1.nHeight = 1; b1.pprev = &g;
        stuck2.phashBlock = &h2; stuck2.nHeight = 2; stuck2.pprev = &b1;
        stuck2.nStatus = BLOCK_HAVE_DATA | BLOCK_FAILED_VALID;
        test_block_map_insert(&ms.map_block_index, &hg, &g);
        test_block_map_insert(&ms.map_block_index, &h1, &b1);
        test_block_map_insert(&ms.map_block_index, &h2, &stuck2);

        recovery.should_reset_tip_next = true;
        recovery.next_height = 2;
        syncsvc_apply_stall_recovery(&recovery, &ms, &dm, &cleared);
        ASSERT(cleared == 0);
        ASSERT((stuck2.nStatus & BLOCK_FAILED_MASK) != 0);
        ASSERT((stuck2.nStatus & BLOCK_HAVE_DATA) != 0);

        dl_free(&dm);
        main_state_free(&ms);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_recovery_header_anchor(void)
{
    int failures = 0;

    TEST("sync_service selects recovery header anchor from tip parent when available") {
        struct sync_stall_recovery recovery;
        struct block_index tip, parent;

        memset(&recovery, 0, sizeof(recovery));
        memset(&tip, 0, sizeof(tip));
        memset(&parent, 0, sizeof(parent));

        recovery.should_recover = true;
        recovery.should_request_tip_parent = true;
        tip.pprev = &parent;

        ASSERT(syncsvc_recovery_header_anchor(&recovery, &tip) ==
               SYNC_HEADER_REQUEST_TIP_PARENT);

        recovery.should_request_tip_parent = false;
        ASSERT(syncsvc_recovery_header_anchor(&recovery, &tip) ==
               SYNC_HEADER_REQUEST_TIP);

        recovery.should_request_tip_parent = true;
        tip.pprev = NULL;
        ASSERT(syncsvc_recovery_header_anchor(&recovery, &tip) ==
               SYNC_HEADER_REQUEST_TIP);

        recovery.should_recover = false;
        tip.pprev = &parent;
        ASSERT(syncsvc_recovery_header_anchor(&recovery, &tip) ==
               SYNC_HEADER_REQUEST_TIP);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_false_at_tip_peer_far_ahead(void)
{
    int failures = 0;

    TEST("BUG: headers_caught_up should be false when peer is 1M blocks ahead") {
        /* Scenario: node at 2,016,354, peer starting_height 3,078,009.
         * best_header == block_height, so headers_caught_up is true
         * even though the peer is ~1M blocks ahead.
         * BUG: headers_caught_up only checks local state, not peer height
         * — see wave 20 task for Agent2 */
        struct p2p_node node;
        struct sync_block_acceptance result;

        memset(&node, 0, sizeof(node));
        memset(&result, 0, sizeof(result));
        node.id = 20;
        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 3078009;

        syncsvc_note_valid_block(&result, &node, SYNC_BLOCKS_DOWNLOAD,
                                 2016354, 2016354, 0, 3078009, BODY_HISTORY_COMPLETE);
        /* Node hasn't reached peer starting_height, so reached_peer_tip
         * should be false and no AT_TIP transition should happen. */
        ASSERT(!result.reached_peer_tip);
        ASSERT(!result.should_set_sync_state);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_genuinely_at_tip(void)
{
    int failures = 0;

    TEST("sync_service transitions to at-tip when genuinely caught up with peer") {
        struct p2p_node node;
        struct sync_block_acceptance result;

        memset(&node, 0, sizeof(node));
        memset(&result, 0, sizeof(result));
        node.id = 21;
        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 3078009;

        syncsvc_note_valid_block(&result, &node, SYNC_BLOCKS_DOWNLOAD,
                                 3078009, 3078010, 0, 3078009, BODY_HISTORY_COMPLETE);
        ASSERT(result.reached_peer_tip);
        ASSERT(result.should_set_sync_state);
        ASSERT(result.next_sync_state == SYNC_AT_TIP);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_recent_tip_bypasses_headers(void)
{
    int failures = 0;

    TEST("sync_service transitions to at-tip when tip time is recent") {
        struct p2p_node node;
        struct sync_block_acceptance result;

        memset(&node, 0, sizeof(node));
        memset(&result, 0, sizeof(result));
        node.id = 22;
        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 3078009;

        /* Tip time is 60 seconds ago — recent enough to bypass header check */
        uint32_t recent_time = (uint32_t)(platform_time_wall_time_t() - 60);
        syncsvc_note_valid_block(&result, &node, SYNC_BLOCKS_DOWNLOAD,
                                 3078000, 1000, recent_time, 3078009, BODY_HISTORY_COMPLETE);
        ASSERT(result.should_set_sync_state);
        ASSERT(result.next_sync_state == SYNC_AT_TIP);
        PASS();
    } _test_next:;

    return failures;
}

/* zcl.sync_benchmark.v1: TAIL_DOWNLOAD begins on the first block-assignment
 * plan, TAIL_FOLD begins on the first accepted-block note, and both end
 * (plus mark_sovereign + a single complete=true receipt write) the moment
 * syncsvc_collect_progress observes sync_state == SYNC_AT_TIP — never on any
 * other state, and never more than once. Driven on a scratch fixture
 * (sync_benchmark_init(NULL): stamps accumulate, no datadir write). */
static int test_sync_service_benchmark_tail_phases(void)
{
    int failures = 0;

    TEST("sync_service stamps TAIL_DOWNLOAD/TAIL_FOLD and records sovereignty once") {
        syncsvc_sync_benchmark_reset_for_testing();
        sync_benchmark_reset_for_test();
        sync_benchmark_init(NULL);

        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.id = 11;
        node.state = PEER_HANDSHAKE_COMPLETE;
        node.starting_height = 100200;

        struct sync_block_assignment plan;
        memset(&plan, 0, sizeof(plan));
        syncsvc_plan_block_assignment(&plan, &node, 0, 100000);
        ASSERT(plan.should_assign);

        struct sync_block_acceptance accept;
        memset(&accept, 0, sizeof(accept));
        node.state = PEER_SYNCING_BLOCKS;
        node.starting_height = 100;
        syncsvc_note_valid_block(&accept, &node, SYNC_BLOCKS_DOWNLOAD,
                                 100, 100, 0, 0, BODY_HISTORY_COMPLETE);
        ASSERT(accept.should_set_sync_state);
        ASSERT(accept.next_sync_state == SYNC_AT_TIP);

        /* Not yet at tip: the terminal milestone must not fire early. */
        struct sync_progress_snapshot pre;
        syncsvc_collect_progress(&pre, NULL, SYNC_BLOCKS_DOWNLOAD, 99, 100, 0, 0);

        struct json_value pre_dump;
        json_init(&pre_dump);
        ASSERT(sync_benchmark_dump_state_json(&pre_dump, NULL));
        ASSERT(!json_get_bool(json_get(&pre_dump, "complete")));
        json_free(&pre_dump);

        /* The frontier reaches the peer-agreed tip: terminal milestone
         * fires exactly once. */
        struct sync_progress_snapshot post;
        syncsvc_collect_progress(&post, NULL, SYNC_AT_TIP, 100, 100, 0, 0);
        /* A second SYNC_AT_TIP observation must not double-fire. */
        struct sync_progress_snapshot post2;
        syncsvc_collect_progress(&post2, NULL, SYNC_AT_TIP, 100, 100, 0, 0);

        struct json_value dump;
        json_init(&dump);
        ASSERT(sync_benchmark_dump_state_json(&dump, NULL));
        ASSERT(json_get_bool(json_get(&dump, "complete")));
        const struct json_value *timings = json_get(&dump, "timings_ms");
        ASSERT(timings != NULL);
        const struct json_value *tail_download =
            json_get(timings, "tail_download");
        const struct json_value *tail_fold = json_get(timings, "tail_fold");
        const struct json_value *t_sovereign =
            json_get(timings, "t_sovereign");
        ASSERT(tail_download && !json_is_null(tail_download) &&
              json_get_int(tail_download) >= 0);
        ASSERT(tail_fold && !json_is_null(tail_fold) &&
              json_get_int(tail_fold) >= 0);
        ASSERT(t_sovereign && !json_is_null(t_sovereign) &&
              json_get_int(t_sovereign) >= 0);
        json_free(&dump);

        syncsvc_sync_benchmark_reset_for_testing();
        sync_benchmark_reset_for_test();
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_periodic_tip_evaluator(void)
{
    int failures = 0;

    TEST("sync_service periodic evaluator is bounded and fail-closed") {
        struct sync_tip_state_evaluation result;

        /* The published tip may intentionally trail the active tip by one. */
        syncsvc_plan_periodic_tip_state(
            &result, SYNC_BLOCKS_DOWNLOAD, true,
            /*served*/99, /*local*/100, /*header*/100, /*peer*/98,
            /*peers*/23, /*queued*/0, /*in_flight*/0, /*intake*/0,
            BODY_HISTORY_COMPLETE);
        ASSERT(result.should_set_at_tip);
        ASSERT(result.target_height == 100);
        ASSERT(result.served_gap == 1);
        ASSERT(result.local_gap == 0);

        /* Unpublished evidence and a wider served gap are not at-tip. */
        syncsvc_plan_periodic_tip_state(
            &result, SYNC_BLOCKS_DOWNLOAD, false,
            100, 100, 100, 100, 3, 0, 0, 0, BODY_HISTORY_COMPLETE);
        ASSERT(!result.should_set_at_tip);
        syncsvc_plan_periodic_tip_state(
            &result, SYNC_BLOCKS_DOWNLOAD, true,
            98, 100, 100, 100, 3, 0, 0, 0, BODY_HISTORY_COMPLETE);
        ASSERT(!result.should_set_at_tip);
        ASSERT(result.served_gap == 2);

        /* Isolation and pending body work keep the state in catch-up. */
        syncsvc_plan_periodic_tip_state(
            &result, SYNC_BLOCKS_DOWNLOAD, true,
            99, 100, 100, 100, 0, 0, 0, 0, BODY_HISTORY_COMPLETE);
        ASSERT(!result.should_set_at_tip);
        syncsvc_plan_periodic_tip_state(
            &result, SYNC_BLOCKS_DOWNLOAD, true,
            99, 100, 100, 100, 3, 1, 0, 0, BODY_HISTORY_COMPLETE);
        ASSERT(!result.should_set_at_tip);
        syncsvc_plan_periodic_tip_state(
            &result, SYNC_BLOCKS_DOWNLOAD, true,
            99, 100, 100, 100, 3, 0, 1, 0, BODY_HISTORY_COMPLETE);
        ASSERT(!result.should_set_at_tip);
        syncsvc_plan_periodic_tip_state(
            &result, SYNC_BLOCKS_DOWNLOAD, true,
            99, 100, 100, 100, 3, 0, 0, 1, BODY_HISTORY_COMPLETE);
        ASSERT(!result.should_set_at_tip);

        /* A reorg owner or an internally inconsistent frontier view wins. */
        syncsvc_plan_periodic_tip_state(
            &result, SYNC_REORG, true,
            99, 100, 100, 100, 3, 0, 0, 0, BODY_HISTORY_COMPLETE);
        ASSERT(!result.should_set_at_tip);
        syncsvc_plan_periodic_tip_state(
            &result, SYNC_BLOCKS_DOWNLOAD, true,
            99, 100, 99, 100, 3, 0, 0, 0, BODY_HISTORY_COMPLETE);
        ASSERT(!result.should_set_at_tip);
        syncsvc_plan_periodic_tip_state(
            &result, SYNC_BLOCKS_DOWNLOAD, true,
            101, 100, 100, 100, 3, 0, 0, 0, BODY_HISTORY_COMPLETE);
        ASSERT(!result.should_set_at_tip);
        PASS();
    } _test_next:;

    return failures;
}

static int test_sync_service_all_rejected_stall_policy(void)
{
    int failures = 0;

    TEST("sync_service: a lone rejected tip announcement while behind is not a stall") {
        /* One header, we are behind: a BIP 130 announcement that cannot
         * connect yet. Not a stall. */
        ASSERT(!syncsvc_all_rejected_is_stall(1, 100, 200));
        /* One header but we are level with or ahead of the peer: real. */
        ASSERT(syncsvc_all_rejected_is_stall(1, 200, 200));
        ASSERT(syncsvc_all_rejected_is_stall(1, 300, 200));
        /* A multi-header batch is a stall even while behind. */
        ASSERT(syncsvc_all_rejected_is_stall(2, 100, 200));
        ASSERT(syncsvc_all_rejected_is_stall(160, 100, 200));
        /* Empty batch is never reached; it must not crash. */
        (void)syncsvc_all_rejected_is_stall(0, 100, 200);
        PASS();
    } _test_next:;

    return failures;
}

int test_sync_service(void)
{
    int failures = 0;
    failures += test_sync_service_all_rejected_stall_policy();
    failures += test_sync_service_begin_sync();
    failures += test_sync_service_rejects_inbound_sync();
    failures += check_sync_service_configured_inbound();
    failures += test_sync_service_keeps_caught_up_peers_active();
    failures += test_sync_service_begins_when_peer_one_block_ahead();
    failures += test_sync_service_probes_equal_peer_after_restart();
    failures += test_sync_service_probes_zero_height_onion_once();
    failures += test_sync_service_marks_caught_up_syncing_peers_active();
    failures += test_sync_service_request_policy();
    failures += test_sync_service_band_hole_forces_ibd_interval();
    failures += test_sync_service_periodic_getheaders_action();
    failures += test_sync_service_invalid_block_getheaders_action();
    failures += test_sync_service_headers_log_throttle();
    failures += test_sync_service_header_batch_followup();
    failures += test_sync_service_reject_probe_rate_limit();
    failures += test_sync_service_reject_probe_pending();
    failures += test_sync_service_block_file_scan_trigger();
    failures += test_sync_service_block_assignment_plan();
    failures += test_sync_service_assigns_peer_blocks();
    failures += test_sync_service_rejects_malformed_block_assignment();
    failures += test_sync_service_disconnect_failover_requeues_window();
    failures += test_sync_service_body_stall_disconnect();
    failures += test_sync_service_body_dark_disconnect();
    failures += test_sync_service_collects_needed_blocks_oldest_first();
    failures += test_sync_service_collects_needed_blocks_activation();
    failures += test_sync_service_collects_needed_blocks_rejects_forks();
    failures += test_sync_service_plans_header_download();
    failures += test_sync_service_plans_header_processing();
    failures += test_sync_service_plans_header_processing_activation_from_disk();
    failures += test_sync_service_restarts_low_header_batches_from_tip();
    failures += test_sync_service_band_continue_is_progress_not_restart();
    failures += test_sync_service_band_backfill_anchor_selects_frontier();
    failures += test_sync_service_header_band_dumpstate();
    failures += test_sync_service_band_anchor_follows_index_frontier();
    failures += test_sync_service_band_closed_after_relink();
    failures += test_sync_service_band_producer_derives_from_ancestry();
    failures += test_sync_service_builds_getheaders_locator_from_chain();
    failures += test_sync_service_builds_getheaders_locator_empty_chain();
    failures += test_sync_service_locator_uses_best_header_when_window_empty();
    failures += test_sync_service_locator_by_height_matches_hop_walk();
    failures += test_sync_service_locator_by_height_leaves_the_cold_chain_cold();
    failures += test_sync_service_header_log_policy();
    failures += test_sync_service_progress_snapshot();
    failures += test_sync_service_tip_stale_threshold();
    failures += test_sync_service_tip_stale_warning_throttle();
    failures += test_sync_service_tip_stale_getheaders_action();
    failures += test_sync_service_header_activation_policy();
    failures += test_sync_service_recovery_getheaders_action();
    failures += test_sync_service_valid_block_transition();
    failures += test_sync_service_valid_block_height_boundaries();
    failures += test_sync_service_valid_block_waits_for_headers();
    failures += test_sync_service_header_chain_policy();
    failures += test_sync_service_builds_alt_recovery_plan();
    failures += test_sync_service_requests_reset_when_no_alts();
    failures += test_sync_service_recovery_ignores_map_order();
    failures += test_sync_service_at_tip_recovery_skips_scan();
    failures += test_sync_service_recovery_fires_for_real_deficit();
    failures += test_sync_service_at_tip_recovery_fires_under_corroboration_hold();
    failures += test_sync_service_applies_alt_recovery();
    failures += test_sync_service_rejects_malformed_recovery();
    failures += test_sync_service_applies_reset_recovery();
    failures += test_sync_service_recovery_header_anchor();
    failures += test_sync_service_false_at_tip_peer_far_ahead();
    failures += test_sync_service_genuinely_at_tip();
    failures += test_sync_service_recent_tip_bypasses_headers();
    failures += test_sync_service_periodic_tip_evaluator();
    failures += test_sync_service_benchmark_tail_phases();
    sync_set_state(SYNC_IDLE, "done");
    return failures;
}
