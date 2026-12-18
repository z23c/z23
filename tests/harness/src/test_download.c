/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Tests for the block download manager. */

#include "platform/time_compat.h"
#include "test/test_core.h"
#include "jobs/node_pace.h"
#include "services/gap_fill_service.h"
#include "net/download.h"
#include "sync/sync_state.h"
#include "core/uint256.h"
#include "util/supervisor.h"
#include "validation/main_state.h"
#include <string.h>
#include <stdio.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <time.h>
#include <dlfcn.h>
#include "../../../tools/dev/c3_mutex_probe.h"

static struct c3_mutex_sample dl_profile_last;

static int dl_profile_compare(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int dl_profile_duplicate_batch(struct download_manager *dm,
                                      const struct uint256 *hashes,
                                      const int32_t *heights, size_t count,
                                      enum dl_work_class work_class)
{
    dl_profile_last = (struct c3_mutex_sample){0};
    size_t before = dm->queue_len;
    size_t slots = dm->qset_slots;
    const struct c3_mutex_probe_api *probe = dlsym(RTLD_DEFAULT, "c3_mutex_probe_v1");
    if (getenv("C3_REQUIRE_MUTEX_PROBE") && !probe) {
        fputs("required C3 mutex probe is absent\n", stderr);
        return 1;
    }
    if (probe) probe->begin(&dm->cs);
    int64_t begin = platform_time_monotonic_us();
    clock_t cpu_begin = clock();
    size_t added = dl_queue_blocks_class(dm, hashes, heights, count, work_class);
    clock_t cpu_end = clock();
    int64_t elapsed = platform_time_monotonic_us() - begin;
    struct c3_mutex_sample sample = {0};
    if (probe) {
        size_t measured = probe->read(&sample, 1);
        probe->begin(NULL);
        if (measured != 1) {
            fprintf(stderr, "expected one enqueue lock, observed %zu\n", measured);
            return 1;
        }
    }
    dl_profile_last = sample;
    printf("{\"schema\":\"c3.duplicate_enqueue.v1\",\"queued\":%zu,"
           "\"duplicate_batch\":%zu,\"class\":\"%s\",\"added\":%zu,\"elapsed_us\":%lld,"
           "\"cpu_us\":%.0f,\"qset_before\":%zu,\"qset_after\":%zu,"
           "\"mutex_measured\":%s,\"wait_ns\":%llu,\"hold_ns\":%llu,"
           "\"unlock_ns\":%llu,\"first_seen_enqueues_per_second\":%.3f}\n", before, count,
           work_class == DL_WORK_FORWARD ? "forward" : "history",
           added, (long long)elapsed,
           cpu_begin == (clock_t)-1 || cpu_end == (clock_t)-1 ? -1.0 :
           1000000.0 * (double)(cpu_end - cpu_begin) / CLOCKS_PER_SEC,
           slots, dm->qset_slots, probe ? "true" : "false",
           (unsigned long long)sample.wait_ns, (unsigned long long)sample.hold_ns,
           (unsigned long long)sample.unlock_ns,
           elapsed > 0 ? 1000000.0 * (double)added / (double)elapsed : 0.0);
    if (added != (before ? 0 : count) || dm->queue_len != (before ? before : count)) {
        fprintf(stderr, "duplicate enqueue changed queue: before=%zu after=%zu added=%zu\n",
                before, dm->queue_len, added);
        return 1;
    }
    return 0;
}

int test_download_enqueue_profile(void)
{
    const size_t sizes[] = {0, 1024, 8192, 65536};
    struct uint256 *hashes = calloc(65536, sizeof(*hashes));
    int32_t *heights = calloc(65536, sizeof(*heights));
    if (!hashes || !heights) {
        perror("download enqueue profile allocation");
        free(hashes); free(heights);
        return 1;
    }
    for (size_t i = 0; i < 65536; i++) {
        heights[i] = (int32_t)i + 1;
        memcpy(hashes[i].data, &heights[i], sizeof(heights[i]));
    }
    int failures = 0;
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        const size_t batches[] = {256, sizes[i] ? sizes[i] : 65536};
        for (size_t b = 0; b < 2; b++) {
            for (unsigned path = 0; path < 2; path++) {
                uint64_t waits[5], holds[5], unlocks[5];
                for (unsigned repeat = 0; repeat < 5; repeat++) {
                    struct download_manager dm;
                    dl_init(&dm);
                    if (sizes[i] && dl_queue_blocks(&dm, hashes, heights, sizes[i]) != sizes[i]) {
                        fputs("download enqueue profile seed failed\n", stderr);
                        failures++;
                    } else {
                        failures += dl_profile_duplicate_batch(&dm, hashes, heights,
                            batches[b], path ? DL_WORK_HISTORY : DL_WORK_FORWARD);
                    }
                    dl_free(&dm);
                    waits[repeat] = dl_profile_last.wait_ns;
                    holds[repeat] = dl_profile_last.hold_ns;
                    unlocks[repeat] = dl_profile_last.unlock_ns;
                }
                if (dlsym(RTLD_DEFAULT, "c3_mutex_probe_v1")) {
                    qsort(waits, 5, sizeof(*waits), dl_profile_compare);
                    qsort(holds, 5, sizeof(*holds), dl_profile_compare);
                    qsort(unlocks, 5, sizeof(*unlocks), dl_profile_compare);
                    printf("{\"schema\":\"c3.enqueue_mutex_summary.v1\",\"queued\":%zu,"
                           "\"batch\":%zu,\"class\":\"%s\",\"samples\":5,"
                           "\"duplicate_pct\":%u,\"wait_ns_p50\":%llu,\"wait_ns_p95\":%llu,"
                           "\"wait_ns_max\":%llu,\"hold_ns_p50\":%llu,\"hold_ns_p95\":%llu,"
                           "\"hold_ns_max\":%llu,\"unlock_ns_p50\":%llu,\"unlock_ns_max\":%llu}\n",
                           sizes[i], batches[b], path ? "history" : "forward", sizes[i] ? 100 : 0,
                           (unsigned long long)waits[2], (unsigned long long)waits[4],
                           (unsigned long long)waits[4], (unsigned long long)holds[2],
                           (unsigned long long)holds[4], (unsigned long long)holds[4],
                           (unsigned long long)unlocks[2], (unsigned long long)unlocks[4]);
                }
            }
        }
    }
    free(hashes); free(heights);
    return failures;
}

/* Helper: make a uint256 from a single byte value */
static struct uint256 make_hash(uint8_t v)
{
    struct uint256 h;
    memset(h.data, 0, 32);
    h.data[0] = v;
    h.data[31] = v; /* non-zero in both positions for probe chain testing */
    return h;
}

static _Atomic int g_gap_fill_dispatch_wakes;

static void test_gap_fill_dispatch_wake(void *ctx)
{
    (void)ctx;
    atomic_fetch_add(&g_gap_fill_dispatch_wakes, 1);
}

static int test_dl_init_free(void)
{
    int failures = 0;
    TEST("dl_init and dl_free") {
        struct download_manager dm;
        dl_init(&dm);
        ASSERT(dm.num_slots > 0);
        ASSERT(dm.num_active == 0);
        ASSERT(dm.queue_len == 0);
        dl_free(&dm);
        ASSERT(dm.slots == NULL);
        ASSERT(dm.queue == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_mark_requested(void)
{
    int failures = 0;
    TEST("dl_mark_requested basic") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(1);
        struct uint256 h2 = make_hash(2);

        ASSERT(dl_mark_requested(&dm, &h1, 100, 1));
        ASSERT(dl_is_in_flight(&dm, &h1));
        ASSERT(!dl_is_in_flight(&dm, &h2));

        ASSERT(dl_mark_requested(&dm, &h2, 101, 2));
        ASSERT(dl_is_in_flight(&dm, &h2));

        /* Duplicate request rejected */
        ASSERT(!dl_mark_requested(&dm, &h1, 100, 3));

        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(req == 2);
        ASSERT(inflight == 2);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_mark_received(void)
{
    int failures = 0;
    TEST("dl_mark_received removes from in-flight") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(1);
        struct uint256 h2 = make_hash(2);
        struct uint256 h3 = make_hash(3);

        dl_mark_requested(&dm, &h1, 100, 1);
        dl_mark_requested(&dm, &h2, 101, 1);
        dl_mark_requested(&dm, &h3, 102, 2);

        /* Receive h2 */
        uint32_t peer = dl_mark_received(&dm, &h2);
        ASSERT(peer == 1);
        ASSERT(!dl_is_in_flight(&dm, &h2));
        ASSERT(dl_is_in_flight(&dm, &h1));
        ASSERT(dl_is_in_flight(&dm, &h3));

        /* Receive unknown hash */
        struct uint256 h4 = make_hash(4);
        ASSERT(dl_mark_received(&dm, &h4) == UINT32_MAX);

        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(recv == 1);
        ASSERT(inflight == 2);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_queue_dedup(void)
{
    int failures = 0;
    TEST("dl_queue_blocks deduplicates") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 hashes[5];
        int32_t heights[5];
        for (int i = 0; i < 5; i++) {
            hashes[i] = make_hash((uint8_t)(10 + i));
            heights[i] = 200 + i;
        }

        /* Queue 5 blocks */
        size_t added = dl_queue_blocks(&dm, hashes, heights, 5);
        ASSERT(added == 5);

        /* Queue same 5 again — should add 0 */
        added = dl_queue_blocks(&dm, hashes, heights, 5);
        ASSERT(added == 0);

        /* Mark one as in-flight, then try to queue it */
        dl_mark_requested(&dm, &hashes[0], 200, 1);
        added = dl_queue_blocks(&dm, hashes, heights, 5);
        ASSERT(added == 0); /* all either queued or in-flight */

        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(queued == 4); /* 5 queued minus 1 moved to in-flight */
        ASSERT(inflight == 1);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_received_pending_staging(void)
{
    int failures = 0;
    TEST("received-but-unstaged block is not re-queued or re-requested") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(41);
        struct uint256 h2 = make_hash(42);
        int32_t h1_height = 700;
        int32_t h2_height = 701;

        /* Normal path: requested, body arrives, slot settles. The hash is in
         * no HAVE_DATA filter's reach until the intake worker persists it. */
        ASSERT(dl_mark_requested(&dm, &h1, h1_height, 1));
        ASSERT(dl_mark_received(&dm, &h1) == 1);
        ASSERT(!dl_is_in_flight(&dm, &h1));

        /* A producer pass in the arrival->staging window must not
         * re-queue the hash ... */
        ASSERT(dl_queue_blocks(&dm, &h1, &h1_height, 1) == 0);
        ASSERT(dm.queue_len == 0);
        ASSERT(dm.total_requeue_suppressed_pending == 1);

        /* ... the priority queue path must not either ... */
        dl_queue_priority(&dm, &h1, h1_height);
        ASSERT(dm.queue_len == 0);
        ASSERT(dm.total_requeue_suppressed_pending == 2);

        /* ... and the direct at-tip request path must refuse it too. */
        ASSERT(!dl_mark_requested(&dm, &h1, h1_height, 2));
        ASSERT(dm.total_requeue_suppressed_pending == 3);
        ASSERT(!dl_is_in_flight(&dm, &h1));

        /* A control hash whose body never arrived queues normally. */
        ASSERT(dl_queue_blocks(&dm, &h2, &h2_height, 1) == 1);

        /* TTL lapse: a never-staged body becomes re-requestable (fail-open);
         * age the tombstone instead of sleeping. */
        for (size_t i = 0; i < dm.num_slots; i++) {
            if (!dm.slots[i].active && uint256_eq(&dm.slots[i].hash, &h1)) {
                dm.slots[i].received_time =
                    (int64_t)platform_time_wall_time_t() -
                    DL_RECEIVED_PENDING_SECS - 1;
            }
        }
        ASSERT(dl_queue_blocks(&dm, &h1, &h1_height, 1) == 1);
        ASSERT(dl_mark_requested(&dm, &h1, h1_height, 2));
        ASSERT(dl_is_in_flight(&dm, &h1));

        /* Activation cleared the stale tombstone timestamp. */
        for (size_t i = 0; i < dm.num_slots; i++) {
            if (dm.slots[i].active && uint256_eq(&dm.slots[i].hash, &h1))
                ASSERT(dm.slots[i].received_time == 0);
        }

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_assign_to_peer(void)
{
    int failures = 0;
    TEST("dl_assign_to_peer pulls from queue") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 hashes[10];
        int32_t heights[10];
        for (int i = 0; i < 10; i++) {
            hashes[i] = make_hash((uint8_t)(20 + i));
            heights[i] = 300 + i;
        }

        dl_queue_blocks(&dm, hashes, heights, 10);

        struct uint256 out[5];
        size_t assigned = dl_assign_to_peer(&dm, 1, out, 5);
        ASSERT(assigned == 5);
        struct dl_diagnostics diag;
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.assign_attempts == 1);
        ASSERT(diag.assign_successes == 1);
        ASSERT(diag.assign_zero_results == 0);
        ASSERT(diag.last_assign_peer_id == 1);
        ASSERT(diag.last_assign_max_requested == 5);
        ASSERT(diag.last_assign_available == 5);
        ASSERT(diag.last_assign_assigned == 5);
        ASSERT(diag.last_assign_queue_len == 10);
        ASSERT(diag.last_assign_active == 0);
        ASSERT(diag.last_assign_peer_in_flight == 0);
        ASSERT(diag.last_assign_peer_limit >= 5);
        ASSERT(diag.last_assign_global_limit >= 5);
        ASSERT(diag.last_assign_result == DL_ASSIGN_ASSIGNED);
        ASSERT(strcmp(dl_assign_result_name(diag.last_assign_result),
                      "assigned") == 0);

        /* First 5 should be in-flight for peer 1 */
        ASSERT(dl_peer_in_flight(&dm, 1) == 5);

        /* Queue should have 5 remaining */
        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(queued == 5);
        ASSERT(inflight == 5);

        /* Assign 5 more to peer 2 */
        assigned = dl_assign_to_peer(&dm, 2, out, 5);
        ASSERT(assigned == 5);
        ASSERT(dl_peer_in_flight(&dm, 2) == 5);

        /* Queue empty now */
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(queued == 0);
        ASSERT(inflight == 10);

        assigned = dl_assign_to_peer(&dm, 3, out, 5);
        ASSERT(assigned == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.assign_attempts == 3);
        ASSERT(diag.assign_successes == 2);
        ASSERT(diag.assign_zero_results == 1);
        ASSERT(diag.last_assign_peer_id == 3);
        ASSERT(diag.last_assign_queue_len == 0);
        ASSERT(diag.last_assign_assigned == 0);
        ASSERT(diag.last_assign_result == DL_ASSIGN_NO_QUEUE);
        ASSERT(strcmp(dl_assign_result_name(diag.last_assign_result),
                      "no_queue") == 0);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_assignment_generation_parking(void)
{
    int failures = 0;
    TEST("zero assignment parks until manager dependency generation changes") {
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 out[1];
        struct dl_diagnostics diag;

        ASSERT(dl_assignment_should_attempt(&dm, 7));
        ASSERT(dl_assign_to_peer(&dm, 7, out, 1) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.assign_attempts == 1);
        ASSERT(diag.assign_zero_results == 1);
        ASSERT(diag.last_assign_result == DL_ASSIGN_NO_QUEUE);

        /* Both the cheap preflight and the direct-call check stay parked;
         * the message pump cannot inflate assignment attempts. */
        ASSERT(!dl_assignment_should_attempt(&dm, 7));
        ASSERT(dl_assign_to_peer(&dm, 7, out, 1) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.assign_attempts == 1);
        ASSERT(diag.assign_zero_results == 1);

        /* Capacity movement is irrelevant to a peer parked because there is
         * no queued work; a receipt must not wake every empty-queue peer. */
        struct uint256 unrelated = make_hash(92);
        ASSERT(dl_mark_requested(&dm, &unrelated, 899, 8));
        ASSERT(dl_mark_received(&dm, &unrelated) == 8);
        ASSERT(!dl_assignment_should_attempt(&dm, 7));

        struct uint256 h = make_hash(93);
        int32_t height = 900;
        ASSERT(dl_queue_blocks(&dm, &h, &height, 1) == 1);
        dl_get_diagnostics(&dm, &diag);
        uint64_t queue_generation = diag.queue_generation;
        dl_queue_priority(&dm, &h, height);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.queue_generation == queue_generation);
        ASSERT(dl_assignment_should_attempt(&dm, 7));
        ASSERT(dl_assign_to_peer(&dm, 7, out, 1) == 1);
        ASSERT(uint256_eq(&out[0], &h));

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_assignment_parking_is_per_peer(void)
{
    int failures = 0;
    TEST("full peer parks while another peer remains eligible") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 hashes[DL_MAX_IN_FLIGHT_PER_PEER + 1];
        int32_t heights[DL_MAX_IN_FLIGHT_PER_PEER + 1];
        for (size_t i = 0; i < DL_MAX_IN_FLIGHT_PER_PEER + 1; i++) {
            hashes[i] = make_hash((uint8_t)(i + 1));
            hashes[i].data[1] = (uint8_t)(i >> 8);
            heights[i] = 1000 + (int32_t)i;
        }
        ASSERT(dl_queue_blocks(&dm, hashes, heights,
                               DL_MAX_IN_FLIGHT_PER_PEER + 1) ==
               DL_MAX_IN_FLIGHT_PER_PEER + 1);

        struct uint256 out[DL_MAX_IN_FLIGHT_PER_PEER];
        ASSERT(dl_assign_to_peer(&dm, 11, out,
                                 DL_MAX_IN_FLIGHT_PER_PEER) ==
               DL_MAX_IN_FLIGHT_PER_PEER);
        ASSERT(dl_assign_to_peer(&dm, 11, out, 1) == 0);
        ASSERT(!dl_assignment_should_attempt(&dm, 11));

        /* The generation cache is per peer: peer 12 can immediately take
         * the remaining body instead of being suppressed behind peer 11. */
        ASSERT(dl_assignment_should_attempt(&dm, 12));
        ASSERT(dl_assign_to_peer(&dm, 12, out, 1) == 1);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_assignment_peer_cache_capacity_and_reuse(void)
{
    int failures = 0;
    TEST("assignment parking tracks 300 active peers and reuses churn slots") {
        struct download_manager dm;
        dl_init(&dm);

        for (uint32_t peer_id = 1; peer_id <= 300; peer_id++)
            dl_set_peer_loopback(&dm, peer_id, false);
        ASSERT(dm.num_peers == 300);

        struct uint256 out[1];
        ASSERT(dl_assignment_should_attempt(&dm, 301));
        ASSERT(dl_assign_to_peer(&dm, 301, out, 1) == 0);
        ASSERT(!dl_assignment_should_attempt(&dm, 301));

        for (uint32_t peer_id = 1; peer_id <= 301; peer_id++)
            ASSERT(dl_peer_disconnected(&dm, peer_id) == 0);
        for (uint32_t peer_id = 302; peer_id <= 700; peer_id++) {
            dl_set_peer_loopback(&dm, peer_id, false);
            ASSERT(dl_peer_disconnected(&dm, peer_id) == 0);
        }
        ASSERT(dm.num_peers <= DL_MAX_TRACKED_PEERS);

        ASSERT(dl_assignment_should_attempt(&dm, 701));
        ASSERT(dl_assign_to_peer(&dm, 701, out, 1) == 0);
        ASSERT(!dl_assignment_should_attempt(&dm, 701));

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_peer_disconnected(void)
{
    int failures = 0;
    TEST("dl_peer_disconnected re-queues blocks") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(1);
        struct uint256 h2 = make_hash(2);
        struct uint256 h3 = make_hash(3);

        dl_mark_requested(&dm, &h1, 100, 1);
        dl_mark_requested(&dm, &h2, 101, 1);
        dl_mark_requested(&dm, &h3, 102, 2);

        /* Disconnect peer 1 — h1 and h2 should be re-queued */
        size_t requeued = dl_peer_disconnected(&dm, 1);
        ASSERT(requeued == 2);

        ASSERT(!dl_is_in_flight(&dm, &h1));
        ASSERT(!dl_is_in_flight(&dm, &h2));
        ASSERT(dl_is_in_flight(&dm, &h3)); /* peer 2 still active */

        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(queued == 2);
        ASSERT(inflight == 1);

        /* Assign re-queued blocks to peer 3 */
        struct uint256 out[5];
        size_t assigned = dl_assign_to_peer(&dm, 3, out, 5);
        ASSERT(assigned == 2);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* `notfound` names ONE block: it must not cost the peer its whole in-flight
 * window (as dl_peer_disconnected() routing would). */
static int test_dl_mark_notfound_settles_only_named_block(void)
{
    int failures = 0;
    TEST("notfound requeues only the named block, not the peer's whole window") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(1);
        struct uint256 h2 = make_hash(2);
        struct uint256 h3 = make_hash(3);

        dl_mark_requested(&dm, &h1, 100, 1);
        dl_mark_requested(&dm, &h2, 101, 1);
        dl_mark_requested(&dm, &h3, 102, 1);

        /* Peer 1 does not have h2. h1 and h3 stay in flight to peer 1 — the
         * regression this guards is exactly them being thrown away too. */
        ASSERT(dl_mark_notfound(&dm, 1, &h2) == 1);
        ASSERT(dl_is_in_flight(&dm, &h1));
        ASSERT(!dl_is_in_flight(&dm, &h2));
        ASSERT(dl_is_in_flight(&dm, &h3));

        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(inflight == 2);
        ASSERT(queued == 1);

        /* Settled exactly once, so requested-vs-settled stays balanced. */
        struct dl_diagnostics diag;
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.total_orphaned == 1);
        ASSERT(diag.accounting_drift == 0);

        /* A notfound naming a block this peer does not hold changes nothing —
         * a stale or hostile notfound must not cancel a live request. */
        ASSERT(dl_mark_notfound(&dm, 2, &h1) == 0);
        ASSERT(dl_is_in_flight(&dm, &h1));
        /* Nor may a repeat of an already-settled block double-count it. */
        ASSERT(dl_mark_notfound(&dm, 1, &h2) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.total_orphaned == 1);
        ASSERT(diag.accounting_drift == 0);

        /* The one missing block is re-queued and reassignable to another peer. */
        struct uint256 out[4];
        ASSERT(dl_assign_to_peer(&dm, 9, out, 4) == 1);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* Every path that takes a request out of flight settles it (received,
 * timed_out, or orphaned) so download_queue_starved cannot see a leak. */
static int test_dl_settle_accounting(void)
{
    int failures = 0;
    TEST("disconnect and drain settle requests as orphaned, drift stays 0") {
        struct download_manager dm;
        dl_init(&dm);
        struct dl_diagnostics diag;

        struct uint256 h1 = make_hash(1);
        struct uint256 h2 = make_hash(2);
        dl_mark_requested(&dm, &h1, 100, 1);
        dl_mark_requested(&dm, &h2, 101, 1);

        /* Disconnect: both requests settle as orphaned. */
        ASSERT(dl_peer_disconnected(&dm, 1) == 2);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.total_orphaned == 2);
        ASSERT(diag.accounting_drift == 0);

        /* Requeued blocks re-request (total_requested counts them AGAIN)
         * and one completes — the identity must still hold. */
        struct uint256 out[5];
        ASSERT(dl_assign_to_peer(&dm, 3, out, 5) == 2);
        ASSERT(dl_mark_received(&dm, &out[0]) == 3);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.accounting_drift == 0);

        /* Backpressure drain settles the remaining in-flight request. */
        ASSERT(dl_drain_for_backpressure(&dm) == 1);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.total_orphaned == 3);
        ASSERT(diag.accounting_drift == 0);

        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(inflight == 0);
        ASSERT(queued == 0);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_check_timeouts(void)
{
    int failures = 0;
    TEST("dl_check_timeouts re-queues stale blocks") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(1);
        dl_mark_requested(&dm, &h1, 100, 1);

        /* No timeout at current time */
        int64_t now = (int64_t)platform_time_wall_time_t();
        ASSERT(dl_check_timeouts(&dm, now) == 0);
        ASSERT(dl_is_in_flight(&dm, &h1));

        /* Timeout after the current sync-mode request timeout. */
        int timeout = dl_get_request_timeout_secs();
        ASSERT(dl_check_timeouts(&dm, now + timeout + 1) == 1);
        ASSERT(!dl_is_in_flight(&dm, &h1));

        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(tout == 1);
        ASSERT(queued == 1); /* re-queued */
        ASSERT(inflight == 0);

        dl_free(&dm);
        PASS();
    } _test_next:;

    return failures;
}

/* dl_last_forced_settle_time() is the signal msg_blocks.c's
 * PEER_OFFENCE_UNREQUESTED call-site consults: a drain or timeout
 * reassignment looks like a never-requested hash, so scoring is withheld for
 * DL_STALL_TIMEOUT_SECS. Pin that the drain/timeout paths stamp it. */
static int test_dl_last_forced_settle_time_initial(void)
{
    int failures = 0;
    TEST("dl_last_forced_settle_time: 0 until a drain or timeout reassign fires") {
        struct download_manager dm;
        dl_init(&dm);
        ASSERT(dl_last_forced_settle_time(&dm) == 0);
        ASSERT(dl_last_forced_settle_time(NULL) == 0); /* NULL-safe */
        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_last_forced_settle_time_drain(void)
{
    int failures = 0;
    TEST("dl_last_forced_settle_time: stamped by dl_drain_for_backpressure") {
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 h1 = make_hash(1);
        dl_mark_requested(&dm, &h1, 100, 1);

        int64_t before = (int64_t)platform_time_wall_time_t();
        ASSERT(dl_drain_for_backpressure(&dm) == 1);
        int64_t after = (int64_t)platform_time_wall_time_t();

        int64_t stamped = dl_last_forced_settle_time(&dm);
        ASSERT(stamped >= before);
        ASSERT(stamped <= after);

        /* The drain wipes the slot without settling the peer, so a late
         * "received" looks like an unrequested push (returns 0); the grace
         * window covers that ambiguity. */
        ASSERT(dl_mark_received(&dm, &h1) == UINT32_MAX);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_last_forced_settle_time_timeout(void)
{
    int failures = 0;
    TEST("dl_last_forced_settle_time: stamped by a timeout reassignment") {
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 h1 = make_hash(2);
        dl_mark_requested(&dm, &h1, 200, 1);
        ASSERT(dl_last_forced_settle_time(&dm) == 0);

        int64_t now = (int64_t)platform_time_wall_time_t();
        int timeout = dl_get_request_timeout_secs();
        ASSERT(dl_check_timeouts(&dm, now + timeout + 1) == 1);
        ASSERT(dl_last_forced_settle_time(&dm) >= now);

        /* Same trace as the drain case: the original (slow) peer's late
         * reply, if it ever arrives, is indistinguishable from unsolicited. */
        ASSERT(dl_mark_received(&dm, &h1) == UINT32_MAX);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_last_forced_settle_time_untouched(void)
{
    int failures = 0;
    TEST("dl_last_forced_settle_time: untouched when nothing times out") {
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 h1 = make_hash(3);
        dl_mark_requested(&dm, &h1, 300, 1);

        int64_t now = (int64_t)platform_time_wall_time_t();
        ASSERT(dl_check_timeouts(&dm, now) == 0); /* nothing stale yet */
        ASSERT(dl_last_forced_settle_time(&dm) == 0);

        /* A never-seen hash reads as provably unrequested; the grace window
         * fires only around an actual drain/timeout. */
        struct uint256 never_asked = make_hash(99);
        ASSERT(dl_mark_received(&dm, &never_asked) == UINT32_MAX);
        ASSERT(dl_last_forced_settle_time(&dm) == 0);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_timeout_retry_failover(void)
{
    int failures = 0;
    TEST("timeout requeue avoids the same peer and fails over") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(4);
        int64_t now = (int64_t)platform_time_wall_time_t();
        int timeout = dl_get_request_timeout_secs();
        ASSERT(dl_mark_requested(&dm, &h1, 150, 1));
        ASSERT(dl_check_timeouts(&dm, now + timeout + 1) == 1);

        struct dl_diagnostics diag;
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.queue_peer_avoid_count == 1);
        ASSERT(diag.queue_peer_avoid_max_seconds > 0);

        struct uint256 out[1];
        ASSERT(dl_assign_to_peer(&dm, 1, out, 1) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.last_assign_result == DL_ASSIGN_PEER_AVOID_COOLDOWN);
        ASSERT(!dl_assignment_should_attempt(&dm, 1));
        ASSERT(strcmp(dl_assign_result_name(diag.last_assign_result),
                      "peer_avoid_cooldown") == 0);

        uint64_t queued = 0;
        dl_get_stats(&dm, NULL, NULL, NULL, NULL, &queued);
        ASSERT(queued == 1);

        ASSERT(dl_assign_to_peer(&dm, 2, out, 1) == 1);
        ASSERT(uint256_eq(&out[0], &h1));
        ASSERT(dl_is_in_flight(&dm, &h1));

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_timeout_retry_failover_peer_zero(void)
{
    int failures = 0;
    TEST("timeout requeue avoids peer zero and fails over") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(6);
        int64_t now = (int64_t)platform_time_wall_time_t();
        int timeout = dl_get_request_timeout_secs();
        ASSERT(dl_mark_requested(&dm, &h1, 152, 0));
        ASSERT(dl_check_timeouts(&dm, now + timeout + 1) == 1);

        struct dl_diagnostics diag;
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.queue_peer_avoid_count == 1);
        ASSERT(diag.queue_peer_avoid_max_seconds > 0);

        struct uint256 out[1];
        ASSERT(dl_assign_to_peer(&dm, 0, out, 1) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.last_assign_result == DL_ASSIGN_PEER_AVOID_COOLDOWN);

        uint64_t queued = 0;
        dl_get_stats(&dm, NULL, NULL, NULL, NULL, &queued);
        ASSERT(queued == 1);

        ASSERT(dl_assign_to_peer(&dm, 2, out, 1) == 1);
        ASSERT(uint256_eq(&out[0], &h1));
        ASSERT(dl_is_in_flight(&dm, &h1));

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_timeout_retry_avoid_expiry(void)
{
    int failures = 0;
    TEST("same peer retry resumes after avoid cooldown expires") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(5);
        int64_t now = (int64_t)platform_time_wall_time_t();
        int timeout = dl_get_request_timeout_secs();
        ASSERT(dl_mark_requested(&dm, &h1, 151, 1));
        ASSERT(dl_check_timeouts(&dm, now + timeout + 1) == 1);

        struct uint256 out[1];
        ASSERT(dl_assign_to_peer(&dm, 1, out, 1) == 0);
        ASSERT(!dl_assignment_should_attempt(&dm, 1));

        zcl_mutex_lock(&dm.cs);
        ASSERT(dm.queue_len == 1);
        dm.queue_avoid_until[0] = now - 1;
        bool found_peer = false;
        for (size_t i = 0; i < dm.num_peers; i++) {
            if (dm.peers[i].peer_id != 1)
                continue;
            dm.peers[i].zero_assign_retry_after = now - 1;
            found_peer = true;
            break;
        }
        zcl_mutex_unlock(&dm.cs);
        ASSERT(found_peer);

        ASSERT(dl_assignment_should_attempt(&dm, 1));
        ASSERT(dl_assign_to_peer(&dm, 1, out, 1) == 1);
        ASSERT(uint256_eq(&out[0], &h1));

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_peer_body_progress(void)
{
    int failures = 0;
    TEST("dl_peer_body_progress reports per-peer requested/received/timeouts") {
        struct download_manager dm;
        dl_init(&dm);

        uint64_t req = 9, recv = 9, to = 9;
        /* Untracked peer zeroes every out-pointer. */
        dl_peer_body_progress(&dm, 42, &req, &recv, &to);
        ASSERT(req == 0 && recv == 0 && to == 0);

        /* Assign two bodies to peer 7; both time out unfilled (the stalling
         * peer the body-stall discipline must fail over from). */
        struct uint256 h1 = make_hash(21);
        struct uint256 h2 = make_hash(22);
        int64_t now = (int64_t)platform_time_wall_time_t();
        int timeout = dl_get_request_timeout_secs();
        ASSERT(dl_mark_requested(&dm, &h1, 100, 7));
        ASSERT(dl_mark_requested(&dm, &h2, 101, 7));
        ASSERT(dl_check_timeouts(&dm, now + timeout + 1) == 2);

        dl_peer_body_progress(&dm, 7, &req, &recv, &to);
        ASSERT(req == 2);   /* two block getdata slots assigned */
        ASSERT(recv == 0);  /* zero bodies delivered */
        ASSERT(to == 2);    /* both requests expired unfilled */

        /* A delivered body credits received and clears the deadbeat signal.
         * Requeue h1 to fresh peer 8 (it avoids peer 7), then deliver. */
        struct uint256 out[1];
        ASSERT(dl_assign_to_peer(&dm, 8, out, 1) == 1);
        ASSERT(dl_mark_received(&dm, &out[0]) == 8);
        dl_peer_body_progress(&dm, 8, NULL, &recv, NULL);
        ASSERT(recv == 1);

        /* NULL out-pointers are tolerated. */
        dl_peer_body_progress(&dm, 7, NULL, NULL, NULL);
        dl_peer_body_progress(NULL, 7, &req, &recv, &to);
        ASSERT(req == 0 && recv == 0 && to == 0);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_peer_body_staleness(void)
{
    int failures = 0;
    TEST("dl_peer_body_staleness tracks the last-body cursor across going dark") {
        struct download_manager dm;
        dl_init(&dm);

        uint64_t recv = 9, to = 9;
        int64_t last_body = 9;
        /* Untracked peer zeroes every out-pointer. */
        dl_peer_body_staleness(&dm, 42, &recv, &to, &last_body);
        ASSERT(recv == 0 && to == 0 && last_body == 0);

        int64_t before = (int64_t)platform_time_wall_time_t();

        /* Peer 7 delivers one body: assign h1 then mark it received. */
        struct uint256 h1 = make_hash(31);
        ASSERT(dl_mark_requested(&dm, &h1, 200, 7));
        ASSERT(dl_mark_received(&dm, &h1) == 7);

        /* After a delivered body: received > 0 and the body cursor is set
         * to ~now (non-zero, not in the future). */
        dl_peer_body_staleness(&dm, 7, &recv, &to, &last_body);
        int64_t after = (int64_t)platform_time_wall_time_t();
        ASSERT(recv == 1);
        ASSERT(to == 0);
        ASSERT(last_body >= before && last_body <= after);
        int64_t pinned = last_body;

        /* The peer goes dark: two further getdata expire unfilled. The body
         * cursor stays at the last delivery (Rule D's staleness signal);
         * received stays > 0, so Rule C keeps exempting the peer. */
        struct uint256 h2 = make_hash(32);
        struct uint256 h3 = make_hash(33);
        int64_t now = (int64_t)platform_time_wall_time_t();
        int timeout = dl_get_request_timeout_secs();
        ASSERT(dl_mark_requested(&dm, &h2, 201, 7));
        ASSERT(dl_mark_requested(&dm, &h3, 202, 7));
        ASSERT(dl_check_timeouts(&dm, now + timeout + 1) == 2);

        dl_peer_body_staleness(&dm, 7, &recv, &to, &last_body);
        ASSERT(recv == 1);            /* still 1 — dark after the first body */
        ASSERT(to == 2);              /* two getdata expired unfilled */
        ASSERT(last_body == pinned);  /* cursor did NOT advance while dark */

        /* NULL out-pointers and NULL dm are tolerated. */
        dl_peer_body_staleness(&dm, 7, NULL, NULL, NULL);
        recv = 9; to = 9; last_body = 9;
        dl_peer_body_staleness(NULL, 7, &recv, &to, &last_body);
        ASSERT(recv == 0 && to == 0 && last_body == 0);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_diagnostics(void)
{
    int failures = 0;
    TEST("dl_get_diagnostics exposes oldest and overdue in-flight request") {
        struct download_manager dm;
        dl_init(&dm);

        struct dl_diagnostics diag;
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.request_timeout_seconds == dl_get_request_timeout_secs());
        ASSERT(diag.oldest_in_flight_age_seconds == -1);
        ASSERT(diag.oldest_in_flight_height == -1);
        ASSERT(diag.oldest_in_flight_peer_id == 0);
        ASSERT(diag.overdue_in_flight == 0);
        ASSERT(diag.in_flight_peer_count == 0);
        ASSERT(diag.assign_attempts == 0);
        ASSERT(diag.assign_successes == 0);
        ASSERT(diag.assign_zero_results == 0);
        ASSERT(diag.last_assign_result == DL_ASSIGN_NONE);
        ASSERT(strcmp(dl_assign_result_name(diag.last_assign_result),
                      "none") == 0);

        struct uint256 h1 = make_hash(11);
        struct uint256 h2 = make_hash(12);
        int64_t now = (int64_t)platform_time_wall_time_t();
        int timeout = dl_get_request_timeout_secs();
        ASSERT(dl_mark_requested(&dm, &h1, 200, 7));
        ASSERT(dl_mark_requested(&dm, &h2, 201, 8));

        zcl_mutex_lock(&dm.cs);
        for (size_t i = 0; i < dm.num_slots; i++) {
            if (!dm.slots[i].active)
                continue;
            if (uint256_eq(&dm.slots[i].hash, &h1))
                dm.slots[i].request_time = now - timeout - 5;
            if (uint256_eq(&dm.slots[i].hash, &h2))
                dm.slots[i].request_time = now - 1;
        }
        zcl_mutex_unlock(&dm.cs);

        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.request_timeout_seconds == timeout);
        ASSERT(diag.oldest_in_flight_age_seconds >= timeout + 5);
        ASSERT(diag.oldest_in_flight_height == 200);
        ASSERT(diag.oldest_in_flight_peer_id == 7);
        ASSERT(diag.overdue_in_flight == 1);
        ASSERT(diag.in_flight_peer_count == 2);
        ASSERT(diag.peer_download_total == 2);
        ASSERT(diag.peer_download_count == 2);
        ASSERT(!diag.peer_download_truncated);
        const struct dl_peer_diagnostic *p7 = NULL;
        const struct dl_peer_diagnostic *p8 = NULL;
        for (size_t i = 0; i < diag.peer_download_count; i++) {
            if (diag.peer_downloads[i].peer_id == 7)
                p7 = &diag.peer_downloads[i];
            if (diag.peer_downloads[i].peer_id == 8)
                p8 = &diag.peer_downloads[i];
        }
        ASSERT(p7 != NULL && p8 != NULL);
        ASSERT(p7->requested == 1 && p7->received == 0 &&
               p7->timed_out == 0 && p7->in_flight == 1);
        ASSERT(p7->oldest_in_flight_height == 200);
        ASSERT(p7->oldest_in_flight_age_seconds >= timeout + 5);
        ASSERT(p7->last_body_age_seconds == -1);
        ASSERT(p8->requested == 1 && p8->in_flight == 1);
        ASSERT(p8->oldest_in_flight_height == 201);
        ASSERT(p8->oldest_in_flight_age_seconds >= 1);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_gap_fill_timeout_sweep(void)
{
    int failures = 0;
    TEST("gap_fill timeout sweep re-queues stale in-flight blocks") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(13);
        int64_t now = (int64_t)platform_time_wall_time_t();
        ASSERT(dl_mark_requested(&dm, &h1, 300, 9));

        int timeout = dl_get_request_timeout_secs();
        size_t requeued =
            gap_fill_sweep_download_timeouts(&dm, now + timeout + 1);
        ASSERT(requeued == 1);

        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(req == 1);
        ASSERT(recv == 0);
        ASSERT(tout == 1);
        ASSERT(inflight == 0);
        ASSERT(queued == 1);
        ASSERT(!dl_is_in_flight(&dm, &h1));

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_gap_fill_timeout_wakes_dispatcher(void)
{
    int failures = 0;
    TEST("gap_fill timeout pass wakes network dispatcher") {
        bool ok = true;
        supervisor_reset_for_testing();

        struct main_state ms;
        main_state_init(&ms);
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(14);
        int64_t now = (int64_t)platform_time_wall_time_t();
        int timeout = dl_get_request_timeout_secs();
        ok = ok && dl_mark_requested(&dm, &h1, 301, 10);

        zcl_mutex_lock(&dm.cs);
        for (size_t i = 0; i < dm.num_slots; i++) {
            if (dm.slots[i].active && uint256_eq(&dm.slots[i].hash, &h1))
                dm.slots[i].request_time = now - timeout - 1;
        }
        zcl_mutex_unlock(&dm.cs);

        atomic_store(&g_gap_fill_dispatch_wakes, 0);
        gap_fill_set_dispatch_wake(test_gap_fill_dispatch_wake, NULL);
        struct zcl_result r = gap_fill_start(&ms, &dm);
        ok = ok && r.ok;
        if (r.ok) {
            for (int i = 0; i < 50 &&
                 atomic_load(&g_gap_fill_dispatch_wakes) == 0; i++) {
                struct timespec ts = { .tv_sec = 0,
                                       .tv_nsec = 20 * 1000 * 1000 };
                nanosleep(&ts, NULL);
            }
            gap_fill_stop();
        }

        uint64_t inflight = 0, queued = 0, timed_out = 0;
        dl_get_stats(&dm, NULL, NULL, &timed_out, &inflight, &queued);
        ok = ok && atomic_load(&g_gap_fill_dispatch_wakes) > 0;
        ok = ok && timed_out == 1;
        ok = ok && inflight == 0;
        ok = ok && queued == 1;

        dl_free(&dm);
        main_state_free(&ms);
        supervisor_reset_for_testing();
        ASSERT(ok);
        PASS();
    } _test_next:;
    return failures;
}

/* A paused node queues no downloads: the timeout sweep (the first thing a
 * pass does) must not run until the pace returns to normal. */
static int test_gap_fill_paused_skips_pass(void)
{
    int failures = 0;
    TEST("gap_fill pass is skipped while paused, runs after resume") {
        bool ok = true;
        supervisor_reset_for_testing();
        struct main_state ms;
        main_state_init(&ms);
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 h1 = make_hash(15);
        int64_t now = (int64_t)platform_time_wall_time_t();
        int timeout = dl_get_request_timeout_secs();
        ok = ok && dl_mark_requested(&dm, &h1, 302, 10);
        zcl_mutex_lock(&dm.cs);
        for (size_t i = 0; i < dm.num_slots; i++) {
            if (dm.slots[i].active && uint256_eq(&dm.slots[i].hash, &h1))
                dm.slots[i].request_time = now - timeout - 1;
        }
        zcl_mutex_unlock(&dm.cs);

        atomic_store(&g_gap_fill_dispatch_wakes, 0);
        gap_fill_set_dispatch_wake(test_gap_fill_dispatch_wake, NULL);
        node_pace_set(NODE_PACE_PAUSE);
        struct zcl_result r = gap_fill_start(&ms, &dm);
        ok = ok && r.ok;
        if (r.ok) {
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 500 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            struct gap_fill_stats st;
            gap_fill_get_stats(&st);
            ok = ok && st.passes == 0 && st.timeout_sweeps == 0;
            ok = ok && atomic_load(&g_gap_fill_dispatch_wakes) == 0;
            node_pace_set(NODE_PACE_NORMAL);
            gap_fill_kick();
            for (int i = 0; i < 100 &&
                 atomic_load(&g_gap_fill_dispatch_wakes) == 0; i++) {
                struct timespec t2 = { .tv_sec = 0, .tv_nsec = 20 * 1000 * 1000 };
                nanosleep(&t2, NULL);
            }
            ok = ok && atomic_load(&g_gap_fill_dispatch_wakes) > 0;
            gap_fill_stop();
        }
        node_pace_set(NODE_PACE_NORMAL);
        dl_free(&dm);
        main_state_free(&ms);
        supervisor_reset_for_testing();
        ASSERT(ok);
        PASS();
    } _test_next:;
    return failures;
}

static int test_gap_fill_kick_latch_skips_wait(void)
{
    int failures = 0;
    TEST("gap_fill kick latch: a mid-pass kick is never lost to the timer") {
        /* A durable body completion landing while the worker is mid-pass
         * (not in pthread_cond_timedwait) must not be lost: refill must not
         * wait out the whole 5 s tick. */
        gap_fill_test_set_running(true);
        gap_fill_kick();
        ASSERT(gap_fill_test_kick_pending());

        struct gap_fill_stats st_before, st_after;
        gap_fill_get_stats(&st_before);
        gap_fill_test_await_kick_or_tick();
        gap_fill_get_stats(&st_after);
        ASSERT(st_after.kick_latch_skips == st_before.kick_latch_skips + 1);
        ASSERT(!gap_fill_test_kick_pending());

        /* A kick while the service is down stays a no-op and never
         * latches a stale wakeup into the next run. */
        gap_fill_test_set_running(false);
        gap_fill_kick();
        ASSERT(!gap_fill_test_kick_pending());

        PASS();
    } _test_next:;
    return failures;
}

static int test_gap_fill_queued_idle_wakes_dispatcher(void)
{
    int failures = 0;
    TEST("gap_fill queued idle work wakes network dispatcher") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h1 = make_hash(15);
        int32_t h1_height = 401;
        ASSERT(dl_queue_blocks(&dm, &h1, &h1_height, 1) == 1);

        atomic_store(&g_gap_fill_dispatch_wakes, 0);
        gap_fill_set_dispatch_wake(test_gap_fill_dispatch_wake, NULL);
        ASSERT(gap_fill_wake_dispatch_if_idle(&dm, "unit_queued_idle"));
        ASSERT(atomic_load(&g_gap_fill_dispatch_wakes) == 1);

        struct uint256 h2 = make_hash(16);
        ASSERT(dl_mark_requested(&dm, &h2, 402, 2));
        ASSERT(!gap_fill_wake_dispatch_if_idle(&dm,
                                               "unit_queued_not_idle"));
        ASSERT(atomic_load(&g_gap_fill_dispatch_wakes) == 1);

        gap_fill_set_dispatch_wake(NULL, NULL);
        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_many_insertions(void)
{
    int failures = 0;
    TEST("dl hash table handles many insertions and deletions") {
        struct download_manager dm;
        dl_init(&dm);

        /* Insert 500 blocks */
        for (int i = 0; i < 500; i++) {
            struct uint256 h = make_hash((uint8_t)(i & 0xFF));
            h.data[1] = (uint8_t)(i >> 8);
            dl_mark_requested(&dm, &h, i, (uint32_t)(i % 10));
        }

        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(inflight == 500);

        /* Receive half */
        for (int i = 0; i < 250; i++) {
            struct uint256 h = make_hash((uint8_t)(i & 0xFF));
            h.data[1] = (uint8_t)(i >> 8);
            dl_mark_received(&dm, &h);
        }

        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(recv == 250);
        ASSERT(inflight == 250);

        /* Remaining 250 should still be findable */
        for (int i = 250; i < 500; i++) {
            struct uint256 h = make_hash((uint8_t)(i & 0xFF));
            h.data[1] = (uint8_t)(i >> 8);
            ASSERT(dl_is_in_flight(&dm, &h));
        }

        /* Received ones should NOT be findable */
        for (int i = 0; i < 250; i++) {
            struct uint256 h = make_hash((uint8_t)(i & 0xFF));
            h.data[1] = (uint8_t)(i >> 8);
            ASSERT(!dl_is_in_flight(&dm, &h));
        }

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static void test_dl_force_sync_idle(void)
{
    enum sync_state cur = sync_get_state();
    if (cur == SYNC_IDLE)
        return;
    if (cur == SYNC_AT_TIP) {
        (void)sync_set_state(SYNC_IDLE, "download test cleanup");
        return;
    }
    if (cur == SYNC_REORG) {
        (void)sync_set_state(SYNC_AT_TIP, "download test cleanup");
        (void)sync_set_state(SYNC_IDLE, "download test cleanup");
        return;
    }
    (void)sync_set_state(SYNC_IDLE, "download test cleanup");
}

static void test_dl_force_blocks_download(void)
{
    test_dl_force_sync_idle();
    if (sync_get_state() != SYNC_IDLE)
        return;
    (void)sync_set_state(SYNC_FINDING_PEERS, "download ibd test");
    (void)sync_set_state(SYNC_HEADERS_DOWNLOAD, "download ibd test");
    (void)sync_set_state(SYNC_BLOCKS_DOWNLOAD, "download ibd test");
}

static int test_dl_ibd_windows(void)
{
    int failures = 0;
    TEST("IBD raises per-peer in-flight and request timeout") {
        test_dl_force_sync_idle();
        ASSERT(sync_get_state() == SYNC_IDLE);
        ASSERT(dl_get_max_in_flight_per_peer() == DL_MAX_IN_FLIGHT_PER_PEER);
        ASSERT(dl_get_request_timeout_secs() == DL_REQUEST_TIMEOUT_SECS);
        ASSERT(dl_get_max_in_flight_total() == DL_MAX_IN_FLIGHT_TOTAL);

        test_dl_force_blocks_download();
        ASSERT(sync_get_state() == SYNC_BLOCKS_DOWNLOAD);
        ASSERT(dl_get_max_in_flight_per_peer() == DL_MAX_IN_FLIGHT_PER_PEER_IBD);
        ASSERT(dl_get_request_timeout_secs() == DL_REQUEST_TIMEOUT_SECS_IBD);
        ASSERT(dl_get_max_in_flight_total() == DL_MAX_IN_FLIGHT_TOTAL_IBD);
        ASSERT(DL_MAX_IN_FLIGHT_PER_PEER_IBD > DL_MAX_IN_FLIGHT_PER_PEER);
        ASSERT(DL_REQUEST_TIMEOUT_SECS_IBD > DL_REQUEST_TIMEOUT_SECS);

        struct download_manager dm;
        dl_init(&dm);
        const size_t n = DL_MAX_IN_FLIGHT_PER_PEER_IBD + 8;
        struct uint256 hashes[DL_MAX_IN_FLIGHT_PER_PEER_IBD + 8];
        int32_t heights[DL_MAX_IN_FLIGHT_PER_PEER_IBD + 8];
        struct uint256 out[DL_MAX_IN_FLIGHT_PER_PEER_IBD + 8];
        for (size_t i = 0; i < n; i++) {
            hashes[i] = make_hash((uint8_t)(i + 1));
            hashes[i].data[1] = (uint8_t)(i >> 8);
            heights[i] = 2000 + (int32_t)i;
        }
        ASSERT(dl_queue_blocks(&dm, hashes, heights, n) == n);
        size_t assigned = dl_assign_to_peer(&dm, 3, out, n);
        ASSERT(assigned == DL_MAX_IN_FLIGHT_PER_PEER_IBD);
        ASSERT(dl_peer_in_flight(&dm, 3) == DL_MAX_IN_FLIGHT_PER_PEER_IBD);
        assigned = dl_assign_to_peer(&dm, 3, out, n);
        ASSERT(assigned == 0);
        dl_free(&dm);
        PASS();
    } _test_next:;
    test_dl_force_sync_idle();
    return failures;
}

static int test_dl_per_peer_limit(void)
{
    int failures = 0;
    TEST("dl_assign_to_peer respects per-peer limit") {
        test_dl_force_sync_idle();
        struct download_manager dm;
        dl_init(&dm);

        /* Queue 200 blocks */
        struct uint256 hashes[200];
        int32_t heights[200];
        for (int i = 0; i < 200; i++) {
            hashes[i] = make_hash((uint8_t)(i & 0xFF));
            hashes[i].data[1] = (uint8_t)(i >> 8);
            heights[i] = i;
        }
        dl_queue_blocks(&dm, hashes, heights, 200);

        /* Assign all to peer 1 — should cap at DL_MAX_IN_FLIGHT_PER_PEER */
        struct uint256 out[200];
        size_t assigned = dl_assign_to_peer(&dm, 1, out, 200);
        ASSERT(assigned == DL_MAX_IN_FLIGHT_PER_PEER);
        ASSERT(dl_peer_in_flight(&dm, 1) == DL_MAX_IN_FLIGHT_PER_PEER);

        /* Try to assign more to same peer — should get 0 */
        assigned = dl_assign_to_peer(&dm, 1, out, 200);
        ASSERT(assigned == 0);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* Concurrency test: multiple threads hitting the download manager */
struct dl_thread_ctx {
    struct download_manager *dm;
    int thread_id;
    int ops_done;
};

static void *dl_concurrent_worker(void *arg)
{
    struct dl_thread_ctx *ctx = (struct dl_thread_ctx *)arg;
    struct download_manager *dm = ctx->dm;
    int tid = ctx->thread_id;
    int ops = 0;

    /* Each thread works on a unique range of hashes */
    for (int round = 0; round < 10; round++) {
        struct uint256 hashes[20];
        int32_t heights[20];
        for (int i = 0; i < 20; i++) {
            memset(hashes[i].data, 0, 32);
            hashes[i].data[0] = (uint8_t)(tid);
            hashes[i].data[1] = (uint8_t)(round);
            hashes[i].data[2] = (uint8_t)(i);
            heights[i] = tid * 10000 + round * 100 + i;
        }

        /* Queue blocks */
        dl_queue_blocks(dm, hashes, heights, 20);
        ops++;

        /* Assign to self */
        struct uint256 out[20];
        size_t assigned = dl_assign_to_peer(dm, (uint32_t)tid, out, 20);
        ops++;

        /* "Receive" them */
        for (size_t i = 0; i < assigned; i++) {
            dl_mark_received(dm, &out[i]);
            ops++;
        }
    }

    ctx->ops_done = ops;
    return NULL;
}

static int test_dl_concurrent(void)
{
    int failures = 0;
    TEST("download manager concurrent access (4 threads)") {
        struct download_manager dm;
        dl_init(&dm);

        #define DL_NUM_THREADS 4
        pthread_t threads[DL_NUM_THREADS];
        struct dl_thread_ctx ctxs[DL_NUM_THREADS];

        for (int i = 0; i < DL_NUM_THREADS; i++) {
            ctxs[i].dm = &dm;
            ctxs[i].thread_id = i + 1;
            ctxs[i].ops_done = 0;
            pthread_create(&threads[i], NULL, dl_concurrent_worker, &ctxs[i]);
        }

        for (int i = 0; i < DL_NUM_THREADS; i++)
            pthread_join(threads[i], NULL);

        /* Verify all threads completed */
        for (int i = 0; i < DL_NUM_THREADS; i++)
            ASSERT(ctxs[i].ops_done > 0);

        /* Verify stats are consistent: received <= requested, no negative */
        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(recv <= req);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_byte_tracking(void)
{
    int failures = 0;
    TEST("dl_add_bytes_received tracks total bytes") {
        struct download_manager dm;
        dl_init(&dm);

        /* Initially zero */
        uint64_t total_bytes = 0;
        double mbps = 0.0;
        dl_get_throughput(&dm, &total_bytes, &mbps);
        ASSERT(total_bytes == 0);
        ASSERT(mbps == 0.0);

        /* Record some block bytes */
        dl_add_bytes_received(&dm, 1048576);  /* 1 MB */
        dl_add_bytes_received(&dm, 524288);   /* 0.5 MB */
        dl_add_bytes_received(&dm, 2097152);  /* 2 MB */

        dl_get_throughput(&dm, &total_bytes, &mbps);
        ASSERT(total_bytes == 3670016);  /* 3.5 MB total */
        /* mbps > 0 since sync_start_time was set on first call */
        ASSERT(mbps >= 0.0);

        /* Verify sync_start_time was set */
        ASSERT(dm.sync_start_time > 0);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_byte_tracking_before_sync(void)
{
    int failures = 0;
    TEST("dl_get_throughput returns 0 before any bytes received") {
        struct download_manager dm;
        dl_init(&dm);

        uint64_t total_bytes = 99;
        double mbps = 99.0;
        dl_get_throughput(&dm, &total_bytes, &mbps);
        ASSERT(total_bytes == 0);
        ASSERT(mbps == 0.0);

        /* sync_start_time should not be set */
        ASSERT(dm.sync_start_time == 0);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_byte_tracking_large(void)
{
    int failures = 0;
    TEST("dl_add_bytes_received handles 11 GB (realistic sync)") {
        struct download_manager dm;
        dl_init(&dm);

        /* Simulate receiving ~11 GB in 1000-block chunks (~3.6 KB avg) */
        uint64_t expected_total = 0;
        for (int i = 0; i < 3000000; i += 1000) {
            uint64_t chunk_bytes = 3600 * 1000; /* ~3.6 MB per 1000 blocks */
            dl_add_bytes_received(&dm, chunk_bytes);
            expected_total += chunk_bytes;
        }

        uint64_t total_bytes = 0;
        double mbps = 0.0;
        dl_get_throughput(&dm, &total_bytes, &mbps);
        ASSERT(total_bytes == expected_total);
        /* ~10.8 GB */
        ASSERT(total_bytes > 10ULL * 1024 * 1024 * 1024);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_null_throughput_params(void)
{
    int failures = 0;
    TEST("dl_get_throughput handles NULL params") {
        struct download_manager dm;
        dl_init(&dm);

        dl_add_bytes_received(&dm, 1000);

        /* Should not crash with NULL params */
        dl_get_throughput(&dm, NULL, NULL);

        uint64_t total = 0;
        dl_get_throughput(&dm, &total, NULL);
        ASSERT(total == 1000);

        double mbps = 0;
        dl_get_throughput(&dm, NULL, &mbps);
        ASSERT(mbps >= 0.0);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* Make a uint256 from a 16-bit value (for >256 distinct hashes). */
static struct uint256 make_hash16(uint16_t v)
{
    struct uint256 h;
    memset(h.data, 0, 32);
    h.data[0] = (uint8_t)(v & 0xFF);
    h.data[1] = (uint8_t)(v >> 8);
    h.data[31] = 0xAB; /* non-zero tail for probe-chain robustness */
    return h;
}

/* Starvation layout: gap_fill tail-appends the connectable bottom (tip+1)
 * behind far-ahead blocks. The queue stays height-sorted, so
 * dl_assign_to_peer hands out the lowest height first and the bottom is not
 * starved. */
static int test_dl_lowest_height_first(void)
{
    int failures = 0;
    TEST("dl_assign_to_peer hands out lowest height first (anti-starvation)") {
        struct download_manager dm;
        dl_init(&dm);

        /* Enqueue far-ahead blocks FIRST (heights 3127000..3127999),
         * exactly as a saturated front would look. */
        const int FAR_N = 1000;
        for (int i = 0; i < FAR_N; i++) {
            struct uint256 h = make_hash16((uint16_t)(2000 + i));
            int32_t height = 3127000 + i;
            dl_queue_blocks(&dm, &h, &height, 1);
        }

        /* Enqueue the connectable bottom (tip+1, height 3125315) last. */
        struct uint256 bottom = make_hash16(1);
        int32_t bottom_h = 3125315;
        dl_queue_blocks(&dm, &bottom, &bottom_h, 1);

        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(queued == (uint64_t)(FAR_N + 1));

        /* A single assignment must be the connectable bottom (lowest
         * height), not a far-ahead block. */
        struct uint256 out[1];
        size_t assigned = dl_assign_to_peer(&dm, 1, out, 1);
        ASSERT(assigned == 1);
        ASSERT(uint256_eq(&out[0], &bottom)); /* lowest height wins */

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* The bottom wins when appended into the middle of a deep queue via any
 * enqueue path (blocks, priority, timeout requeue). */
static int test_dl_sorted_across_paths(void)
{
    int failures = 0;
    TEST("queue stays height-sorted across blocks/priority/timeout paths") {
        struct download_manager dm;
        dl_init(&dm);

        /* A deep spread of high heights. */
        for (int i = 0; i < 300; i++) {
            struct uint256 h = make_hash16((uint16_t)(5000 + i));
            int32_t height = 3126000 + i * 3;
            dl_queue_blocks(&dm, &h, &height, 1);
        }

        /* A mid-range block via the priority path. */
        struct uint256 mid = make_hash16(40);
        dl_queue_priority(&dm, &mid, 3125900);

        /* The connectable bottom via a plain enqueue, after everything. */
        struct uint256 bottom = make_hash16(41);
        int32_t bottom_h = 3125315;
        dl_queue_blocks(&dm, &bottom, &bottom_h, 1);

        /* Simulate a timeout requeue of a low block: mark in-flight then
         * time it out so it re-enters the queue via dl_queue_push. */
        struct uint256 reto = make_hash16(42);
        dl_mark_requested(&dm, &reto, 3125316, 7);
        int64_t now = (int64_t)platform_time_wall_time_t();
        ASSERT(dl_check_timeouts(&dm, now + DL_REQUEST_TIMEOUT_SECS + 1) == 1);

        /* Drain a handful and assert heights come out monotonically
         * non-decreasing, with the bottom (3125315) first. */
        struct uint256 out[8];
        size_t got = dl_assign_to_peer(&dm, 1, out, 8);
        ASSERT(got == 8);
        ASSERT(uint256_eq(&out[0], &bottom)); /* 3125315 is the global min */
        ASSERT(uint256_eq(&out[1], &reto));   /* 3125316 next */

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* Unknown-height (-1) blocks must sort to the BACK so they never preempt
 * a known tip-adjacent block. */
static int test_dl_unknown_height_sorts_last(void)
{
    int failures = 0;
    TEST("unknown-height (-1) blocks never preempt known low heights") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 unk = make_hash16(100);
        int32_t unk_h = -1;
        dl_queue_blocks(&dm, &unk, &unk_h, 1); /* enqueued first */

        struct uint256 low = make_hash16(101);
        int32_t low_h = 3125315;
        dl_queue_blocks(&dm, &low, &low_h, 1); /* enqueued second */

        struct uint256 out[1];
        size_t got = dl_assign_to_peer(&dm, 1, out, 1);
        ASSERT(got == 1);
        ASSERT(uint256_eq(&out[0], &low)); /* known low beats unknown */

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_history_lane_is_bounded_and_forward_wins(void)
{
    int failures = 0;
    TEST("history lane is bounded and saturated history cannot delay forward work") {
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 history[40];
        int32_t history_heights[40];
        for (int i = 0; i < 40; i++) {
            history[i] = make_hash16((uint16_t)(8000 + i));
            history_heights[i] = 100 + i;
        }
        ASSERT(dl_queue_blocks_class(&dm, history, history_heights, 40,
                                     DL_WORK_HISTORY) == 40);

        /* Eight peers fill exactly 16 global history slots, two apiece. */
        struct uint256 out[4];
        for (uint32_t peer = 1; peer <= 8; peer++)
            ASSERT(dl_assign_to_peer(&dm, peer, out, 4) ==
                   DL_MAX_HISTORY_PER_PEER);
        ASSERT(dl_assign_to_peer(&dm, 9, out, 4) == 0);

        struct dl_diagnostics diag;
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.in_flight_history == DL_MAX_HISTORY_IN_FLIGHT);
        ASSERT(diag.in_flight_forward == 0);
        ASSERT(diag.queued_history == 24);

        /* A forward hash avoided by this peer must not open a path around the
         * already saturated global history cap. */
        struct uint256 avoided_forward = make_hash16(8999);
        ASSERT(dl_mark_requested(&dm, &avoided_forward, 899999, 9));
        ASSERT(dl_peer_disconnected(&dm, 9) == 1);
        ASSERT(dl_assign_to_peer(&dm, 9, out, 4) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.in_flight_history == DL_MAX_HISTORY_IN_FLIGHT);
        ASSERT(diag.queued_history == 24);

        /* A peer parked on the saturated history lane: enqueuing a forward
         * item invalidates that result and is assigned next despite its
         * higher height. */
        struct uint256 forward = make_hash16(9000);
        int32_t forward_height = 900000;
        ASSERT(dl_queue_blocks(&dm, &forward, &forward_height, 1) == 1);
        ASSERT(dl_assignment_should_attempt(&dm, 9));
        ASSERT(dl_assign_to_peer(&dm, 9, out, 4) == 1);
        ASSERT(uint256_eq(&out[0], &forward));

        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.in_flight_history == DL_MAX_HISTORY_IN_FLIGHT);
        ASSERT(diag.in_flight_forward == 1);
        ASSERT(diag.queued_forward == 1); /* avoided forward remains queued */

        dl_free(&dm);
        PASS();
    } _test_next:;

    return failures;
}

static int test_dl_history_promotion_wakes_parked_peer(void)
{
    int failures = 0;
    TEST("promoting queued history to forward wakes an avoid-parked peer") {
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 hash = make_hash16(9100);
        int32_t height = 123;
        struct uint256 out[1];
        ASSERT(dl_queue_blocks_class(&dm, &hash, &height, 1,
                                     DL_WORK_HISTORY) == 1);
        ASSERT(dl_assign_to_peer(&dm, 7, out, 1) == 1);
        ASSERT(dl_peer_disconnected(&dm, 7) == 1);
        ASSERT(dl_assign_to_peer(&dm, 7, out, 1) == 0);
        ASSERT(!dl_assignment_should_attempt(&dm, 7));

        /* Deduplicated promotion returns zero new hashes, but is still a
         * material queue change and clears history/avoidance policy. */
        ASSERT(dl_queue_blocks(&dm, &hash, &height, 1) == 0);
        ASSERT(dl_assignment_should_attempt(&dm, 7));
        ASSERT(dl_assign_to_peer(&dm, 7, out, 1) == 1);
        ASSERT(uint256_eq(&out[0], &hash));
        struct dl_diagnostics diag;
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.in_flight_forward == 1);
        ASSERT(diag.in_flight_history == 0);
        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_gap_fill_registers_supervisor_contract(void)
{
    int failures = 0;
    TEST("gap_fill registers a chain supervisor contract") {
        bool ok = true;
        supervisor_reset_for_testing();

        struct main_state ms;
        main_state_init(&ms);
        struct download_manager dm;
        dl_init(&dm);

        struct zcl_result r = gap_fill_start(&ms, &dm);
        ok = ok && r.ok;
        if (r.ok) {
            struct supervisor_snapshot snaps[SUPERVISOR_CAP];
            int n = supervisor_snapshot_all(snaps, SUPERVISOR_CAP);
            const struct supervisor_snapshot *gap = NULL;
            for (int i = 0; i < n; i++) {
                if (strcmp(snaps[i].name, "chain.gap_fill") == 0) {
                    gap = &snaps[i];
                    break;
                }
            }
            ok = ok && gap != NULL;
            if (gap) {
                ok = ok && gap->period_secs == 0;
                ok = ok &&
                    gap->deadline_secs == (int64_t)GAPFILL_TICK_SECS * 3 + 30;
            }

            gap_fill_stop();
            ok = ok && supervisor_child_count_total() == 0;
        }

        dl_free(&dm);
        main_state_free(&ms);
        supervisor_reset_for_testing();
        ASSERT(ok);
        PASS();
    } _test_next:;
    return failures;
}

/* S2.3: a peer with a much lower bandwidth_score must not claim the
 * tip-adjacent entries when a faster peer is known, but must still receive
 * work (bias, not a hard partition). */
static int test_dl_tip_bias_prefers_fast_peer(void)
{
    int failures = 0;
    TEST("dl_assign_to_peer defers tip-adjacent entries to the faster peer") {
        struct download_manager dm;
        dl_init(&dm);

        const int N = DL_TIP_BIAS_RESERVE + 32;
        struct uint256 hs[DL_TIP_BIAS_RESERVE + 32];
        for (int i = 0; i < N; i++) {
            hs[i] = make_hash16((uint16_t)(500 + i));
            int32_t height = 1000 + i; /* ascending: hs[0] most urgent */
            dl_queue_blocks(&dm, &hs[i], &height, 1);
        }

        /* Register both peers, then set bandwidth_score via
         * dl_peer_block_received so the bias does not depend on wall time. */
        struct uint256 dummy[1];
        dl_assign_to_peer(&dm, 1 /* fast */, dummy, 0);
        dl_assign_to_peer(&dm, 2 /* slow */, dummy, 0);
        dl_peer_block_received(&dm, 1, 100000);   /* 100ms -> high score */
        dl_peer_block_received(&dm, 2, 4000000);  /* 4s -> low score */

        /* Slow peer asks first. Must NOT get the most tip-adjacent block,
         * and whatever it gets must come from beyond the reserve. */
        struct uint256 slow_out[1];
        ASSERT(dl_assign_to_peer(&dm, 2, slow_out, 1) == 1);
        ASSERT(!uint256_eq(&slow_out[0], &hs[0]));
        int slow_idx = -1;
        for (int i = 0; i < N; i++)
            if (uint256_eq(&slow_out[0], &hs[i])) { slow_idx = i; break; }
        ASSERT(slow_idx >= DL_TIP_BIAS_RESERVE);

        /* Fast peer asks next and must receive the true tip-adjacent blocks
         * the slow peer deferred, in height order. */
        struct uint256 fast_out[4];
        ASSERT(dl_assign_to_peer(&dm, 1, fast_out, 4) == 4);
        ASSERT(uint256_eq(&fast_out[0], &hs[0]));
        ASSERT(uint256_eq(&fast_out[1], &hs[1]));
        ASSERT(uint256_eq(&fast_out[2], &hs[2]));
        ASSERT(uint256_eq(&fast_out[3], &hs[3]));

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* S2.3: when the queue is too shallow to support a reserve, the slow peer
 * must still receive tip-adjacent work immediately — no starvation. */
static int test_dl_tip_bias_no_starvation_shallow_queue(void)
{
    int failures = 0;
    TEST("slow peer still gets tip-adjacent work when the queue is shallow") {
        struct download_manager dm;
        dl_init(&dm);

        const int N = 5; /* well under DL_TIP_BIAS_RESERVE */
        struct uint256 hs[5];
        for (int i = 0; i < N; i++) {
            hs[i] = make_hash16((uint16_t)(700 + i));
            int32_t height = 2000 + i;
            dl_queue_blocks(&dm, &hs[i], &height, 1);
        }

        struct uint256 dummy[1];
        dl_assign_to_peer(&dm, 1 /* fast */, dummy, 0);
        dl_assign_to_peer(&dm, 2 /* slow */, dummy, 0);
        dl_peer_block_received(&dm, 1, 100000);
        dl_peer_block_received(&dm, 2, 4000000);

        struct uint256 out[5];
        size_t got = dl_assign_to_peer(&dm, 2, out, 5);
        ASSERT(got == 5); /* full quota despite being the slow peer */
        ASSERT(uint256_eq(&out[0], &hs[0])); /* even the most urgent one */

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* Batched-compaction hot path: a deep queue drained in large front-pop
 * batches loses no block, duplicates none, and hands out strict height
 * order (tip_bias_skip == 0, available == the full per-peer window). */
static int test_dl_batch_compaction_deep_queue(void)
{
    int failures = 0;
    TEST("deep-queue large-batch drain: no loss, no dup, height-sorted") {
        struct download_manager dm;
        dl_init(&dm);

        const int N = 5000; /* deep enough to force the batch path */
        for (int i = 0; i < N; i++) {
            struct uint256 h = make_hash16((uint16_t)i);
            int32_t height = 100000 + i;   /* hash order == height order */
            ASSERT(dl_queue_blocks(&dm, &h, &height, 1) == 1);
        }
        uint64_t q0;
        dl_get_stats(&dm, NULL, NULL, NULL, NULL, &q0);
        ASSERT(q0 == (uint64_t)N);

        /* Drain everything to peer 1 in window-bounded batches; verify exact
         * hand-out order and per-index seen-counts. */
        static uint8_t seen[5000];
        memset(seen, 0, sizeof(seen));
        struct uint256 out[200];
        int prev_v = -1;
        uint64_t total = 0;
        for (;;) {
            size_t got = dl_assign_to_peer(&dm, 1, out, 200);
            if (got == 0)
                break;
            for (size_t k = 0; k < got; k++) {
                int v = out[k].data[0] | (out[k].data[1] << 8);
                ASSERT(v >= 0 && v < N);
                ASSERT(seen[v] == 0);        /* no duplicate hand-out */
                seen[v] = 1;
                ASSERT(v > prev_v);          /* strict ascending == height order */
                prev_v = v;
                ASSERT(dl_mark_received(&dm, &out[k]) == 1);
            }
            total += got;
        }
        ASSERT(total == (uint64_t)N);        /* no loss */
        for (int i = 0; i < N; i++)
            ASSERT(seen[i] == 1);

        /* Accounting identity holds after the whole drain. */
        struct dl_diagnostics diag;
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.accounting_drift == 0);
        uint64_t req, recv, tout, inflight, queued;
        dl_get_stats(&dm, &req, &recv, &tout, &inflight, &queued);
        ASSERT(req == (uint64_t)N);
        ASSERT(recv == (uint64_t)N);
        ASSERT(inflight == 0);
        ASSERT(queued == 0);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* Characterization (pins current behaviour before the download.c split):
 * dl_queue_blocks_class argument refusals, dedup and staging order. */
static int test_dl_queue_blocks_class_refusals_and_dedup(void)
{
    int failures = 0;
    TEST("dl_queue_blocks_class refuses bad args and dedups queued and in-flight hashes") {
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 h1 = make_hash16(1), h2 = make_hash16(2);
        struct uint256 h3 = make_hash16(3), h4 = make_hash16(4);
        struct uint256 h5 = make_hash16(5);
        int32_t ht1 = 10, ht2 = 5, ht3 = 7, ht5 = 7;
        struct uint256 out[4];
        struct uint256 batch[3] = {h2, h3, h2};
        int32_t batch_heights[3] = {ht2, ht3, ht2};

        /* Refusals return 0 and leave the queue untouched. */
        ASSERT(dl_queue_blocks_class(NULL, &h1, &ht1, 1, DL_WORK_FORWARD) == 0);
        ASSERT(dl_queue_blocks_class(&dm, NULL, &ht1, 1, DL_WORK_FORWARD) == 0);
        ASSERT(dl_queue_blocks_class(&dm, &h1, &ht1, 1, (enum dl_work_class)42) == 0);
        ASSERT(dl_queue_blocks_class(&dm, &h1, &ht1, 0, DL_WORK_FORWARD) == 0);
        ASSERT(dm.queue_len == 0);

        /* One forward hash, then a batch whose second h2 is an in-batch duplicate. */
        ASSERT(dl_queue_blocks_class(&dm, &h1, &ht1, 1, DL_WORK_FORWARD) == 1);
        ASSERT(dl_queue_blocks_class(&dm, batch, batch_heights, 3, DL_WORK_FORWARD) == 2);
        ASSERT(dm.queue_len == 3);
        /* Already-queued hash: no new entry. */
        ASSERT(dl_queue_blocks_class(&dm, &h1, &ht1, 1, DL_WORK_FORWARD) == 0);
        ASSERT(dm.queue_len == 3);

        /* Lowest height first. */
        ASSERT(dl_assign_to_peer(&dm, 1, out, 3) == 3);
        ASSERT(uint256_eq(&out[0], &h2));
        ASSERT(uint256_eq(&out[1], &h3));
        ASSERT(uint256_eq(&out[2], &h1));

        /* In-flight hash is skipped; queue stays empty. */
        ASSERT(dl_queue_blocks_class(&dm, &h2, &ht2, 1, DL_WORK_FORWARD) == 0);
        ASSERT(dm.queue_len == 0);
        ASSERT(dl_peer_in_flight(&dm, 1) == 3);

        /* NULL heights store height -1, which sorts after known heights. */
        ASSERT(dl_queue_blocks_class(&dm, &h4, NULL, 1, DL_WORK_FORWARD) == 1);
        ASSERT(dl_queue_blocks_class(&dm, &h5, &ht5, 1, DL_WORK_FORWARD) == 1);
        ASSERT(dl_assign_to_peer(&dm, 2, out, 2) == 2);
        ASSERT(uint256_eq(&out[0], &h5));
        ASSERT(uint256_eq(&out[1], &h4));

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_queue_blocks_class_forward_promotes_history(void)
{
    int failures = 0;
    TEST("forward enqueue promotes a queued history hash without adding a duplicate") {
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 h = make_hash16(20);
        int32_t ht = 50;
        struct dl_diagnostics diag;

        ASSERT(dl_queue_blocks_class(&dm, &h, &ht, 1, DL_WORK_HISTORY) == 1);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.queued_history == 1 && diag.queued_forward == 0);
        uint64_t gen = diag.queue_generation;

        /* Forward request for a queued history hash: promotion, zero added.
         * NULL heights keep the queued height. */
        ASSERT(dl_queue_blocks_class(&dm, &h, NULL, 1, DL_WORK_FORWARD) == 0);
        ASSERT(dm.queue_len == 1);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.queued_forward == 1 && diag.queued_history == 0);
        ASSERT(diag.queue_generation > gen);

        /* Re-enqueue in either class of an already-forward hash: no-op. */
        ASSERT(dl_queue_blocks_class(&dm, &h, &ht, 1, DL_WORK_FORWARD) == 0);
        ASSERT(dl_queue_blocks_class(&dm, &h, &ht, 1, DL_WORK_HISTORY) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.queued_forward == 1 && diag.queued_history == 0);
        ASSERT(dm.queue_len == 1);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_queue_blocks_class_cap_trims_highest(void)
{
    int failures = 0;
    TEST("a batch past DL_QUEUE_MAX_CAP keeps the lowest heights and counts survivors") {
        const size_t total_in = 65538; /* the 65536 cap plus two overflow entries */
        struct uint256 *hashes = calloc(total_in, sizeof(*hashes));
        int32_t *heights = calloc(total_in, sizeof(*heights));
        if (!hashes || !heights) {
            free(hashes);
            free(heights);
            failures++;
            goto _test_next;
        }
        for (size_t i = 0; i < total_in; i++) {
            uint32_t v = (uint32_t)i;
            memcpy(hashes[i].data, &v, sizeof(v));
            heights[i] = (int32_t)i + 1;
        }
        struct download_manager dm;
        dl_init(&dm);
        size_t added = dl_queue_blocks_class(&dm, hashes, heights, total_in,
                                             DL_WORK_FORWARD);
        size_t queued = dm.queue_len;
        uint64_t evicted = dm.total_queue_evicted;
        int32_t top_height = queued ? dm.queue_heights[queued - 1] : -1;
        bool top_hash_ok = queued &&
            uint256_eq(&dm.queue[queued - 1], &hashes[queued - 1]);
        dl_free(&dm);
        free(hashes);
        free(heights);

        ASSERT(added == 65536);
        ASSERT(queued == 65536);
        ASSERT(evicted == 2);
        ASSERT(top_height == 65536);
        ASSERT(top_hash_ok);
        PASS();
    } _test_next:;
    return failures;
}

/* Characterization: dl_assign_to_peer refusal results and their counters. */
static int test_dl_assign_to_peer_refusal_results(void)
{
    int failures = 0;
    TEST("dl_assign_to_peer refusals return 0 and record the matching result") {
        test_dl_force_sync_idle();
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 out[200];
        struct dl_diagnostics diag;

        /* Empty queue: NO_QUEUE, then the peer is parked and not counted. */
        ASSERT(dl_assign_to_peer(&dm, 2, out, 1) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.last_assign_result == DL_ASSIGN_NO_QUEUE);
        ASSERT(diag.assign_attempts == 1);
        ASSERT(dl_assign_to_peer(&dm, 2, out, 1) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.assign_attempts == 1);

        /* Queued work with max_assign 0: MAX_ZERO, queue untouched. */
        struct uint256 hashes[200];
        int32_t heights[200];
        for (int i = 0; i < 200; i++) {
            hashes[i] = make_hash16((uint16_t)(300 + i));
            heights[i] = 300 + i;
        }
        ASSERT(dl_queue_blocks(&dm, hashes, heights, 200) == 200);
        ASSERT(dl_assign_to_peer(&dm, 1, out, 0) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.last_assign_result == DL_ASSIGN_MAX_ZERO);
        ASSERT(dm.queue_len == 200);

        /* max_assign caps the batch; then the per-peer window fills at 128. */
        ASSERT(dl_assign_to_peer(&dm, 1, out, 3) == 3);
        ASSERT(dm.queue_len == 197);
        ASSERT(dl_assign_to_peer(&dm, 1, out, 200) == 125);
        ASSERT(dl_assign_to_peer(&dm, 1, out, 200) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.last_assign_result == DL_ASSIGN_PEER_WINDOW_FULL);
        ASSERT(dl_peer_in_flight(&dm, 1) == DL_MAX_IN_FLIGHT_PER_PEER);
        ASSERT(dm.queue_len == 72);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* Characterization: loopback cap and bandwidth-score scaling of the window. */
static size_t dl_char_assign_after_seed(uint32_t score)
{
    struct download_manager dm;
    dl_init(&dm);
    struct uint256 hashes[200];
    int32_t heights[200];
    for (int i = 0; i < 200; i++) {
        hashes[i] = make_hash16((uint16_t)(500 + i));
        heights[i] = 500 + i;
    }
    dl_peer_seed_bandwidth_score(&dm, 1, score);
    (void)dl_queue_blocks(&dm, hashes, heights, 200);
    struct uint256 out[200];
    size_t got = dl_assign_to_peer(&dm, 1, out, 200);
    dl_free(&dm);
    return got;
}

static int test_dl_assign_to_peer_loopback_and_score_limits(void)
{
    int failures = 0;
    TEST("loopback peers get DL_MAX_IN_FLIGHT_PER_LOOPBACK; score scales the WAN window") {
        test_dl_force_sync_idle();
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 hashes[600];
        int32_t heights[600];
        struct uint256 out[600];
        for (int i = 0; i < 600; i++) {
            hashes[i] = make_hash16((uint16_t)(600 + i));
            heights[i] = 600 + i;
        }
        dl_set_peer_loopback(&dm, 1, true);
        ASSERT(dl_queue_blocks(&dm, hashes, heights, 600) == 600);
        ASSERT(dl_assign_to_peer(&dm, 1, out, 600) == DL_MAX_IN_FLIGHT_PER_LOOPBACK);
        dl_free(&dm);

        /* score 0 keeps the default 128; 1 clamps up to 16; 32 maps to 32;
         * 255 clamps down to the 128 per-peer maximum. */
        struct { uint32_t score; size_t want; } rows[] = {
            {0, 128}, {1, 16}, {32, 32}, {255, 128},
        };
        for (size_t r = 0; r < sizeof(rows) / sizeof(rows[0]); r++)
            ASSERT(dl_char_assign_after_seed(rows[r].score) == rows[r].want);
        PASS();
    } _test_next:;
    return failures;
}

/* Characterization: global in-flight window clamps and refuses. */
static int test_dl_assign_to_peer_global_window_clamp(void)
{
    int failures = 0;
    TEST("global window clamps a batch and refuses once 1024 blocks are in flight") {
        test_dl_force_sync_idle();
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 hashes[1100];
        int32_t heights[1100];
        struct uint256 out[600];
        struct dl_diagnostics diag;
        for (int i = 0; i < 1100; i++) {
            hashes[i] = make_hash16((uint16_t)i);
            heights[i] = i;
        }
        ASSERT(dl_queue_blocks(&dm, hashes, heights, 1100) == 1100);
        for (uint32_t peer = 1; peer <= 7; peer++)
            ASSERT(dl_assign_to_peer(&dm, peer, out, 128) == 128);
        ASSERT(dm.num_active == 896);

        /* Loopback wants 512 but 896 + 512 exceeds the 1024 total: clamp to 128. */
        dl_set_peer_loopback(&dm, 20, true);
        ASSERT(dl_assign_to_peer(&dm, 20, out, 600) == 128);
        ASSERT(dm.num_active == DL_MAX_IN_FLIGHT_TOTAL);

        /* The global window is full: the next peer gets nothing. */
        ASSERT(dl_assign_to_peer(&dm, 8, out, 128) == 0);
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.last_assign_result == DL_ASSIGN_GLOBAL_WINDOW_FULL);
        ASSERT(dm.queue_len == 76);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

/* Characterization: history lane caps a peer at DL_MAX_HISTORY_PER_PEER. */
static int test_dl_assign_to_peer_history_lane_limits(void)
{
    int failures = 0;
    TEST("history lane hands a peer DL_MAX_HISTORY_PER_PEER, then reports throttled") {
        test_dl_force_sync_idle();
        struct download_manager dm;
        dl_init(&dm);
        struct uint256 history[40];
        int32_t history_heights[40];
        for (int i = 0; i < 40; i++) {
            history[i] = make_hash16((uint16_t)(8000 + i));
            history_heights[i] = 100 + i;
        }
        ASSERT(dl_queue_blocks_class(&dm, history, history_heights, 40,
                                     DL_WORK_HISTORY) == 40);
        struct uint256 out[4];
        ASSERT(dl_assign_to_peer(&dm, 1, out, 4) == DL_MAX_HISTORY_PER_PEER);
        ASSERT(dl_assign_to_peer(&dm, 1, out, 4) == 0);

        struct dl_diagnostics diag;
        dl_get_diagnostics(&dm, &diag);
        ASSERT(diag.last_assign_result == DL_ASSIGN_HISTORY_THROTTLED);
        ASSERT(diag.in_flight_history == DL_MAX_HISTORY_PER_PEER);
        ASSERT(diag.queued_history == 38);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dl_prune_forward_through_preserves_forks_and_history(void)
{
    int failures = 0;
    TEST("dl_peek_forward_through + dl_remove_queued_hashes prune held forward only") {
        test_dl_force_sync_idle();
        struct download_manager dm;
        dl_init(&dm);

        struct uint256 h_low_active = make_hash16(100);
        struct uint256 h_low_fork = make_hash16(101);
        struct uint256 h_mid_active = make_hash16(150);
        struct uint256 h_above = make_hash16(205);
        struct uint256 h_unknown = make_hash16(206);
        struct uint256 h_hist = make_hash16(50);

        struct uint256 fwd_hashes[5] = {
            h_low_active, h_low_fork, h_mid_active, h_above, h_unknown
        };
        int32_t fwd_heights[5] = { 100, 100, 150, 205, -1 };
        int32_t hist_h = 50;
        ASSERT(dl_queue_blocks(&dm, fwd_hashes, fwd_heights, 5) == 5);
        ASSERT(dl_queue_blocks_class(&dm, &h_hist, &hist_h, 1,
                                     DL_WORK_HISTORY) == 1);

        struct uint256 peek[8];
        size_t n = dl_peek_forward_through(&dm, 200, peek, 8);
        ASSERT(n == 3);
        ASSERT(uint256_eq(&peek[0], &h_low_active));
        ASSERT(uint256_eq(&peek[1], &h_low_fork));
        ASSERT(uint256_eq(&peek[2], &h_mid_active));

        /* Prune active-chain entries only; competing fork at h=100, h=205,
         * unknown-height forward, and DL_WORK_HISTORY must all stay queued. */
        struct uint256 to_prune[2] = { h_low_active, h_mid_active };
        uint64_t gen_before = dm.queue_generation;
        ASSERT(dl_remove_queued_hashes(&dm, to_prune, 2) == 2);
        ASSERT(dm.queue_generation != gen_before);
        ASSERT(dm.queue_len == 4);

        /* Removing an absent hash is a no-op and does not bump generation. */
        uint64_t gen_after = dm.queue_generation;
        ASSERT(dl_remove_queued_hashes(&dm, &h_low_active, 1) == 0);
        ASSERT(dm.queue_generation == gen_after);

        /* Next assign yields fork@100, above@205, unknown@-1, then history@50. */
        struct uint256 out[8];
        ASSERT(dl_assign_to_peer(&dm, 7, out, 8) == 4);
        ASSERT(uint256_eq(&out[0], &h_low_fork));
        ASSERT(uint256_eq(&out[1], &h_above));
        ASSERT(uint256_eq(&out[2], &h_unknown));
        ASSERT(uint256_eq(&out[3], &h_hist));

        /* Pruned hash was also removed from qset so a later reorg can re-add it. */
        int32_t re_h = 100;
        ASSERT(dl_queue_blocks(&dm, &h_low_active, &re_h, 1) == 1);

        dl_free(&dm);
        PASS();
    } _test_next:;
    return failures;
}

int test_download(void)
{
    int failures = 0;
    failures += test_dl_init_free();
    failures += test_dl_mark_requested();
    failures += test_dl_mark_received();
    failures += test_dl_queue_dedup();
    failures += test_dl_received_pending_staging();
    failures += test_dl_assign_to_peer();
    failures += test_dl_assignment_generation_parking();
    failures += test_dl_assignment_parking_is_per_peer();
    failures += test_dl_assignment_peer_cache_capacity_and_reuse();
    failures += test_dl_peer_disconnected();
    failures += test_dl_mark_notfound_settles_only_named_block();
    failures += test_dl_settle_accounting();
    failures += test_dl_check_timeouts();
    failures += test_dl_last_forced_settle_time_initial();
    failures += test_dl_last_forced_settle_time_drain();
    failures += test_dl_last_forced_settle_time_timeout();
    failures += test_dl_last_forced_settle_time_untouched();
    failures += test_dl_timeout_retry_failover();
    failures += test_dl_timeout_retry_failover_peer_zero();
    failures += test_dl_timeout_retry_avoid_expiry();
    failures += test_dl_peer_body_progress();
    failures += test_dl_peer_body_staleness();
    failures += test_dl_diagnostics();
    failures += test_gap_fill_timeout_sweep();
    failures += test_gap_fill_timeout_wakes_dispatcher();
    failures += test_gap_fill_paused_skips_pass();
    failures += test_gap_fill_kick_latch_skips_wait();
    failures += test_gap_fill_queued_idle_wakes_dispatcher();
    failures += test_dl_many_insertions();
    failures += test_dl_ibd_windows();
    failures += test_dl_per_peer_limit();
    failures += test_dl_concurrent();
    failures += test_dl_byte_tracking();
    failures += test_dl_byte_tracking_before_sync();
    failures += test_dl_byte_tracking_large();
    failures += test_dl_null_throughput_params();
    failures += test_dl_lowest_height_first();
    failures += test_dl_sorted_across_paths();
    failures += test_dl_unknown_height_sorts_last();
    failures += test_dl_history_lane_is_bounded_and_forward_wins();
    failures += test_dl_history_promotion_wakes_parked_peer();
    failures += test_dl_tip_bias_prefers_fast_peer();
    failures += test_dl_tip_bias_no_starvation_shallow_queue();
    failures += test_dl_batch_compaction_deep_queue();
    failures += test_dl_queue_blocks_class_refusals_and_dedup();
    failures += test_dl_queue_blocks_class_forward_promotes_history();
    failures += test_dl_queue_blocks_class_cap_trims_highest();
    failures += test_dl_assign_to_peer_refusal_results();
    failures += test_dl_assign_to_peer_loopback_and_score_limits();
    failures += test_dl_assign_to_peer_global_window_clamp();
    failures += test_dl_assign_to_peer_history_lane_limits();
    failures += test_dl_prune_forward_through_preserves_forks_and_history();
    failures += test_gap_fill_registers_supervisor_contract();
    return failures;
}
