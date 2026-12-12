/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "test/test_core.h"

#include "services/mesh_buffer_budget.h"
#include "util/thread_registry.h"

enum { KIB = 1024u, MIB = 1024u * KIB, CONTENTION_THREADS = 32, STRESS_ROUNDS = 1000 };

static int test_class_isolation(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0};
    struct mesh_buffer_lease bulk[17] = {0};
    struct mesh_buffer_lease interactive[5] = {0};
    struct mesh_buffer_budget_stats stats = {0};
    size_t granted = 0;

    TEST("independent bulk and interactive capacity") {
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        for (size_t i = 0; i < 16; i++) {
            size_t bytes = i == 15 ? 3u * MIB : 4u * MIB;
            ASSERT(mesh_buffer_budget_reserve(&budget, &bulk[i], i,
                MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
                bytes, bytes, &granted).ok);
        }
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &bulk[16], 16,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            2u * MIB, 4u * MIB, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT_EQ(granted, 0u);
        ASSERT(mesh_buffer_budget_reserve(&budget, &bulk[16], 16,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            1u, 4u * MIB, &granted).ok);
        ASSERT_EQ(granted, 1u * MIB);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &bulk[15], 15,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            1u, 1u, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);

        for (size_t i = 0; i < 4; i++) {
            ASSERT(mesh_buffer_budget_reserve(&budget, &interactive[i], i,
                MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_PAIRED,
                MIB, MIB, &granted).ok);
            ASSERT_EQ(granted, MIB);
        }
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &interactive[4], 17,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_PAIRED,
            1u, 1u, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);

        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.bulk_limit_bytes, 64u * MIB);
        ASSERT_EQ(stats.interactive_limit_bytes, 4u * MIB);
        ASSERT_EQ(stats.bulk_reserved_bytes, 64u * MIB);
        ASSERT_EQ(stats.interactive_reserved_bytes, 4u * MIB);
        ASSERT_EQ(stats.bulk_high_water_bytes, 64u * MIB);
        ASSERT_EQ(stats.interactive_high_water_bytes, 4u * MIB);
        ASSERT_EQ(stats.grants_full, 20u);
        ASSERT_EQ(stats.grants_partial, 1u);
        ASSERT_EQ(stats.refusals, 3u);
        for (size_t i = 0; i < 17; i++)
            ASSERT(mesh_buffer_budget_release_all(&budget, &bulk[i]).ok);
        for (size_t i = 0; i < 4; i++)
            ASSERT(mesh_buffer_budget_release_all(&budget, &interactive[i]).ok);
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        ASSERT_EQ(stats.interactive_reserved_bytes, 0u);
        ASSERT_EQ(stats.active_leases, 0u);
        PASS();
    } _test_next:;
    mesh_buffer_budget_destroy(&budget);
    return failures;
}

static int test_paired_peer_class_isolation(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0};
    struct mesh_buffer_lease bulk[4] = {0};
    struct mesh_buffer_lease interactive = {0}, refused = {0};
    const uint64_t peer = 9;
    size_t granted = 0;

    TEST("16 MiB of paired bulk reservations leave interactive headroom on the same peer") {
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        for (size_t i = 0; i < 4; i++) {
            ASSERT(mesh_buffer_budget_reserve(&budget, &bulk[i], peer,
                MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
                4u * MIB, 4u * MIB, &granted).ok);
            ASSERT_EQ(granted, 4u * MIB);
        }
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &refused, peer,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            1u, 1u, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT(mesh_buffer_budget_reserve(&budget, &interactive, peer,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_PAIRED,
            MIB, MIB, &granted).ok);
        ASSERT_EQ(granted, MIB);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &refused, peer,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_PAIRED,
            1u, 1u, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        for (size_t i = 0; i < 4; i++)
            ASSERT(mesh_buffer_budget_release_all(&budget, &bulk[i]).ok);
        ASSERT(mesh_buffer_budget_release_all(&budget, &interactive).ok);
        PASS();
    } _test_next:;
    mesh_buffer_budget_destroy(&budget);
    return failures;
}

static int test_growth_and_tiers(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0};
    struct mesh_buffer_lease lease[6] = {0};
    struct mesh_buffer_lease refused = {0};
    size_t granted = 0;

    TEST("stream and peer caps with authorized incremental growth") {
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        for (size_t i = 0; i < 2; i++) {
            ASSERT(mesh_buffer_budget_reserve(&budget, &lease[i], 9,
                MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_UNPAIRED,
                1u, SIZE_MAX, &granted).ok);
            ASSERT_EQ(granted, 256u * KIB);
        }
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &refused, 9,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_UNPAIRED,
            1u, 1u, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT(mesh_buffer_budget_reserve(&budget, &lease[2], 9,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_UNPAIRED,
            256u * KIB, 256u * KIB, &granted).ok);
        ASSERT_EQ(granted, 256u * KIB);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &refused, 9,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_UNPAIRED,
            1u, 1u, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT_EQ(granted, 0u);
        ASSERT(mesh_buffer_budget_release(&budget, &lease[0], 128u * KIB).ok);
        ASSERT_EQ(lease[0].reserved_bytes, 128u * KIB);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &lease[0], 9,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            4u * MIB, 4u * MIB, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT_EQ(lease[0].tier, MESH_BUFFER_TIER_UNPAIRED);
        ASSERT(mesh_buffer_budget_reserve(&budget, &lease[0], 9,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            1u, 2u * MIB - 128u * KIB, &granted).ok);
        ASSERT_EQ(lease[0].reserved_bytes, 2u * MIB);
        ASSERT(mesh_buffer_budget_reserve(&budget, &lease[0], 9,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            2u * MIB, 2u * MIB, &granted).ok);
        ASSERT_EQ(lease[0].reserved_bytes, 4u * MIB);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &lease[0], 9,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            1u, 1u, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);

        for (size_t i = 3; i < 6; i++) {
            ASSERT(mesh_buffer_budget_reserve(&budget, &lease[i], 9,
                MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
                1u, 4u * MIB, &granted).ok);
            ASSERT_EQ(granted, i == 5 ? 4u * MIB - 256u * KIB : 4u * MIB);
        }
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &lease[5], 9,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            1u, 1u, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        for (size_t i = 0; i < 6; i++)
            ASSERT(mesh_buffer_budget_release_all(&budget, &lease[i]).ok);
        PASS();
    } _test_next:;
    mesh_buffer_budget_destroy(&budget);
    return failures;
}

static int test_transfer_and_ownership(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0}, other = {0};
    struct mesh_buffer_lease from = {0}, to = {0}, foreign = {0}, different = {0};
    struct mesh_buffer_budget_stats stats = {0};
    size_t granted = 0;

    TEST("atomic handoff, ownership checks and full release") {
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        ASSERT(mesh_buffer_budget_init(&other, NULL).ok);
        ASSERT(!mesh_buffer_budget_init(&budget, NULL).ok);
        ASSERT(mesh_buffer_budget_reserve(&budget, &from, 0,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED, 1u, 4u * MIB, &granted).ok);
        ASSERT(mesh_buffer_budget_reserve(&other, &foreign, 0,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED, 1u, 4u * MIB, &granted).ok);
        ASSERT(mesh_buffer_budget_reserve(&budget, &different, 0,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_PAIRED, 1u, 1u, &granted).ok);
        struct mesh_buffer_lease copied = from;
        ASSERT(!mesh_buffer_budget_release_all(&budget, &copied).ok);
        ASSERT(!mesh_buffer_budget_release(&budget, &from, 4u * MIB + 1u).ok);
        ASSERT(!mesh_buffer_budget_release_all(&other, &from).ok);
        ASSERT(!mesh_buffer_budget_transfer(&budget, &from, &foreign, 1u).ok);
        ASSERT(!mesh_buffer_budget_transfer(&budget, &from, &different, 1u).ok);
        ASSERT(!mesh_buffer_budget_transfer(&budget, &from, &from, 1u).ok);

        ASSERT(mesh_buffer_budget_transfer(&budget, &from, &to, 3u * MIB).ok);
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 4u * MIB);
        ASSERT_EQ(stats.bulk_high_water_bytes, 4u * MIB);
        ASSERT_EQ(stats.active_leases, 3u);
        ASSERT_EQ(from.reserved_bytes, 1u * MIB);
        ASSERT_EQ(to.reserved_bytes, 3u * MIB);
        ASSERT(mesh_buffer_budget_reserve(&budget, &to, 0,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED, 1u, 1u, &granted).ok);
        ASSERT_EQ(mesh_buffer_budget_transfer(&budget, &from, &to, 1u * MIB).code,
                  MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT_EQ(from.reserved_bytes, 1u * MIB);
        ASSERT_EQ(to.reserved_bytes, 3u * MIB + 1u);
        ASSERT(mesh_buffer_budget_release(&budget, &to, 1u).ok);
        ASSERT(mesh_buffer_budget_transfer(&budget, &from, &to, 1u * MIB).ok);
        ASSERT(!from.active);
        ASSERT_EQ(to.reserved_bytes, 4u * MIB);
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 4u * MIB);
        ASSERT_EQ(stats.bulk_high_water_bytes, 4u * MIB + 1u);
        ASSERT_EQ(stats.active_leases, 2u);
        ASSERT(mesh_buffer_budget_release_all(&budget, &from).ok);
        ASSERT(mesh_buffer_budget_release_all(&budget, &to).ok);
        ASSERT(mesh_buffer_budget_release_all(&budget, &different).ok);
        ASSERT(mesh_buffer_budget_release_all(&other, &foreign).ok);
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        ASSERT_EQ(stats.interactive_reserved_bytes, 0u);
        ASSERT_EQ(stats.active_leases, 0u);
        PASS();
    } _test_next:;
    mesh_buffer_budget_destroy(&other);
    mesh_buffer_budget_destroy(&budget);
    return failures;
}

static int test_peer_slots_and_lifecycle(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0};
    struct mesh_buffer_lease lease[MESH_BUFFER_BUDGET_PEERS_MAX + 1u] = {0};
    struct mesh_buffer_lease interactive = {0};
    struct mesh_buffer_lease stale = {0};
    size_t granted = 0;

    TEST("bounded peer slots, slot reuse and stale lease rejection") {
        mesh_buffer_budget_destroy(&budget);
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        for (size_t i = 0; i < MESH_BUFFER_BUDGET_PEERS_MAX; i++)
            ASSERT(mesh_buffer_budget_reserve(&budget, &lease[i], i,
                MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED, 1u, 1u, &granted).ok);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &lease[MESH_BUFFER_BUDGET_PEERS_MAX],
            UINT64_MAX, MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            1u, 1u, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT_EQ(granted, 0u);
        ASSERT(!lease[MESH_BUFFER_BUDGET_PEERS_MAX].active);
        ASSERT(mesh_buffer_budget_reserve(&budget, &interactive, UINT64_MAX,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_PAIRED, 1u, 1u, &granted).ok);
        ASSERT_EQ(granted, 1u);
        ASSERT(mesh_buffer_budget_release_all(&budget, &lease[0]).ok);
        ASSERT(mesh_buffer_budget_reserve(&budget, &lease[MESH_BUFFER_BUDGET_PEERS_MAX],
            UINT64_MAX, MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            1u, 1u, &granted).ok);
        for (size_t i = 1; i <= MESH_BUFFER_BUDGET_PEERS_MAX; i++)
            ASSERT(mesh_buffer_budget_release_all(&budget, &lease[i]).ok);
        ASSERT(mesh_buffer_budget_release_all(&budget, &interactive).ok);

        ASSERT(mesh_buffer_budget_reserve(&budget, &stale, 0,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED, 1u, 1u, &granted).ok);
        /* Deliberately exercise the outstanding-reservation destroy diagnostic. */
        mesh_buffer_budget_destroy(&budget);
        mesh_buffer_budget_destroy(&budget);
        const struct mesh_buffer_budget_config cfg = { .bulk_limit_bytes = SIZE_MAX };
        ASSERT(mesh_buffer_budget_init(&budget, &cfg).ok);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &lease[0], 0,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_PAIRED,
            1u, 1u, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT(mesh_buffer_budget_reserve(&budget, &lease[0], 0,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED, 1u, 1u, &granted).ok);
        ASSERT(!mesh_buffer_budget_release_all(&budget, &stale).ok);
        ASSERT(mesh_buffer_budget_release_all(&budget, &lease[0]).ok);
        PASS();
    } _test_next:;
    mesh_buffer_budget_destroy(&budget);
    return failures;
}

struct budget_worker {
    struct mesh_buffer_budget *budget;
    zcl_mutex_t *start;
    uint64_t peer;
    struct mesh_buffer_lease lease;
    size_t grant;
    int result;
};

static void *contend(void *arg)
{
    struct budget_worker *worker = arg;
    zcl_mutex_lock(worker->start);
    zcl_mutex_unlock(worker->start);
    worker->result = mesh_buffer_budget_reserve(worker->budget, &worker->lease,
        worker->peer, MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
        1u * MIB, 3u * MIB, &worker->grant).code;
    return NULL;
}

static void *stress(void *arg)
{
    struct budget_worker *worker = arg;
    struct mesh_buffer_budget *budget = worker->budget;
    zcl_mutex_lock(worker->start);
    zcl_mutex_unlock(worker->start);
    for (size_t i = 0; i < STRESS_ROUNDS; i++) {
        struct mesh_buffer_lease from = {0}, to = {0};
        struct mesh_buffer_budget_stats stats = {0};
        size_t granted = 0;
        if (!mesh_buffer_budget_reserve(budget, &from, worker->peer,
                MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED, 256u, 256u, &granted).ok ||
            granted != 256u ||
            !mesh_buffer_budget_transfer(budget, &from, &to, 128u).ok ||
            !mesh_buffer_budget_release_all(budget, &from).ok ||
            !mesh_buffer_budget_stats(budget, &stats).ok ||
            stats.bulk_reserved_bytes < 128u || stats.bulk_reserved_bytes > 1024u ||
            stats.active_leases == 0 || stats.active_leases > 8u ||
            !mesh_buffer_budget_release_all(budget, &to).ok) {
            worker->result = 1;
            break;
        }
    }
    return NULL;
}

static size_t run_workers(struct mesh_buffer_budget *budget,
                          struct budget_worker *workers, size_t count,
                          bool shared_peer, void *(*entry)(void *))
{
    zcl_mutex_t start;
    zcl_mutex_init(&start);
    zcl_mutex_lock(&start);
    size_t started = 0;
    for (; started < count; started++) {
        workers[started].budget = budget;
        workers[started].start = &start;
        workers[started].peer = shared_peer ? 0 : started;
        if (thread_registry_spawn("mesh-budget-test", entry, &workers[started], NULL) != 0)
            break;
    }
    zcl_mutex_unlock(&start);
    const int stragglers = thread_registry_join_all(10);
    if (stragglers)
        thread_registry_join_all_owned();
    zcl_mutex_destroy(&start);
    return stragglers ? 0 : started;
}

static int test_contention(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0};
    struct budget_worker workers[CONTENTION_THREADS] = {0};
    struct mesh_buffer_budget_stats stats = {0};
    size_t sum = 0;

    TEST("32 simultaneous paired reservations stop at exactly 64 MiB") {
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        ASSERT_EQ(run_workers(&budget, workers, CONTENTION_THREADS, false, contend),
                  (size_t)CONTENTION_THREADS);
        for (size_t i = 0; i < CONTENTION_THREADS; i++) {
            sum += workers[i].grant;
            if (workers[i].grant) {
                ASSERT_EQ(workers[i].result, 0);
                ASSERT_EQ(workers[i].grant, workers[i].lease.reserved_bytes);
                ASSERT(workers[i].grant >= 1u * MIB && workers[i].grant <= 3u * MIB);
            } else {
                ASSERT_EQ(workers[i].result, MESH_BUFFER_BUDGET_CAPACITY);
                ASSERT(!workers[i].lease.active);
            }
        }
        ASSERT_EQ(sum, 64u * MIB);
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, sum);
        ASSERT_EQ(stats.bulk_high_water_bytes, sum);
        ASSERT_EQ(stats.active_leases, 22u);
        ASSERT_EQ(stats.grants_full, 21u);
        ASSERT_EQ(stats.grants_partial, 1u);
        ASSERT_EQ(stats.refusals, 10u);
        for (size_t i = 0; i < CONTENTION_THREADS; i++)
            ASSERT(mesh_buffer_budget_release_all(&budget, &workers[i].lease).ok);
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        ASSERT_EQ(stats.active_leases, 0u);
        PASS();
    } _test_next:;
    mesh_buffer_budget_destroy(&budget);
    return failures;
}

static int test_concurrent_handoff(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0};
    struct budget_worker workers[4] = {0};
    struct mesh_buffer_budget_stats stats = {0};

    TEST("concurrent reserve, transfer, snapshot and release for one peer") {
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        ASSERT_EQ(run_workers(&budget, workers, 4, true, stress), 4u);
        for (size_t i = 0; i < 4; i++)
            ASSERT_EQ(workers[i].result, 0);
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.grants_full, 4u * STRESS_ROUNDS);
        ASSERT_EQ(stats.grants_partial, 0u);
        ASSERT_EQ(stats.refusals, 0u);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        ASSERT_EQ(stats.interactive_reserved_bytes, 0u);
        ASSERT_EQ(stats.active_leases, 0u);
        ASSERT(stats.bulk_high_water_bytes >= 256u && stats.bulk_high_water_bytes <= 1024u);
        PASS();
    } _test_next:;
    mesh_buffer_budget_destroy(&budget);
    return failures;
}

static int test_swarm_profile(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0};
    struct mesh_buffer_lease swarm = {0}, other = {0}, interactive = {0};
    const size_t full_response = MESH_BUFFER_BUDGET_SWARM_PEER_MAX;
    size_t granted = 0;

    TEST("swarm admits one full wire response without granting paired capacity") {
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        ASSERT(mesh_buffer_budget_reserve(&budget, &swarm, 7,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_SWARM,
            full_response, full_response, &granted).ok);
        ASSERT_EQ(granted, full_response);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &other, 7,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_SWARM,
            1, 1, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &other, 7,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_UNPAIRED,
            1, 1, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &swarm, 7,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED,
            1, 1, &granted).code, MESH_BUFFER_BUDGET_INVALID);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &interactive, 7,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_SWARM,
            1, 1, &granted).code, MESH_BUFFER_BUDGET_INVALID);
        ASSERT(mesh_buffer_budget_reserve(&budget, &interactive, 7,
            MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_UNPAIRED,
            1, 1, &granted).ok);
        ASSERT(mesh_buffer_budget_reserve(&budget, &other, 8,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_SWARM,
            full_response, full_response, &granted).ok);
        ASSERT(mesh_buffer_budget_release_all(&budget, &other).ok);
        ASSERT(mesh_buffer_budget_transfer(&budget, &swarm, &other, full_response).ok);
        ASSERT(mesh_buffer_budget_release_all(&budget, &other).ok);
        ASSERT(mesh_buffer_budget_release_all(&budget, &interactive).ok);
        struct mesh_buffer_budget_stats stats;
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.active_leases, 0u);
        PASS();
    } _test_next:;
    (void)mesh_buffer_budget_destroy(&budget);
    return failures;
}

static int test_drain(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0};
    struct mesh_buffer_lease lease = {0};
    size_t granted = 0;

    TEST("drain refuses reservations and permits settlement") {
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        ASSERT(mesh_buffer_budget_reserve(&budget, &lease, 1,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_UNPAIRED, 1, 1, &granted).ok);
        ASSERT_EQ(mesh_buffer_budget_begin_drain(&budget), 1u);
        ASSERT_EQ(mesh_buffer_budget_reserve(&budget, &lease, 1,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_UNPAIRED,
            1, 1, &granted).code, MESH_BUFFER_BUDGET_CAPACITY);
        ASSERT(mesh_buffer_budget_release_all(&budget, &lease).ok);
        ASSERT_EQ(mesh_buffer_budget_begin_drain(&budget), 0u);
        mesh_buffer_budget_destroy(&budget);
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        ASSERT(mesh_buffer_budget_reserve(&budget, &lease, 1,
            MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_UNPAIRED, 1, 1, &granted).ok);
        PASS();
    } _test_next:
    if (lease.active)
        (void)mesh_buffer_budget_release_all(&budget, &lease);
    mesh_buffer_budget_destroy(&budget);
    return failures;
}

static int test_window_pressure(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0};
    struct mesh_buffer_stream streams[17] = {0};
    struct mesh_buffer_lease leases[17] = {0}, interactive[4] = {0};
    struct mesh_buffer_window window;
    struct mesh_buffer_budget_stats stats;
    size_t granted;

    TEST("WINDOW tracks peer and global pressure without spending interactive bytes") {
        ASSERT(mesh_buffer_budget_init(&budget, NULL).ok);
        for (size_t i = 0; i < 16; i++) {
            ASSERT(mesh_buffer_budget_window(&budget, &streams[i], &leases[i], i / 4, 1,
                MESH_BUFFER_TIER_PAIRED, SIZE_MAX, true, &window).ok);
            ASSERT_EQ(window.peer_available, (4 - i % 4) * 4u * MIB);
            ASSERT_EQ(window.bulk_available, (16 - i) * 4u * MIB);
            ASSERT_EQ(window.grant, 4u * MIB);
            if (i == 3) {
                ASSERT(mesh_buffer_budget_window(&budget, &streams[16], &leases[16], 0, 1,
                    MESH_BUFFER_TIER_PAIRED, SIZE_MAX, false, &window).ok);
                ASSERT_EQ(window.peer_available, 0u);
                ASSERT_EQ(window.bulk_available, 48u * MIB);
                ASSERT_EQ(window.grant, 0u);
            }
        }
        for (size_t i = 0; i < 4; i++) {
            ASSERT(mesh_buffer_budget_reserve(&budget, &interactive[i], i,
                MESH_BUFFER_CLASS_INTERACTIVE, MESH_BUFFER_TIER_PAIRED, MIB, MIB, &granted).ok);
            ASSERT_EQ(granted, MIB);
        }
        ASSERT(mesh_buffer_budget_release_all(&budget, &leases[15]).ok);
        for (size_t i = 0; i <= 16; i++) {
            ASSERT(mesh_buffer_budget_window(&budget, &streams[16], &leases[16], 4, 1,
                MESH_BUFFER_TIER_PAIRED, SIZE_MAX, false, &window).ok);
            ASSERT_EQ(window.grant, (16 - i) * 256u * KIB);
            ASSERT_EQ(window.bulk_available, window.grant);
            if (i == 16)
                break;
            ASSERT(mesh_buffer_budget_window(&budget, &streams[15], &leases[15], 3, 1,
                MESH_BUFFER_TIER_PAIRED, 256u * KIB, true, &window).ok);
            ASSERT_EQ(window.grant, 256u * KIB);
        }
        ASSERT(mesh_buffer_budget_window(&budget, &streams[16], &leases[16], 4, 1,
            MESH_BUFFER_TIER_PAIRED, SIZE_MAX, true, &window).ok);
        ASSERT_EQ(window.grant, 0u);
        ASSERT(!leases[16].active);
        ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
        ASSERT_EQ(stats.refusals, 1u);
        ASSERT_EQ(stats.grants_full, 20u);
        ASSERT_EQ(stats.grants_partial, 16u);
        ASSERT_EQ(stats.bulk_reserved_bytes, 64u * MIB);
        ASSERT_EQ(stats.interactive_reserved_bytes, 4u * MIB);
        for (size_t i = 0; i < 4; i++) {
            ASSERT_EQ(mesh_buffer_budget_reclaim(&budget, i, 1, NULL), 16u * MIB);
            ASSERT(mesh_buffer_budget_release_all(&budget, &interactive[i]).ok);
        }
        PASS();
    } _test_next:;
    mesh_buffer_budget_destroy(&budget);
    return failures;
}

static int test_window_reclaim(void)
{
    int failures = 0;
    struct mesh_buffer_budget budget = {0};
    const struct mesh_buffer_budget_config config = { .bulk_limit_bytes = 6u * MIB };
    struct mesh_buffer_stream streams[4] = {0};
    struct mesh_buffer_lease leases[4] = {0}, stage = {0}, moved = {0};
    struct mesh_buffer_window window;
    struct mesh_buffer_budget_stats stats;
    size_t granted;

    TEST("abort and revoke split WINDOW leases across repeated saturated epochs") {
        ASSERT(mesh_buffer_budget_init(&budget, &config).ok);
        for (uint64_t epoch = 1; epoch <= STRESS_ROUNDS; epoch++) {
            for (size_t i = 0; i < 4; i++) {
                ASSERT(mesh_buffer_budget_window(&budget, &streams[i], &leases[i], 0,
                    i == 3 ? epoch + 1 : epoch, MESH_BUFFER_TIER_PAIRED,
                    i == 0 ? 3u * MIB : MIB, true, &window).ok);
                ASSERT_EQ(window.grant, i == 0 ? 3u * MIB : MIB);
            }
            ASSERT(mesh_buffer_budget_transfer(&budget, &leases[0], &stage, MIB).ok);
            ASSERT(mesh_buffer_budget_transfer(&budget, &stage, &moved, MIB).ok);
            ASSERT(!mesh_buffer_budget_transfer(&budget, &moved, &leases[1], 1).ok);
            ASSERT(mesh_buffer_budget_release(&budget, &moved, 1).ok);
            ASSERT_EQ(mesh_buffer_budget_reclaim(&budget, 0, epoch + 1, &streams[0]), 0u);
            ASSERT_EQ(mesh_buffer_budget_reclaim(&budget, 1, epoch, NULL), 0u);
            ASSERT_EQ(mesh_buffer_budget_reclaim(&budget, 0, epoch, &streams[0]), 3u * MIB - 1);
            ASSERT(!mesh_buffer_budget_release(&budget, &moved, 1).ok);
            ASSERT_EQ(mesh_buffer_budget_reclaim(&budget, 0, epoch, NULL), 2u * MIB);
            ASSERT_EQ(mesh_buffer_budget_reclaim(&budget, 0, epoch, NULL), 0u);
            ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
            ASSERT_EQ(stats.active_leases, 1u);
            ASSERT_EQ(stats.bulk_reserved_bytes, MIB);
            ASSERT(mesh_buffer_budget_release_all(&budget, &leases[3]).ok);
            ASSERT(mesh_buffer_budget_stats(&budget, &stats).ok);
            ASSERT_EQ(stats.active_leases, 0u);
            ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        }
        ASSERT(mesh_buffer_budget_window(&budget, &streams[0], &leases[0], 0, 1,
            MESH_BUFFER_TIER_PAIRED, SIZE_MAX, true, &window).ok);
        ASSERT(mesh_buffer_budget_transfer(&budget, &leases[0], &stage, MIB).ok);
        ASSERT(!mesh_buffer_budget_reserve(&budget, &leases[0], 0, MESH_BUFFER_CLASS_BULK,
            MESH_BUFFER_TIER_PAIRED, 1, 1, &granted).ok);
        ASSERT(mesh_buffer_budget_window(&budget, &streams[0], &leases[0], 0, 1,
            MESH_BUFFER_TIER_PAIRED, SIZE_MAX, true, &window).ok);
        ASSERT_EQ(window.stream_available, 0u);
        ASSERT_EQ(window.grant, 0u);
        ASSERT_EQ(mesh_buffer_budget_begin_drain(&budget), 2u);
        ASSERT_EQ(mesh_buffer_budget_reclaim(&budget, 0, 1, NULL), 4u * MIB);
        ASSERT_EQ(mesh_buffer_budget_begin_drain(&budget), 0u);
        PASS();
    } _test_next:;
    mesh_buffer_budget_destroy(&budget);
    return failures;
}

int test_mesh_buffer_budget(void)
{
    int failures = 0;
    failures += test_class_isolation();
    failures += test_window_pressure();
    failures += test_window_reclaim();
    failures += test_paired_peer_class_isolation();
    failures += test_swarm_profile();
    failures += test_drain();
    failures += test_growth_and_tiers();
    failures += test_transfer_and_ownership();
    failures += test_peer_slots_and_lifecycle();
    failures += test_contention();
    failures += test_concurrent_handoff();
    printf("=== mesh_buffer_budget: %d failures ===\n", failures);
    return failures;
}
