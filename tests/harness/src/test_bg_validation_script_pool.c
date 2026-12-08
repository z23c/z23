/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The background script verifier keeps a process-lifetime worker pool.
 * These checks prove a batch above the serial cutoff matches inline
 * verification, a failing item is reported wherever it sits, the spawn
 * count stays put across repeated batches, and shutdown joins the pool
 * so the next batch starts it again.
 */

#include "test/windows_compat.h"
#include "test/test_core.h"
#include "../../../engine/services/src/bg_validation_internal.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "util/safe_alloc.h"

#include <pthread.h>
#include <stdint.h>
#include <string.h>

void bg_validation_scripts_pool_shutdown(void);
uint64_t bg_validation_scripts_pool_spawn_count(void);

enum { POOL_BATCH = 6, POOL_WORKERS = 4, POOL_REPEATS = 60 };

struct pool_batch {
    struct transaction tx;
    struct script_check_item items[POOL_BATCH];
};

struct pool_race {
    struct script_check_item *items;
    bool got;
};

static int pool_batch_open(struct pool_batch *b, int fail_at)
{
    memset(b, 0, sizeof(*b));
    transaction_init(&b->tx);
    b->tx.vin = zcl_calloc(POOL_BATCH, sizeof(*b->tx.vin), "bg_pool_vin");
    if (!b->tx.vin)
        return -1;
    b->tx.num_vin = POOL_BATCH;
    for (unsigned i = 0; i < POOL_BATCH; i++) {
        struct script_check_item *it = &b->items[i];
        it->tx = &b->tx;
        it->input_index = i;
        script_init(&it->script_pub_key);
        if (!script_push_op(&it->script_pub_key,
                            (int)i == fail_at ? OP_FALSE : OP_TRUE))
            return -1;
    }
    return 0;
}

static void pool_batch_close(struct pool_batch *b)
{
    free(b->tx.vin);
    b->tx.vin = NULL;
}

static bool pool_parallel(struct pool_batch *b)
{
    return bg_validation_verify_scripts_parallel(b->items, POOL_BATCH,
                                                 POOL_WORKERS);
}

static bool pool_serial(struct pool_batch *b)
{
    return bg_validation_verify_scripts_parallel(b->items, POOL_BATCH, 1);
}

static void *pool_race_run(void *arg)
{
    struct pool_race *race = arg;
    race->got = bg_validation_verify_scripts_parallel(race->items, POOL_BATCH,
                                                      POOL_WORKERS);
    return NULL;
}

static int test_pool_reuses_workers(void)
{
    int failures = 0;
    TEST("bg_validation script pool: repeated batches reuse workers") {
        struct pool_batch good;
        uint64_t base;
        uint64_t mid;
        int n;

        bg_validation_scripts_pool_shutdown();
        ASSERT(pool_batch_open(&good, -1) == 0);
        base = bg_validation_scripts_pool_spawn_count();
        for (n = 0; n < POOL_REPEATS; n++) {
            ASSERT(pool_parallel(&good));
            ASSERT(pool_serial(&good));
        }
        mid = bg_validation_scripts_pool_spawn_count();
        ASSERT_EQ(mid, base + (uint64_t)POOL_WORKERS);
        for (n = 0; n < POOL_REPEATS; n++)
            ASSERT(pool_parallel(&good));
        ASSERT_EQ(bg_validation_scripts_pool_spawn_count(), mid);
        pool_batch_close(&good);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pool_failure_positions(void)
{
    int failures = 0;
    TEST("bg_validation script pool: first, middle, and last failures") {
        int sites[3];
        int s;
        uint64_t before;
        uint64_t spawns;

        sites[0] = 0;
        sites[1] = POOL_BATCH / 2;
        sites[2] = POOL_BATCH - 1;
        spawns = bg_validation_scripts_pool_spawn_count();
        for (s = 0; s < 3; s++) {
            struct pool_batch bad;
            ASSERT(pool_batch_open(&bad, sites[s]) == 0);
            before = zcl_alloc_failure_count();
            ASSERT(!pool_serial(&bad));
            ASSERT(!pool_parallel(&bad));
            ASSERT_EQ(zcl_alloc_failure_count(), before);
            pool_batch_close(&bad);
        }
        ASSERT_EQ(bg_validation_scripts_pool_spawn_count(), spawns);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pool_edges_stay_serial(void)
{
    int failures = 0;
    TEST("bg_validation script pool: empty and small batches stay serial") {
        struct pool_batch good;
        uint64_t spawns;

        ASSERT(pool_batch_open(&good, -1) == 0);
        spawns = bg_validation_scripts_pool_spawn_count();
        ASSERT(bg_validation_verify_scripts_parallel(NULL, 0, POOL_WORKERS));
        ASSERT(bg_validation_verify_scripts_parallel(good.items, 4, 8));
        ASSERT_EQ(bg_validation_scripts_pool_spawn_count(), spawns);
        pool_batch_close(&good);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pool_concurrent_callers(void)
{
    int failures = 0;
    TEST("bg_validation script pool: concurrent callers keep their results") {
        struct pool_batch good;
        struct pool_batch bad;
        uint64_t spawns;
        int n;

        ASSERT(pool_batch_open(&good, -1) == 0);
        ASSERT(pool_batch_open(&bad, 0) == 0);
        spawns = bg_validation_scripts_pool_spawn_count();
        for (n = 0; n < 20; n++) {
            struct pool_race left = { good.items, false };
            struct pool_race right = { bad.items, true };
            pthread_t a;
            pthread_t b;
            ASSERT(pthread_create(&a, NULL, pool_race_run, &left) == 0);
            ASSERT(pthread_create(&b, NULL, pool_race_run, &right) == 0);
            ASSERT(pthread_join(a, NULL) == 0);
            ASSERT(pthread_join(b, NULL) == 0);
            ASSERT(left.got);
            ASSERT(!right.got);
        }
        ASSERT_EQ(bg_validation_scripts_pool_spawn_count(), spawns);
        pool_batch_close(&good);
        pool_batch_close(&bad);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pool_shutdown_restarts(void)
{
    int failures = 0;
    TEST("bg_validation script pool: shutdown joins and the next call restarts") {
        struct pool_batch good;
        uint64_t before;
        uint64_t after;

        ASSERT(pool_batch_open(&good, -1) == 0);
        before = bg_validation_scripts_pool_spawn_count();
        bg_validation_scripts_pool_shutdown();
        ASSERT_EQ(bg_validation_scripts_pool_spawn_count(), before);
        ASSERT(pool_parallel(&good));
        ASSERT(pool_serial(&good));
        after = bg_validation_scripts_pool_spawn_count();
        ASSERT_EQ(after, before + (uint64_t)POOL_WORKERS);
        bg_validation_scripts_pool_shutdown();
        ASSERT(pool_parallel(&good));
        ASSERT_EQ(bg_validation_scripts_pool_spawn_count(),
                  after + (uint64_t)POOL_WORKERS);
        bg_validation_scripts_pool_shutdown();
        pool_batch_close(&good);
        PASS();
    } _test_next:;
    return failures;
}

int test_bg_validation_script_pool(void)
{
    int failures = 0;

    printf("\n=== bg_validation script pool ===\n");
    failures += test_pool_reuses_workers();
    failures += test_pool_failure_positions();
    failures += test_pool_edges_stay_serial();
    failures += test_pool_concurrent_callers();
    failures += test_pool_shutdown_restarts();
    return failures;
}
