/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */

enum { LEASE_TILES = 4, LEASE_SAMPLES = 64, LEASE_WORKERS = 3 };

struct lease_fixture {
    struct zbakeorch_worker workers[LEASE_WORKERS];
    struct zbakeorch_lease leases[LEASE_TILES];
    struct zbakeorch_pool pool;
    struct zbakeorch_work_unit units[LEASE_TILES];
};

static void prepare_lease_fixture(struct lease_fixture *fixture)
{
    const struct zbakeorch_lightmap_cfg cfg = {
        {WORLD, CONFIG, VERSION}, 32u, 8u, 8u, 8u,
        LEASE_SAMPLES, LEASE_SAMPLES
    };
    size_t count;
    assert(zbakeorch_partition_lightmap(&cfg, fixture->units, LEASE_TILES,
                                        &count));
    assert(count == LEASE_TILES);
    fixture->workers[0] = (struct zbakeorch_worker){1u, false, 16u, 0u, 1u, true};
    fixture->workers[1] = (struct zbakeorch_worker){2u, true, 4u, 8192u, 2u, true};
    fixture->workers[2] = (struct zbakeorch_worker){3u, false, 8u, 0u, 1u, true};
    assert(zbakeorch_pool_init(&fixture->pool, fixture->workers, LEASE_WORKERS,
                              fixture->leases, LEASE_TILES, fixture->units,
                              count));
}

static struct zbakeorch_lease expect_assignment(struct lease_fixture *fixture,
                                                size_t tile, uint64_t worker,
                                                uint64_t attempt, uint64_t now)
{
    const struct zbakeorch_lease *lease =
        zbakeorch_pool_assign(&fixture->pool, now, 10u);
    assert(lease == &fixture->leases[tile]);
    assert(lease->state == ZBAKEORCH_LEASED);
    assert(lease->key_digest == zbakeorch_work_key_digest(&fixture->units[tile].key));
    assert(lease->worker_id == worker);
    assert(lease->attempt == attempt);
    assert(lease->lease_expiry_ms == now + 10u);
    return *lease;
}

static uint64_t merge_lease_tile(const struct zbakeorch_work_unit *reference_unit,
                                 const struct zbakeorch_work_unit *leased_unit,
                                 size_t tile)
{
    double radiance[3u * (LEASE_SAMPLES + LEASE_TILES - 1u)];
    fill_values(radiance, LEASE_SAMPLES + LEASE_TILES - 1u);
    const double *values = radiance + tile * 3u;
    struct zbakeorch_shard whole = {*reference_unit, values};
    struct zbakeorch_shard shards[] = {{*leased_unit, values + 17u * 3u},
                                       {*leased_unit, values}};
    shards[0].unit.key.sample_start += 17u;
    shards[0].unit.key.sample_count -= 17u;
    shards[1].unit.key.sample_count = 17u;
    struct zbakeorch_merge_result reference, actual;
    assert(zbakeorch_merge_canonical(&whole, 1u, &reference));
    assert(zbakeorch_merge_canonical(shards, 2u, &actual));
    assert(memcmp(&reference, &actual, sizeof actual) == 0);
    return zbakeorch_merge_digest(&actual);
}

static void complete_lease_tile(struct lease_fixture *fixture, size_t tile,
                                const struct zbakeorch_lease *lease)
{
    uint64_t result = merge_lease_tile(&fixture->units[tile], &lease->unit, tile);
    assert(zbakeorch_pool_complete(&fixture->pool, lease->worker_id,
                                  lease->key_digest, lease->attempt,
                                  lease->lease_expiry_ms - 1u, result));
    assert(fixture->leases[tile].state == ZBAKEORCH_COMPLETED);
    assert(fixture->leases[tile].result_digest == result);
}

static uint64_t lease_tile_digest(const struct lease_fixture *fixture)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < LEASE_TILES; ++i) {
        uint64_t digest = fixture->leases[i].result_digest;
        for (unsigned byte = 0; byte < 8u; ++byte) {
            hash ^= digest & UINT64_C(255);
            hash *= UINT64_C(1099511628211);
            digest >>= 8u;
        }
    }
    return hash;
}

static void test_lease_failover_and_digest(void)
{
    struct lease_fixture fixture = {0};
    prepare_lease_fixture(&fixture);
    struct zbakeorch_lease lost = expect_assignment(&fixture, 0u, 2u, 1u, 100u);
    expect_assignment(&fixture, 1u, 2u, 1u, 100u);
    struct zbakeorch_lease first_cpu = expect_assignment(&fixture, 2u, 1u, 1u, 100u);
    struct zbakeorch_lease cpu = expect_assignment(&fixture, 3u, 3u, 1u, 100u);
    assert(zbakeorch_pool_assign(&fixture.pool, 100u, 10u) == NULL);
    complete_lease_tile(&fixture, 3u, &cpu);

    assert(zbakeorch_pool_worker_disconnect(&fixture.pool, 2u));
    assert(!fixture.workers[1].online);
    assert(fixture.leases[0].state == ZBAKEORCH_PENDING);
    assert(fixture.leases[1].state == ZBAKEORCH_PENDING);
    assert(fixture.leases[2].state == ZBAKEORCH_LEASED);
    cpu = expect_assignment(&fixture, 0u, 3u, 2u, 101u);

    unsigned char snapshot[sizeof fixture];
    memcpy(snapshot, &fixture, sizeof snapshot);
    assert(!zbakeorch_pool_complete(&fixture.pool, lost.worker_id,
                                   lost.key_digest, lost.attempt, 105u, 123u));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(!zbakeorch_pool_complete(&fixture.pool, cpu.worker_id,
                                   cpu.key_digest, lost.attempt, 105u, 123u));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(!zbakeorch_pool_complete(&fixture.pool, lost.worker_id,
                                   cpu.key_digest, cpu.attempt, 105u, 123u));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(zbakeorch_pool_assign(&fixture.pool, 101u, 10u) == NULL);
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);

    complete_lease_tile(&fixture, 2u, &first_cpu);
    struct zbakeorch_lease retry = expect_assignment(&fixture, 1u, 1u, 2u, 102u);
    complete_lease_tile(&fixture, 1u, &retry);
    complete_lease_tile(&fixture, 0u, &cpu);
    assert(lease_tile_digest(&fixture) == UINT64_C(0x6a7398501312c622));
}

static void test_lease_cache_and_dirty(void)
{
    struct lease_fixture fixture = {0};
    prepare_lease_fixture(&fixture);
    uint64_t results[LEASE_TILES];
    for (size_t tile = 0; tile < LEASE_TILES; ++tile) {
        const struct zbakeorch_work_unit *unit = &fixture.units[tile];
        results[tile] = merge_lease_tile(unit, unit, tile);
        assert(zbakeorch_pool_seed_cache(&fixture.pool, fixture.leases[tile].key_digest,
                                        results[tile]));
        assert(fixture.leases[tile].state == ZBAKEORCH_CACHED);
    }
    assert(zbakeorch_pool_assign(&fixture.pool, 100u, 10u) == NULL);

    const struct zbakeorch_aabb dirty = {{8, 0, 0}, {16, 8, 1}};
    uint8_t cells[32u * 8u] = {0};
    const struct zbakeorch_cell_grid grid = {{32u, 8u, 1u}, cells, sizeof cells};
    struct zbakeorch_aabb invalidated;
    assert(zbakeorch_invalidate_cells(&grid, &dirty, 0u,
                                      ZBAKEORCH_COVERAGE_COMPLETE, &invalidated));
    unsigned char snapshot[sizeof fixture.leases];
    memcpy(snapshot, fixture.leases, sizeof snapshot);
    assert(zbakeorch_pool_mark_dirty_tiles(&fixture.pool, &invalidated));
    assert(memcmp(snapshot, fixture.leases, sizeof fixture.leases[0]) == 0);
    assert(memcmp(snapshot + 2u * sizeof fixture.leases[0], &fixture.leases[2],
                  2u * sizeof fixture.leases[0]) == 0);

    struct zbakeorch_lease *lease = &fixture.leases[1];
    assert(lease->state == ZBAKEORCH_PENDING);
    assert(lease->dirty);
    assert(lease->result_digest == 0u);
    memcpy(snapshot, fixture.leases, sizeof snapshot);
    assert(!zbakeorch_pool_seed_cache(&fixture.pool, lease->key_digest, results[1]));
    assert(memcmp(snapshot, fixture.leases, sizeof snapshot) == 0);

    struct zbakeorch_lease first = expect_assignment(&fixture, 1u, 2u, 1u, 101u);
    const uint8_t mask[LEASE_TILES] = {0u, 1u, 0u, 0u};
    assert(zbakeorch_pool_mark_dirty_mask(&fixture.pool, mask, LEASE_TILES));
    assert(lease->state == ZBAKEORCH_PENDING);
    assert(lease->attempt == first.attempt);
    assert(lease->dirty);
    memcpy(snapshot, fixture.leases, sizeof snapshot);
    assert(!zbakeorch_pool_complete(&fixture.pool, first.worker_id,
                                   first.key_digest, first.attempt, 105u, results[1]));
    assert(memcmp(snapshot, fixture.leases, sizeof snapshot) == 0);
    struct zbakeorch_lease retry = expect_assignment(&fixture, 1u, 2u, 2u, 102u);
    complete_lease_tile(&fixture, 1u, &retry);
    assert(!lease->dirty);
    assert(zbakeorch_pool_assign(&fixture.pool, 102u, 10u) == NULL);
    assert(lease_tile_digest(&fixture) == UINT64_C(0x6a7398501312c622));
}

static void test_lease_timeout(void)
{
    struct lease_fixture fixture = {0};
    prepare_lease_fixture(&fixture);
    struct zbakeorch_lease first = expect_assignment(&fixture, 0u, 2u, 1u, 100u);

    unsigned char snapshot[sizeof fixture];
    memcpy(snapshot, &fixture, sizeof snapshot);
    assert(zbakeorch_pool_expire(&fixture.pool, 109u));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(!zbakeorch_pool_complete(&fixture.pool, first.worker_id,
                                   first.key_digest, first.attempt,
                                   first.lease_expiry_ms, 123u));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(zbakeorch_pool_expire(&fixture.pool, 110u));
    assert(fixture.leases[0].state == ZBAKEORCH_PENDING);
    assert(fixture.leases[0].attempt == first.attempt);
    assert(fixture.workers[1].online);
    struct zbakeorch_lease retry = expect_assignment(&fixture, 0u, 2u, 2u, 110u);
    memcpy(snapshot, &fixture, sizeof snapshot);
    assert(!zbakeorch_pool_complete(&fixture.pool, first.worker_id,
                                   first.key_digest, first.attempt, 111u, 123u));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    complete_lease_tile(&fixture, 0u, &retry);
}

static void test_lease_pool_init_rejections(void)
{
    struct lease_fixture fixture = {0};
    prepare_lease_fixture(&fixture);

    unsigned char snapshot[sizeof fixture];
    memcpy(snapshot, &fixture, sizeof snapshot);
    assert(!zbakeorch_pool_init(&fixture.pool, fixture.workers, LEASE_WORKERS,
                               fixture.leases, LEASE_TILES - 1u, fixture.units,
                               LEASE_TILES));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(!zbakeorch_pool_init(&fixture.pool, fixture.workers, LEASE_WORKERS,
                               fixture.leases, SIZE_MAX, fixture.units, LEASE_TILES));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);

    fixture.workers[1].worker_id = fixture.workers[0].worker_id;
    memcpy(snapshot, &fixture, sizeof snapshot);
    assert(!zbakeorch_pool_init(&fixture.pool, fixture.workers, LEASE_WORKERS,
                               fixture.leases, LEASE_TILES, fixture.units,
                               LEASE_TILES));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);

    fixture.workers[1].worker_id = 2u;
    fixture.workers[1].max_inflight = 0u;
    memcpy(snapshot, &fixture, sizeof snapshot);
    assert(!zbakeorch_pool_init(&fixture.pool, fixture.workers, LEASE_WORKERS,
                               fixture.leases, LEASE_TILES, fixture.units,
                               LEASE_TILES));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);

    fixture.workers[1].max_inflight = 2u;
    fixture.units[1] = fixture.units[0];
    memcpy(snapshot, &fixture, sizeof snapshot);
    assert(!zbakeorch_pool_init(&fixture.pool, fixture.workers, LEASE_WORKERS,
                               fixture.leases, LEASE_TILES, fixture.units,
                               LEASE_TILES));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(!zbakeorch_pool_init(&fixture.pool, NULL, LEASE_WORKERS,
                               fixture.leases, LEASE_TILES, fixture.units,
                               LEASE_TILES));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
}

static void test_lease_rejections(void)
{
    struct lease_fixture fixture = {0};
    prepare_lease_fixture(&fixture);
    struct zbakeorch_lease lease = expect_assignment(&fixture, 0u, 2u, 1u, 100u);
    uint64_t unknown = 0u;
    for (size_t i = 0u; i < LEASE_TILES; ++i)
        if (unknown < fixture.leases[i].key_digest)
            unknown = fixture.leases[i].key_digest;
    ++unknown;
    unsigned char snapshot[sizeof fixture];
    memcpy(snapshot, &fixture, sizeof snapshot);
    assert(zbakeorch_pool_assign(&fixture.pool, 100u, 0u) == NULL);
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(zbakeorch_pool_assign(&fixture.pool, UINT64_MAX, 1u) == NULL);
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(!zbakeorch_pool_seed_cache(&fixture.pool, unknown, 0u));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(!zbakeorch_pool_complete(&fixture.pool, lease.worker_id, unknown,
                                   lease.attempt, 105u, 0u));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(!zbakeorch_pool_mark_dirty_tiles(&fixture.pool, NULL));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
    assert(!zbakeorch_pool_worker_disconnect(&fixture.pool, UINT64_MAX));
    assert(memcmp(snapshot, &fixture, sizeof snapshot) == 0);
}
