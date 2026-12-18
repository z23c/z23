/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
static struct zprofile_sample sample_us(uint32_t frame)
{
    struct zprofile_sample s = {frame, frame / 2u, frame / 3u, frame * 4u, 3u};
    return s;
}

static void test_profile(void)
{
    struct zprofile_sample store[4];
    struct zprofile_ring ring;
    uint32_t scratch[8];
    struct zprofile_stats stats;
    CHECK(!zprofile_ring_init(NULL, store, 4));
    CHECK(zprofile_ring_init(&ring, store, 4));
    CHECK(!zprofile_ring_stats(&ring, scratch, 8, 10, &stats));

    uint32_t values[] = {5, 1, 9, 3, 7};
    CHECK(zprofile_ring_init(&ring, store, 4));
    for (uint32_t i = 0; i < 4; i++) {
        struct zprofile_sample s = sample_us(values[i]);
        CHECK(zprofile_ring_push(&ring, &s));
    }
    /* Wrap past capacity: drop 5, keep 1,9,3 then push 7 -> 1,9,3,7
     * after one more push of the fifth value overwrites the first. */
    {
        struct zprofile_sample s = sample_us(values[4]);
        CHECK(zprofile_ring_push(&ring, &s));
    }
    CHECK(zprofile_ring_stats(&ring, scratch, 8, 6, &stats));
    /* window 1,9,3,7 sorted 1,3,7,9 */
    CHECK(stats.n == 4);
    CHECK(stats.min_us == 1);
    CHECK(stats.max_us == 9);
    CHECK(stats.mean_us == 5); /* 20/4 */
    CHECK(stats.p50_us == 3);  /* ceil(50*4/100)=2 -> index 1 */
    CHECK(stats.p95_us == 9);  /* ceil(95*4/100)=4 -> index 3 */
    CHECK(stats.p99_us == 9);
    CHECK(stats.budget_exceeded == 2); /* 9 and 7 */

    CHECK(zprofile_ring_init(&ring, store, 3));
    uint32_t wrap[] = {4, 10, 2, 8, 6};
    for (uint32_t i = 0; i < 5; i++) {
        struct zprofile_sample s = sample_us(wrap[i]);
        CHECK(zprofile_ring_push(&ring, &s));
    }
    CHECK(zprofile_ring_stats(&ring, scratch, 8, 7, &stats));
    /* last 3: 2,8,6 sorted 2,6,8 */
    CHECK(stats.n == 3);
    CHECK(stats.min_us == 2);
    CHECK(stats.mean_us == 5); /* 16/3 */
    CHECK(stats.p50_us == 6);
    CHECK(stats.p95_us == 8);
    CHECK(stats.p99_us == 8);
    CHECK(stats.max_us == 8);
    CHECK(stats.budget_exceeded == 1);
    CHECK(!zprofile_ring_stats(&ring, scratch, 2, 7, &stats));

    CHECK(zprofile_ring_init(&ring, store, 1));
    struct zprofile_sample only = sample_us(42);
    CHECK(zprofile_ring_push(&ring, &only));
    CHECK(zprofile_ring_stats(&ring, scratch, 1, 42, &stats));
    CHECK(stats.p50_us == 42 && stats.p95_us == 42 && stats.p99_us == 42);
    CHECK(stats.max_us == 42 && stats.budget_exceeded == 0);

    /* (99 * 50000000 + 99) / 100 = 49500000, index 49499999.
     * The same product wraps in uint32_t. */
    CHECK(zprofile_rank_index(50000000u, 99u) == 49499999u);
    CHECK(zprofile_rank_index(4u, 50u) == 1u);
    CHECK(zprofile_rank_index(0u, 99u) == 0u);

    /* Valid head < cap, capacity not a power of two. Window order is
     * samples[2], [0], [1]. A bitmask of (cap - 1) would collapse those
     * slots; uint64 modulo keeps them distinct. */
    struct zprofile_sample store3[3];
    CHECK(zprofile_ring_init(&ring, store3, 3));
    store3[0] = sample_us(30);
    store3[1] = sample_us(40);
    store3[2] = sample_us(10);
    ring.head = 2;
    ring.count = 3;
    CHECK(ring.head < ring.cap);
    CHECK(zprofile_ring_stats(&ring, scratch, 4, 100, &stats));
    CHECK(stats.n == 3);
    CHECK(stats.min_us == 10);
    CHECK(stats.max_us == 40);
    CHECK(stats.mean_us == 26); /* 80/3 */
    CHECK(stats.p50_us == 30);
    CHECK(stats.p99_us == 40);
}
