/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Hash and partitioner suite, included by test_zbake.c after its CHECK macro.
 */
static void check_hex(const uint8_t *d, const char *hex)
{
    char got[ZBK_HASH_LEN * 2 + 1];
    for (int i = 0; i < ZBK_HASH_LEN; ++i)
        snprintf(got + 2 * i, 3, "%02x", d[i]);
    CHECK(strcmp(got, hex) == 0);
}

static void test_sha3(void)
{
    uint8_t d[ZBK_HASH_LEN], long_input[200];
    struct zbk_sha3 s;
    zbk_sha3_init(&s);
    zbk_sha3_final(&s, d);
    check_hex(d, "a7ffc6f8bf1ed76651c14756a061d662"
                 "f580ff4de43b49fa82d80a4b80f8434a");
    zbk_sha3_init(&s);
    zbk_sha3_update(&s, "abc", 3);
    zbk_sha3_final(&s, d);
    check_hex(d, "3a985da74fe225b2045c172d6bd390bd"
                 "855f086e3e9d525b46bfe24511431532");
    memset(long_input, 'a', sizeof long_input); /* crosses the 136-byte rate */
    zbk_sha3_init(&s);
    zbk_sha3_update(&s, long_input, 7);
    zbk_sha3_update(&s, long_input + 7, sizeof long_input - 7);
    zbk_sha3_final(&s, d);
    check_hex(d, "cce34485baf2bf2aca99b94833892a4f"
                 "52896d3d153f7b840cc4f9fe695f1387");
}

static void check_unique(const struct zbk_unit *u, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        for (size_t k = i + 1; k < n; ++k)
            CHECK(memcmp(u[i].unit_id, u[k].unit_id, ZBK_HASH_LEN) != 0);
}

/* Every identity input must move the id of the first tile unit. */
static void test_identity(void)
{
    struct zbk_unit first[UNITS], other[64];
    struct zbk_job j = base_job();
    size_t n = 0, e = 0;
    CHECK(zbk_plan(&j, first, UNITS, &n, &e) == ZBK_OK);
    check_unique(first, n);
    for (int which = 0; which < 6; ++which) {
        j = base_job();
        j.world_root[31] ^= which == 0;
        j.light_cfg_hash[0] ^= which == 1;
        j.integrator_ver += which == 2;
        j.atlas_w += which == 3 ? TILE : 0;
        j.tile_size += which == 4 ? 1 : 0;
        j.spp_per_chunk += which == 5;
        CHECK(zbk_plan(&j, other, 64, &n, &e) == ZBK_OK);
        CHECK(memcmp(first[0].unit_id, other[0].unit_id, ZBK_HASH_LEN) != 0);
    }
}

static void test_ragged_plan(void)
{
    struct zbk_unit u[64];
    struct zbk_job j = base_job();
    size_t n = 0, e = 0;
    j.atlas_w = 9;
    j.atlas_h = 5;
    j.probe_count = 7;
    j.total_samples = 10;
    CHECK(zbk_plan(&j, u, 64, &n, &e) == ZBK_OK);
    CHECK(n == (6 + 3) * 3);
    CHECK(e == (9 * 5 + 7) * 3);
    CHECK(u[n - 1].width == 1 && u[n - 1].sample_count == 2);
    check_unique(u, n);
}

/* One maximal tile holds 2^28 elements, one more than SIZE_MAX / 16 on a
 * 32-bit target, where the offset guard must refuse instead of wrapping. */
static void test_huge_tile_guard(void)
{
    const size_t huge = (size_t)ZBK_MAX_DIM * ZBK_MAX_DIM;
    struct zbk_unit u[1];
    struct zbk_job j = base_job();
    size_t n = 99, e = 99;
    j.atlas_w = j.atlas_h = j.tile_size = ZBK_MAX_DIM;
    j.probe_count = 0;
    j.total_samples = j.spp_per_chunk = 1;
    const enum zbk_status got = zbk_plan(&j, u, 1, &n, &e);
    if (huge > SIZE_MAX / 16) {
        CHECK(got == ZBK_ERR_CAPACITY);
        CHECK(n == 99 && e == 99);
    } else {
        CHECK(got == ZBK_OK);
        CHECK(n == 1 && e == huge);
    }
}

static void test_plan_rejects(void)
{
    struct zbk_unit u[UNITS];
    size_t n = 99, e = 99;
    struct zbk_job bad[6];
    for (int i = 0; i < 6; ++i)
        bad[i] = base_job();
    bad[0].tile_size = 0;
    bad[1].total_samples = 0;
    bad[2].spp_per_chunk = 0;
    bad[3].atlas_h = 0;
    bad[4].probes_per_unit = 0;
    bad[5].atlas_w = bad[5].atlas_h = bad[5].probe_count = 0;
    for (int i = 0; i < 6; ++i)
        CHECK(zbk_plan(&bad[i], u, UNITS, &n, &e) == ZBK_ERR_ARG);
    const struct zbk_job j = base_job();
    CHECK(zbk_plan(&j, u, UNITS - 1, &n, &e) == ZBK_ERR_CAPACITY);
    CHECK(n == 99 && e == 99);
    struct zbk_job huge = base_job();
    huge.atlas_w = huge.atlas_h = ZBK_MAX_DIM;
    huge.tile_size = 1;
    CHECK(zbk_plan(&huge, u, UNITS, &n, &e) == ZBK_ERR_CAPACITY);
}
