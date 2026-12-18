#include "zcellmesh/zcellmesh.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(1); \
    } \
} while (0)

static zcm_config config(void)
{
    zcm_config cfg = {
        .cell_size_m = 64.0, .halo_width_m = 8.0,
        .lease_duration_ms = 100, .split_load = 100,
        .merge_load = 20, .advice_windows = 3
    };
    return cfg;
}

static bool cell_is(zcm_cell cell, int64_t x, int64_t y, int64_t z)
{
    return cell.cx == x && cell.cy == y && cell.cz == z;
}

static void test_world_mapping(void)
{
    zcm_config cfg = config();
    zcm_cell cell = {7, 8, 9};
    CHECK(zcm_world_to_cell(&cfg, 0.0, 63.999, 64.0, &cell));
    CHECK(cell_is(cell, 0, 0, 1));
    CHECK(zcm_world_to_cell(&cfg, -0.001, -64.0, -64.001, &cell));
    CHECK(cell_is(cell, -1, -1, -2));
    CHECK(zcm_world_to_cell(&cfg, -128.0, -0.0, 1024.0, &cell));
    CHECK(cell_is(cell, -2, 0, 16));
    CHECK(!zcm_world_to_cell(&cfg, NAN, 0.0, 0.0, &cell));
    CHECK(cell_is(cell, -2, 0, 16));
    CHECK(!zcm_world_to_cell(&cfg, INFINITY, 0.0, 0.0, &cell));
    CHECK(!zcm_world_to_cell(&cfg, DBL_MAX, 0.0, 0.0, &cell));
    CHECK(!zcm_world_to_cell(NULL, 0.0, 0.0, 0.0, &cell));
    CHECK(!zcm_world_to_cell(&cfg, 0.0, 0.0, 0.0, NULL));
    cfg.cell_size_m = 0.0;
    CHECK(!zcm_world_to_cell(&cfg, 0.0, 0.0, 0.0, &cell));
    cfg = config();
    cfg.halo_width_m = -1.0;
    CHECK(!zcm_world_to_cell(&cfg, 0.0, 0.0, 0.0, &cell));
    cfg.halo_width_m = 33.0;
    CHECK(!zcm_world_to_cell(&cfg, 0.0, 0.0, 0.0, &cell));
}

static void test_exact_mapping(void)
{
    zcm_config cfg = config();
    zcm_cell cell;
    CHECK(zcm_world_to_cell(&cfg, -DBL_TRUE_MIN, 0, 0, &cell));
    CHECK(cell.cx == -1);
    cfg.cell_size_m = 3;
    cfg.halo_width_m = 1;
    CHECK(zcm_world_to_cell(&cfg, 0x1p63, -0x1p63, -3, &cell));
    CHECK(cell_is(cell, INT64_MAX / 3, -1 - INT64_MAX / 3, -1));
    cfg.cell_size_m = 1;
    cfg.halo_width_m = 0;
    CHECK(zcm_world_to_cell(&cfg, -0x1p63, 0, 0, &cell));
    CHECK(cell.cx == INT64_MIN);
    CHECK(!zcm_world_to_cell(&cfg, 0x1p63, 0, 0, &cell));
    cfg.cell_size_m = DBL_TRUE_MIN;
    CHECK(!zcm_world_to_cell(&cfg, DBL_MAX, 0, 0, &cell));
}

static bool has_cell(const zcm_cell *cells, size_t count, zcm_cell wanted)
{
    for (size_t i = 0; i < count; i++)
        if (cell_is(cells[i], wanted.cx, wanted.cy, wanted.cz))
            return true;
    return false;
}

static size_t halo_at(const zcm_config *cfg, double x, double y, double z,
                      zcm_cell *cells)
{
    size_t count = 99;
    CHECK(zcm_halo_neighbors(cfg, x, y, z, cells, ZCM_HALO_CAPACITY,
                             &count) == ZCM_OK);
    CHECK(count <= ZCM_HALO_CAPACITY);
    return count;
}

static void test_halo_shapes(void)
{
    zcm_config cfg = config();
    zcm_cell cells[ZCM_HALO_CAPACITY];
    CHECK(halo_at(&cfg, 32.0, 32.0, 32.0, cells) == 0);
    CHECK(halo_at(&cfg, 63.0, 32.0, 32.0, cells) == 1);
    CHECK(cell_is(cells[0], 1, 0, 0));
    CHECK(halo_at(&cfg, -0.1, 32.0, 32.0, cells) == 1);
    CHECK(cell_is(cells[0], 0, 0, 0));
    CHECK(halo_at(&cfg, 0.0, 0.0, 32.0, cells) == 3);
    CHECK(has_cell(cells, 3, (zcm_cell){-1, 0, 0}));
    CHECK(has_cell(cells, 3, (zcm_cell){0, -1, 0}));
    CHECK(has_cell(cells, 3, (zcm_cell){-1, -1, 0}));
    size_t count = halo_at(&cfg, 0.0, 0.0, 0.0, cells);
    CHECK(count == 7);
    CHECK(!has_cell(cells, count, (zcm_cell){0, 0, 0}));
    for (size_t i = 0; i < count; i++)
        CHECK(cells[i].cx <= 0 && cells[i].cy <= 0 && cells[i].cz <= 0);
    count = halo_at(&cfg, 63.0, 63.0, 63.0, cells);
    CHECK(count == 7);
    CHECK(has_cell(cells, count, (zcm_cell){1, 1, 1}));
    cfg.halo_width_m = 0.0;
    CHECK(halo_at(&cfg, 0.0, 0.0, 0.0, cells) == 0);
}

static void test_strict_halo(void)
{
    zcm_config cfg = config();
    zcm_cell cells[ZCM_HALO_CAPACITY];
    cfg.cell_size_m = 10;
    cfg.halo_width_m = 1;
    CHECK(halo_at(&cfg, 11, -11, 19, cells) == 0);
    CHECK(halo_at(&cfg, -DBL_TRUE_MIN, 5, 5, cells) == 1);
    CHECK(cell_is(cells[0], 0, 0, 0));
    cfg.cell_size_m = 3 * DBL_TRUE_MIN;
    cfg.halo_width_m = 2 * DBL_TRUE_MIN;
    size_t count;
    CHECK(zcm_halo_neighbors(&cfg, 0, 0, 0, cells, 7, &count) == ZCM_INVALID);
}

static void test_halo_guards(void)
{
    zcm_config cfg = config();
    zcm_cell cells[ZCM_HALO_CAPACITY];
    size_t count = 0;
    CHECK(zcm_halo_neighbors(&cfg, 0.0, 0.0, 0.0, cells, 0,
                             &count) == ZCM_FULL);
    CHECK(count == 7);
    CHECK(zcm_halo_neighbors(&cfg, NAN, 0.0, 0.0, cells, 7,
                             &count) == ZCM_INVALID);
    CHECK(count == 0);
    CHECK(zcm_halo_neighbors(NULL, 0.0, 0.0, 0.0, cells, 7,
                             &count) == ZCM_INVALID);
    CHECK(zcm_halo_neighbors(&cfg, 0.0, 0.0, 0.0, NULL, 7,
                             &count) == ZCM_INVALID);
    CHECK(zcm_halo_neighbors(&cfg, 0.0, 0.0, 0.0, cells, 7,
                             NULL) == ZCM_INVALID);
}

static uint64_t shuffle_state = 0x9e3779b97f4a7c15ull;
static uint64_t next_random(void)
{
    shuffle_state ^= shuffle_state << 13;
    shuffle_state ^= shuffle_state >> 7;
    shuffle_state ^= shuffle_state << 17;
    return shuffle_state;
}

static void shuffle_peers(zcm_peer *peers, size_t count)
{
    for (size_t i = count; i > 1; i--) {
        size_t other = (size_t)(next_random() % i);
        zcm_peer temporary = peers[i - 1];
        peers[i - 1] = peers[other];
        peers[other] = temporary;
    }
}

static void test_election_consensus(void)
{
    const zcm_peer original[] = {
        {11, 100, 20}, {22, 250, 15}, {33, 250, 15},
        {44, 0, 1}, {55, 80, 5}, {0, 999, 1}
    };
    const size_t count = sizeof original / sizeof original[0];
    zcm_cell cell = {-7, 19, 23};
    uint64_t expected = 0;
    CHECK(zcm_elect_authority(cell, original, count, &expected));
    CHECK(expected != 0 && expected != 44);
    for (unsigned round = 0; round < 256; round++) {
        zcm_peer shuffled[sizeof original / sizeof original[0]];
        memcpy(shuffled, original, sizeof original);
        shuffle_peers(shuffled, count);
        uint64_t elected = 0;
        CHECK(zcm_elect_authority(cell, shuffled, count, &elected));
        CHECK(elected == expected);
    }
    zcm_peer weighted[] = {{1, UINT32_MAX, 0}, {2, 1, UINT32_MAX}};
    CHECK(zcm_elect_authority(cell, weighted, 2, &expected));
    CHECK(expected == 1);
    const zcm_peer known[] = {{101, 100, 12}, {202, 240, 18}, {303, 180, 8}};
    CHECK(zcm_elect_authority((zcm_cell){0, 0, -1}, known, 3, &expected));
    CHECK(expected == 303);
}

static void test_election_guards(void)
{
    zcm_peer empty[] = {{0, 100, 1}, {2, 0, 1}};
    uint64_t elected = 777;
    zcm_cell cell = {0, 0, 0};
    CHECK(!zcm_elect_authority(cell, empty, 2, &elected));
    CHECK(elected == 777);
    CHECK(!zcm_elect_authority(cell, NULL, 0, &elected));
    CHECK(!zcm_elect_authority(cell, NULL, 1, &elected));
    CHECK(!zcm_elect_authority(cell, empty, 2, NULL));
}

static void test_leases(void)
{
    zcm_config cfg = config();
    zcm_peer peers[] = {{10, 100, 10}, {20, 200, 10}, {30, 150, 5}};
    zcm_cell cell = {4, 5, 6};
    zcm_lease lease = {0};
    CHECK(!zcm_lease_is_active(&lease, 1000));
    CHECK(zcm_lease_promote(&lease, &cfg, cell, peers, 3, 1000) == ZCM_OK);
    CHECK(lease.epoch == 1 && lease.expires_at_ms == 1100);
    CHECK(zcm_lease_is_active(&lease, 1099));
    uint64_t old = lease.authority_id;
    CHECK(zcm_lease_renew(&lease, &cfg, old + 1, 1050) == ZCM_STALE);
    CHECK(lease.expires_at_ms == 1100);
    CHECK(zcm_lease_renew(&lease, &cfg, old, 1050) == ZCM_OK);
    CHECK(lease.expires_at_ms == 1150);
    CHECK(zcm_lease_promote(&lease, &cfg, cell, peers, 3, 1149) == ZCM_STATE);
    CHECK(zcm_lease_renew(&lease, &cfg, old, 1150) == ZCM_EXPIRED);
    zcm_peer only_old[] = {{old, 100, 1}};
    unsigned char before[sizeof lease];
    memcpy(before, &lease, sizeof lease);
    CHECK(zcm_lease_promote(&lease, &cfg, cell, only_old, 1,
                            1150) == ZCM_NO_AUTHORITY);
    CHECK(memcmp(before, &lease, sizeof lease) == 0);
    CHECK(zcm_lease_promote(&lease, &cfg, cell, peers, 3, 1150) == ZCM_OK);
    CHECK(lease.epoch == 2 && lease.authority_id != old);
    CHECK(lease.expires_at_ms == 1250);
}

static void test_lease_guards(void)
{
    zcm_config cfg = config();
    zcm_peer peer = {1, 1, 1};
    zcm_cell cell = {0};
    zcm_lease lease = {0};
    CHECK(!zcm_lease_is_active(NULL, 0));
    CHECK(zcm_lease_renew(NULL, &cfg, 1, 0) == ZCM_INVALID);
    CHECK(zcm_lease_promote(NULL, &cfg, cell, &peer, 1, 0) == ZCM_INVALID);
    cfg.lease_duration_ms = 0;
    CHECK(zcm_lease_promote(&lease, &cfg, cell, &peer, 1, 0) == ZCM_INVALID);
    cfg = config();
    CHECK(zcm_lease_promote(&lease, &cfg, cell, &peer, 1,
                            UINT64_MAX) == ZCM_INVALID);
    lease.epoch = UINT64_MAX;
    CHECK(zcm_lease_promote(&lease, &cfg, cell, &peer, 1, 0) == ZCM_INVALID);
}

static zcm_advice advice_at(const zcm_config *cfg, zcm_load_state *state,
                            uint32_t entities)
{
    zcm_advice advice = ZCM_ADVICE_HOLD;
    CHECK(zcm_cell_advice(cfg, state, entities, &advice) == ZCM_OK);
    return advice;
}

static void test_load_hysteresis(void)
{
    zcm_config cfg = config();
    zcm_load_state state = {0};
    CHECK(advice_at(&cfg, &state, 100) == ZCM_ADVICE_HOLD);
    CHECK(advice_at(&cfg, &state, 140) == ZCM_ADVICE_HOLD);
    CHECK(advice_at(&cfg, &state, 120) == ZCM_ADVICE_SPLIT);
    CHECK(advice_at(&cfg, &state, 500) == ZCM_ADVICE_SPLIT);
    CHECK(advice_at(&cfg, &state, 60) == ZCM_ADVICE_HOLD);
    CHECK(advice_at(&cfg, &state, 130) == ZCM_ADVICE_HOLD);
    CHECK(advice_at(&cfg, &state, 20) == ZCM_ADVICE_HOLD);
    CHECK(advice_at(&cfg, &state, 10) == ZCM_ADVICE_HOLD);
    CHECK(advice_at(&cfg, &state, 0) == ZCM_ADVICE_MERGE);
    CHECK(advice_at(&cfg, &state, 21) == ZCM_ADVICE_HOLD);
    CHECK(advice_at(&cfg, &state, 0) == ZCM_ADVICE_HOLD);
    cfg.split_load = cfg.merge_load;
    zcm_advice advice;
    CHECK(zcm_cell_advice(&cfg, &state, 0, &advice) == ZCM_INVALID);
    CHECK(zcm_cell_advice(&cfg, NULL, 0, &advice) == ZCM_INVALID);
    CHECK(zcm_cell_advice(&cfg, &state, 0, NULL) == ZCM_INVALID);
}

static void check_owner(const zcm_handoff *handoff, zcm_cell expected)
{
    zcm_cell owner = {99, 99, 99};
    CHECK(zcm_handoff_owner(handoff, &owner));
    CHECK(cell_is(owner, expected.cx, expected.cy, expected.cz));
}

static void test_handoff_commit(void)
{
    zcm_cell from = {0, 0, 0}, to = {1, 0, 0}, next = {2, 0, 0};
    zcm_handoff handoff = {0};
    zcm_cell owner;
    CHECK(!zcm_handoff_owner(&handoff, &owner));
    CHECK(zcm_handoff_begin(&handoff, 42, from, to, 1) == ZCM_OK);
    CHECK(handoff.state == ZCM_HANDOFF_PREPARED);
    check_owner(&handoff, from);
    CHECK(zcm_handoff_begin(&handoff, 42, from, to, 1) == ZCM_STALE);
    CHECK(zcm_handoff_begin(&handoff, 42, from, to, 2) == ZCM_STATE);
    CHECK(zcm_handoff_commit(&handoff, 1) == ZCM_STATE);
    CHECK(zcm_handoff_ack(&handoff, 0) == ZCM_STALE);
    CHECK(zcm_handoff_ack(&handoff, 2) == ZCM_STALE);
    CHECK(zcm_handoff_ack(&handoff, 1) == ZCM_OK);
    CHECK(handoff.state == ZCM_HANDOFF_ACKED);
    check_owner(&handoff, from);
    CHECK(zcm_handoff_ack(&handoff, 1) == ZCM_STATE);
    CHECK(zcm_handoff_commit(&handoff, 0) == ZCM_STALE);
    CHECK(zcm_handoff_commit(&handoff, 1) == ZCM_OK);
    CHECK(handoff.state == ZCM_HANDOFF_COMMITTED);
    check_owner(&handoff, to);
    CHECK(zcm_handoff_commit(&handoff, 1) == ZCM_STATE);
    CHECK(zcm_handoff_abort(&handoff, 1) == ZCM_STATE);
    CHECK(zcm_handoff_begin(&handoff, 42, to, next, 1) == ZCM_STALE);
    check_owner(&handoff, to);
    CHECK(zcm_handoff_begin(&handoff, 42, to, next, 2) == ZCM_OK);
    check_owner(&handoff, to);
}

static void test_handoff_abort(void)
{
    zcm_cell from = {-1, 2, 3}, to = {0, 2, 3};
    zcm_handoff handoff = {0};
    CHECK(zcm_handoff_begin(&handoff, 9, from, to, 7) == ZCM_OK);
    zcm_handoff prepared = handoff;
    CHECK(zcm_handoff_abort(&prepared, 7) == ZCM_OK);
    CHECK(prepared.state == ZCM_HANDOFF_ABORTED);
    check_owner(&prepared, from);
    CHECK(zcm_handoff_ack(&handoff, 7) == ZCM_OK);
    CHECK(zcm_handoff_abort(&handoff, 7) == ZCM_OK);
    CHECK(handoff.state == ZCM_HANDOFF_ABORTED);
    check_owner(&handoff, from);
    CHECK(zcm_handoff_abort(&handoff, 7) == ZCM_STATE);
    CHECK(zcm_handoff_begin(&handoff, 10, from, to, 8) == ZCM_INVALID);
    CHECK(zcm_handoff_begin(&handoff, 9, from, from, 8) == ZCM_INVALID);
    CHECK(zcm_handoff_begin(&handoff, 0, from, to, 8) == ZCM_INVALID);
}

static void test_handoff_continuity(void)
{
    zcm_cell a = {0}, b = {1, 0, 0};
    zcm_handoff h = {0};
    CHECK(zcm_handoff_begin(&h, 1, a, b, 1) == ZCM_OK);
    CHECK(zcm_handoff_abort(&h, 1) == ZCM_OK);
    CHECK(zcm_handoff_begin(&h, 1, b, a, 2) == ZCM_STATE);
    check_owner(&h, a);
    CHECK(zcm_handoff_begin(&h, 1, a, b, 2) == ZCM_OK);
    CHECK(zcm_handoff_ack(&h, 2) == ZCM_OK);
    CHECK(zcm_handoff_commit(&h, 2) == ZCM_OK);
    CHECK(zcm_handoff_begin(&h, 1, a, b, 3) == ZCM_STATE);
    check_owner(&h, b);
    CHECK(zcm_handoff_begin(&h, 1, b, a, UINT64_MAX) == ZCM_OK);
    CHECK(zcm_handoff_abort(&h, 2) == ZCM_STALE);
    CHECK(zcm_handoff_ack(&h, UINT64_MAX) == ZCM_OK);
    CHECK(zcm_handoff_commit(&h, UINT64_MAX) == ZCM_OK);
    CHECK(zcm_handoff_begin(&h, 1, a, b, 1) == ZCM_STALE);
}

static void test_handoff_null_guards(void)
{
    zcm_cell from = {0}, to = {1, 0, 0};
    zcm_handoff handoff = {0};
    CHECK(zcm_handoff_begin(NULL, 1, from, to, 1) == ZCM_INVALID);
    CHECK(zcm_handoff_ack(NULL, 1) == ZCM_INVALID);
    CHECK(zcm_handoff_commit(NULL, 1) == ZCM_INVALID);
    CHECK(zcm_handoff_abort(NULL, 1) == ZCM_INVALID);
    CHECK(!zcm_handoff_owner(NULL, &from));
    CHECK(!zcm_handoff_owner(&handoff, NULL));
}

int main(void)
{
    test_world_mapping();
    test_exact_mapping();
    test_strict_halo();
    test_handoff_continuity();
    test_halo_shapes();
    test_halo_guards();
    test_election_consensus();
    test_election_guards();
    test_leases();
    test_lease_guards();
    test_load_hysteresis();
    test_handoff_commit();
    test_handoff_abort();
    test_handoff_null_guards();
    puts("test_zcellmesh: all groups passed (mapping halo election lease advice handoff guards)");
    return 0;
}
