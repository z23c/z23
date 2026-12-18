/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zworldcell/zworldcell.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zwc_config configuration(uint64_t ram, uint64_t vram)
{
    return (zwc_config){ram, vram, 1.0, 1.0};
}

static void initialize(zwc_manager *manager, zwc_cell *cells, size_t capacity,
                       uint64_t ram, uint64_t vram)
{
    assert(zwc_manager_init(manager, cells, capacity,
                            configuration(ram, vram)) == ZWC_OK);
}

static size_t load_cell(zwc_manager *manager, zwc_coord coord,
                        uint64_t ram, uint64_t vram)
{
    size_t index;
    assert(zwc_request(manager, coord, ram, vram, &index) == ZWC_OK);
    assert(manager->cells[index].state == ZWC_PREFETCHING);
    assert(zwc_begin_load(manager, index) == ZWC_OK);
    assert(manager->cells[index].state == ZWC_LOADING);
    assert(zwc_finish_load(manager, index) == ZWC_OK);
    assert(manager->cells[index].state == ZWC_RESIDENT);
    return index;
}

static void drain(zwc_manager *manager, unsigned *flushes, unsigned *evictions)
{
    for (;;) {
        size_t index;
        zwc_status status = zwc_next_flush(manager, &index);
        if (status == ZWC_ERR_NOT_FOUND) break;
        assert(status == ZWC_OK);
        assert(manager->cells[index].state == ZWC_EVICTING);
        assert(manager->cells[index].dirty && manager->cells[index].flush_pending);
        assert(zwc_finish_eviction(manager, index) == ZWC_ERR_FLUSH_PENDING);
        assert(zwc_finish_flush(manager, index) == ZWC_OK);
        ++*flushes;
        ++*evictions;
    }
    for (size_t i = 0; i < manager->capacity; ++i)
        if (manager->cells[i].state == ZWC_EVICTING) {
            assert(zwc_finish_eviction(manager, i) == ZWC_OK);
            ++*evictions;
        }
}

static void check_manager(const zwc_manager *manager, zwc_coord active)
{
    unsigned active_count = 0;
    assert(manager->ram_used <= manager->config.ram_budget);
    assert(manager->vram_used <= manager->config.vram_budget);
    for (size_t i = 0; i < manager->capacity; ++i)
        if (manager->cells[i].state == ZWC_ACTIVE) {
            ++active_count;
            assert(manager->cells[i].coord.x == active.x &&
                   manager->cells[i].coord.y == active.y &&
                   manager->cells[i].coord.z == active.z);
        }
    assert(active_count == 1);
}

static size_t ensure_resident(zwc_manager *manager, zwc_coord coord,
                              unsigned *loads, unsigned *flushes,
                              unsigned *evictions, zwc_coord active)
{
    size_t index = zwc_find(manager, coord);
    zwc_status status;
    if (index != ZWC_NPOS) return index;
    status = zwc_request(manager, coord, 10, 15, &index);
    if (status == ZWC_ERR_BUDGET) {
        assert(zwc_make_room(manager, 10, 15) == ZWC_OK);
        check_manager(manager, active);
        drain(manager, flushes, evictions);
        check_manager(manager, active);
        assert(zwc_request(manager, coord, 10, 15, &index) == ZWC_OK);
    } else {
        assert(status == ZWC_OK);
    }
    assert(zwc_begin_load(manager, index) == ZWC_OK);
    assert(zwc_finish_load(manager, index) == ZWC_OK);
    ++*loads;
    return index;
}

static void test_traversal(unsigned *visited_out, unsigned *flushes_out)
{
    zwc_cell cells[4];
    zwc_manager manager;
    size_t previous = ZWC_NPOS;
    unsigned visited = 0, loads = 0, flushes = 0, evictions = 0;
    initialize(&manager, cells, 4, 35, 50);
    for (int32_t step = 0; step < 160; ++step) {
        zwc_coord current = {step, step / 50, step / 100};
        zwc_coord ahead = {step + 1, (step + 1) / 50, (step + 1) / 100};
        zwc_vec3 position = {step + 0.25, step / 50 + 0.25,
                             step / 100 + 0.25};
        size_t index;
        assert(zwc_set_player(&manager, position,
                              (zwc_vec3){1.0, 0.02, 0.01}) == ZWC_OK);
        if (previous != ZWC_NPOS) {
            assert(zwc_begin_deactivate(&manager, previous) == ZWC_OK);
            assert(cells[previous].state == ZWC_DEACTIVATING);
            assert(zwc_finish_deactivate(&manager, previous) == ZWC_OK);
        }
        index = ensure_resident(&manager, current, &loads, &flushes,
                                &evictions, current);
        assert(zwc_activate(&manager, index) == ZWC_OK);
        assert(zwc_set_dirty(&manager, index, true) == ZWC_OK);
        previous = index;
        check_manager(&manager, current);
        (void)ensure_resident(&manager, ahead, &loads, &flushes,
                              &evictions, current);
        check_manager(&manager, current);
        ++visited;
    }
    assert(visited == 160 && loads == 161);
    assert(flushes >= 150 && evictions >= 150);
    assert(zwc_find(&manager, (zwc_coord){0, 0, 0}) == ZWC_NPOS);
    *visited_out = visited;
    *flushes_out = flushes;
}

static void test_prefetch(void)
{
    zwc_cell cells[8];
    zwc_manager manager;
    zwc_coord candidates[5] = {
        {-4, 0, 0}, {1, 0, 0}, {5, 0, 0}, {1, 4, 0}, {2, 0, 1}
    };
    size_t order[5];
    const size_t moving[5] = {1, 4, 2, 0, 3};
    const size_t still[5] = {1, 4, 0, 3, 2};
    initialize(&manager, cells, 8, 100, 100);
    manager.config.cell_size = 2.0;
    assert(zwc_set_player(&manager, (zwc_vec3){0},
                          (zwc_vec3){2, 0, 0}) == ZWC_OK);
    assert(zwc_prefetch_order(&manager, candidates, 5, order, 5) == ZWC_OK);
    for (size_t i = 0; i < 5; ++i) assert(order[i] == moving[i]);
    assert(zwc_set_player(&manager, (zwc_vec3){0}, (zwc_vec3){0}) == ZWC_OK);
    assert(zwc_prefetch_order(&manager, candidates, 5, order, 5) == ZWC_OK);
    for (size_t i = 0; i < 5; ++i) assert(order[i] == still[i]);
    assert(zwc_prefetch_order(&manager, candidates, 5, order, 4) ==
           ZWC_ERR_CAPACITY);
    assert(zwc_prefetch_order(&manager, NULL, 0, NULL, 0) == ZWC_OK);
    assert(zwc_prefetch_order(&manager, NULL, 1, order, 5) == ZWC_ERR_INVALID);
    assert(zwc_prefetch_order(&manager, candidates, 1, NULL, 5) ==
           ZWC_ERR_INVALID);
    assert(zwc_prefetch_order(&manager, candidates, 5,
                              (size_t *)(void *)candidates, 5) == ZWC_ERR_INVALID);
    assert(zwc_prefetch_order(&manager, candidates, 1,
                              (size_t *)(void *)&manager, 1) == ZWC_ERR_INVALID);
}

static void test_persistence_and_protection(void)
{
    zwc_cell cells[3];
    zwc_manager manager;
    size_t a, b, c, index;
    initialize(&manager, cells, 3, 100, 100);
    a = load_cell(&manager, (zwc_coord){1, 2, 3}, 10, 10);
    b = load_cell(&manager, (zwc_coord){4, 5, 6}, 20, 20);
    assert(zwc_set_dirty(&manager, a, true) == ZWC_OK);
    assert(zwc_set_dirty(&manager, b, true) == ZWC_OK);
    assert(zwc_evict_cell(&manager, a) == ZWC_OK);
    assert(zwc_evict_cell(&manager, b) == ZWC_OK);
    assert(manager.ram_used == 30 && manager.vram_used == 30);
    assert(zwc_next_flush(&manager, &index) == ZWC_OK && index == a);
    assert(zwc_finish_eviction(&manager, a) == ZWC_ERR_FLUSH_PENDING);
    assert(cells[a].state == ZWC_EVICTING && manager.ram_used == 30);
    assert(zwc_finish_flush(&manager, a) == ZWC_OK);
    assert(cells[a].state == ZWC_UNLOADED && manager.ram_used == 20);
    assert(zwc_next_flush(&manager, &index) == ZWC_OK && index == b);
    assert(zwc_finish_flush(&manager, b) == ZWC_OK);
    assert(manager.ram_used == 0 && manager.vram_used == 0);
    assert(zwc_next_flush(&manager, &index) == ZWC_ERR_NOT_FOUND);
    c = load_cell(&manager, (zwc_coord){7, 8, 9}, 5, 5);
    assert(zwc_activate(&manager, c) == ZWC_OK);
    assert(zwc_evict_cell(&manager, c) == ZWC_ERR_PROTECTED);
    assert(zwc_begin_deactivate(&manager, c) == ZWC_OK);
    assert(zwc_finish_deactivate(&manager, c) == ZWC_OK);
    assert(zwc_set_pinned(&manager, c, true) == ZWC_OK);
    assert(zwc_evict_cell(&manager, c) == ZWC_ERR_PROTECTED);
    assert(zwc_make_room(&manager, 100, 0) == ZWC_ERR_BUDGET);
    assert(cells[c].state == ZWC_RESIDENT && cells[c].pinned);
    assert(zwc_set_pinned(&manager, c, false) == ZWC_OK);
    assert(zwc_make_room(&manager, 100, 0) == ZWC_OK);
    assert(zwc_finish_eviction(&manager, c) == ZWC_OK);
}

static void test_eviction_order(void)
{
    zwc_cell cells[3];
    zwc_manager manager;
    size_t near, middle, far, replacement;
    initialize(&manager, cells, 3, 30, 30);
    near = load_cell(&manager, (zwc_coord){1, 0, 0}, 10, 10);
    middle = load_cell(&manager, (zwc_coord){4, 0, 0}, 10, 10);
    far = load_cell(&manager, (zwc_coord){9, 0, 0}, 10, 10);
    /* Force equal recency to exercise the distance tie-break. */
    cells[near].last_used = cells[middle].last_used = cells[far].last_used;
    assert(zwc_set_player(&manager, (zwc_vec3){0}, (zwc_vec3){0}) == ZWC_OK);
    assert(zwc_make_room(&manager, 1, 0) == ZWC_OK);
    assert(cells[far].state == ZWC_EVICTING);
    assert(cells[near].state == ZWC_RESIDENT &&
           cells[middle].state == ZWC_RESIDENT);
    assert(zwc_finish_eviction(&manager, far) == ZWC_OK);
    replacement = load_cell(&manager, (zwc_coord){8, 0, 0}, 10, 10);
    assert(zwc_touch(&manager, near) == ZWC_OK);
    assert(zwc_touch(&manager, middle) == ZWC_OK);
    assert(zwc_touch(&manager, replacement) == ZWC_OK);
    assert(zwc_make_room(&manager, 1, 0) == ZWC_OK);
    assert(cells[near].state == ZWC_EVICTING);
    assert(cells[middle].state == ZWC_RESIDENT &&
           cells[replacement].state == ZWC_RESIDENT);
    assert(zwc_finish_eviction(&manager, near) == ZWC_OK);
    assert(zwc_set_dirty(&manager, middle, true) == ZWC_OK);
    assert(zwc_set_dirty(&manager, replacement, true) == ZWC_OK);
    assert(zwc_evict_cell(&manager, middle) == ZWC_OK);
    assert(zwc_evict_cell(&manager, replacement) == ZWC_OK);
    assert(zwc_abort_flush(&manager, middle) == ZWC_OK);
    assert(zwc_evict_cell(&manager, middle) == ZWC_OK);
    size_t next;
    assert(zwc_next_flush(&manager, &next) == ZWC_OK && next == replacement);
    assert(zwc_finish_flush(&manager, replacement) == ZWC_OK);
    assert(zwc_next_flush(&manager, &next) == ZWC_OK && next == middle);
    assert(zwc_finish_flush(&manager, middle) == ZWC_OK);
}

static void test_fresh_prefetch(void)
{
    zwc_cell cells[2];
    zwc_manager manager;
    initialize(&manager, cells, 2, 20, 20);
    size_t stale = load_cell(&manager, (zwc_coord){0}, 10, 10);
    assert(zwc_touch(&manager, stale) == ZWC_OK);
    size_t fresh = load_cell(&manager, (zwc_coord){9, 0, 0}, 10, 10);
    assert(cells[fresh].last_used > cells[stale].last_used);
    assert(zwc_make_room(&manager, 10, 10) == ZWC_OK);
    assert(cells[stale].state == ZWC_EVICTING);
    assert(cells[fresh].state == ZWC_RESIDENT);
}

static void test_room(void)
{
    zwc_cell cells[3];
    zwc_manager manager;
    initialize(&manager, cells, 3, 20, 10);
    size_t a = load_cell(&manager, (zwc_coord){0}, 10, 0);
    size_t b = load_cell(&manager, (zwc_coord){1, 0, 0}, 10, 0);
    size_t c = load_cell(&manager, (zwc_coord){2, 0, 0}, 0, 10);
    assert(zwc_set_dirty(&manager, b, true) == ZWC_OK);
    assert(zwc_set_pinned(&manager, c, true) == ZWC_OK);
    assert(zwc_make_room(&manager, 20, 1) == ZWC_ERR_BUDGET);
    assert(cells[a].state == ZWC_RESIDENT && cells[b].state == ZWC_RESIDENT);
    assert(cells[b].dirty && !cells[b].flush_pending && !manager.flush_clock);
    assert(manager.ram_used == 20 && manager.vram_used == 10);
    assert(zwc_set_pinned(&manager, c, false) == ZWC_OK);
    manager.flush_clock = UINT64_MAX;
    assert(zwc_make_room(&manager, 20, 0) == ZWC_ERR_OVERFLOW);
    assert(cells[a].state == ZWC_RESIDENT && cells[b].state == ZWC_RESIDENT);
    assert(zwc_make_room(&manager, 10, 10) == ZWC_OK);
    assert(cells[a].state == ZWC_EVICTING && cells[c].state == ZWC_EVICTING);
    assert(cells[b].state == ZWC_RESIDENT);
    assert(zwc_make_room(&manager, 10, 10) == ZWC_OK);
    assert(cells[b].state == ZWC_RESIDENT);
}

static void test_io_recovery(void)
{
    zwc_cell cells[1];
    zwc_manager manager;
    zwc_coord coord = {0};
    size_t i, next;
    initialize(&manager, cells, 1, 10, 20);
    assert(zwc_request(&manager, coord, 10, 20, &i) == ZWC_OK);
    assert(zwc_abort_load(&manager, i) == ZWC_OK);
    assert(!manager.ram_used && !manager.vram_used);
    assert(zwc_find(&manager, coord) == ZWC_NPOS);
    assert(zwc_request(&manager, coord, 10, 20, &i) == ZWC_OK);
    assert(zwc_begin_load(&manager, i) == ZWC_OK);
    manager.use_clock = UINT64_MAX;
    assert(zwc_finish_load(&manager, i) == ZWC_ERR_OVERFLOW);
    assert(cells[i].state == ZWC_LOADING);
    assert(zwc_abort_load(&manager, i) == ZWC_OK);
    assert(!manager.ram_used && !manager.vram_used);
    manager.use_clock = 0;
    i = load_cell(&manager, coord, 10, 20);
    assert(zwc_abort_load(&manager, i) == ZWC_ERR_STATE);
    assert(zwc_set_dirty(&manager, i, true) == ZWC_OK);
    assert(zwc_evict_cell(&manager, i) == ZWC_OK);
    assert(zwc_next_flush(&manager, &next) == ZWC_OK && next == i);
    assert(zwc_abort_flush(&manager, i) == ZWC_OK);
    assert(cells[i].state == ZWC_RESIDENT && cells[i].dirty);
    assert(!cells[i].flush_pending && !cells[i].flush_order);
    assert(manager.ram_used == 10 && manager.vram_used == 20);
    assert(zwc_next_flush(&manager, &next) == ZWC_ERR_NOT_FOUND);
    assert(zwc_finish_flush(&manager, i) == ZWC_ERR_STATE);
    assert(zwc_make_room(&manager, 10, 20) == ZWC_OK);
    assert(zwc_next_flush(&manager, &next) == ZWC_OK && next == i);
    assert(zwc_finish_flush(&manager, i) == ZWC_OK);
    assert(!manager.ram_used && !manager.vram_used);
    assert(cells[i].state == ZWC_UNLOADED);
}

static uint64_t test_digest(void)
{
    zwc_cell left_cells[4], right_cells[4];
    zwc_manager left, right;
    zwc_coord coords[3] = {{1, 2, 3}, {-1, 4, 0}, {0, 0, -2}};
    uint64_t a, b;
    initialize(&left, left_cells, 4, 100, 100);
    initialize(&right, right_cells, 4, 100, 100);
    for (size_t i = 0; i < 3; ++i) {
        size_t li = load_cell(&left, coords[i], 10 + i, 20 + i);
        size_t ri = load_cell(&right, coords[2 - i], 10 + (2 - i),
                              20 + (2 - i));
        if (i == 0 || i == 2) {
            assert(zwc_set_dirty(&left, li, true) == ZWC_OK);
            assert(zwc_set_dirty(&right, ri, true) == ZWC_OK);
        }
    }
    assert(zwc_set_pinned(&left, 1, true) == ZWC_OK);
    assert(zwc_set_pinned(&right, 1, true) == ZWC_OK);
    assert(zwc_touch(&left, 0) == ZWC_OK);
    assert(zwc_activate(&left, 2) == ZWC_OK);
    assert(zwc_activate(&right, 0) == ZWC_OK);
    assert(zwc_residency_digest(&left, &a) == ZWC_OK);
    assert(zwc_residency_digest(&right, &b) == ZWC_OK);
    assert(a == b && a == UINT64_C(0x8db20fbae9e347a0));
    assert(zwc_residency_digest(&left, &b) == ZWC_OK && a == b);
    assert(zwc_set_dirty(&left, 0, false) == ZWC_OK);
    assert(zwc_residency_digest(&left, &b) == ZWC_OK && a != b);
    return a;
}

static void test_guards(void)
{
    zwc_cell cells[4], one[1];
    zwc_manager manager, single;
    zwc_config config = configuration(10, 10);
    zwc_coord coord = {0};
    uint64_t digest;
    size_t index;
    assert(zwc_manager_init(NULL, cells, 4, config) == ZWC_ERR_INVALID);
    assert(zwc_manager_init(&manager, NULL, 4, config) == ZWC_ERR_INVALID);
    assert(zwc_manager_init(&manager, NULL, 0, config) == ZWC_ERR_CAPACITY);
    assert(zwc_manager_init(&manager, cells, SIZE_MAX / sizeof *cells + 1,
                            config) == ZWC_ERR_OVERFLOW);
    assert(zwc_manager_init((zwc_manager *)(void *)cells, cells, 4, config) ==
           ZWC_ERR_INVALID);
    config.cell_size = NAN;
    assert(zwc_manager_init(&manager, cells, 4, config) == ZWC_ERR_INVALID);
    config = configuration(10, 10);
    config.lookahead = INFINITY;
    assert(zwc_manager_init(&manager, cells, 4, config) == ZWC_ERR_INVALID);
    initialize(&manager, cells, 4, 10, 10);
    assert(zwc_residency_digest(&manager, &digest) == ZWC_OK);
    assert(digest == UINT64_C(14695981039346656037));
    assert(zwc_request(NULL, coord, 1, 1, &index) == ZWC_ERR_INVALID);
    assert(zwc_request(&manager, coord, 0, 0, &index) == ZWC_ERR_INVALID);
    assert(zwc_request(&manager, coord, 1, 1, NULL) == ZWC_ERR_INVALID);
    assert(zwc_request(&manager, coord, 11, 1, &index) == ZWC_ERR_BUDGET);
    assert(zwc_request(&manager, coord, 1, 1,
                       (size_t *)(void *)&manager) == ZWC_ERR_INVALID);
    assert(zwc_position_cell(&manager, (zwc_vec3){NAN, 0, 0}, &coord) ==
           ZWC_ERR_INVALID);
    assert(zwc_position_cell(&manager, (zwc_vec3){0}, NULL) == ZWC_ERR_INVALID);
    assert(zwc_position_cell(&manager, (zwc_vec3){0},
                             (zwc_coord *)(void *)&manager) == ZWC_ERR_INVALID);
    assert(zwc_set_player(&manager, (zwc_vec3){0},
                          (zwc_vec3){0, INFINITY, 0}) == ZWC_ERR_INVALID);
    assert(zwc_residency_digest(&manager, NULL) == ZWC_ERR_INVALID);
    assert(zwc_residency_digest(&manager, (uint64_t *)(void *)&manager) ==
           ZWC_ERR_INVALID);
    assert(zwc_next_flush(&manager, NULL) == ZWC_ERR_INVALID);
    assert(zwc_next_flush(&manager, (size_t *)(void *)cells) == ZWC_ERR_INVALID);
    assert(zwc_begin_load(NULL, 0) == ZWC_ERR_INVALID);
    assert(zwc_begin_load(&manager, 4) == ZWC_ERR_INVALID);
    assert(zwc_finish_load(&manager, 0) == ZWC_ERR_STATE);
    assert(zwc_find(NULL, coord) == ZWC_NPOS);
    assert(zwc_cell_at(&manager, 4) == NULL);
    initialize(&single, one, 1, 20, 20);
    (void)load_cell(&single, (zwc_coord){0}, 10, 10);
    assert(zwc_request(&single, (zwc_coord){1, 0, 0}, 1, 1, &index) == ZWC_ERR_CAPACITY);
    assert(zwc_request(&single, (zwc_coord){0}, 1, 1, &index) == ZWC_ERR_STATE);
}

static void test_overflow(void)
{
    zwc_cell cells[2];
    zwc_manager manager;
    zwc_coord candidates[1] = {{0}}, coord;
    size_t index, order[1];
    initialize(&manager, cells, 2, UINT64_MAX, 1);
    assert(zwc_position_cell(&manager, (zwc_vec3){-0.25, -1.25, -2.0},
                             &coord) == ZWC_OK);
    assert(coord.x == -1 && coord.y == -2 && coord.z == -2);
    assert(zwc_position_cell(&manager, (zwc_vec3){ZWC_REAL_LIMIT, 0, 0},
                             &coord) == ZWC_ERR_OVERFLOW);
    index = load_cell(&manager, (zwc_coord){0}, UINT64_MAX - 1, 0);
    assert(zwc_request(&manager, (zwc_coord){1, 0, 0}, 2, 0, &order[0]) ==
           ZWC_ERR_BUDGET);
    manager.use_clock = UINT64_MAX;
    assert(zwc_activate(&manager, index) == ZWC_ERR_OVERFLOW);
    assert(cells[index].state == ZWC_RESIDENT);
    assert(zwc_set_dirty(&manager, index, true) == ZWC_OK);
    manager.flush_clock = UINT64_MAX;
    assert(zwc_evict_cell(&manager, index) == ZWC_ERR_OVERFLOW);
    assert(cells[index].state == ZWC_RESIDENT && cells[index].dirty);
    assert(zwc_prefetch_order(&manager, candidates, SIZE_MAX, order, SIZE_MAX) ==
           ZWC_ERR_OVERFLOW);
}

int main(void)
{
    unsigned visited, flushes;
    uint64_t digest;
    test_traversal(&visited, &flushes);
    test_prefetch();
    test_persistence_and_protection();
    test_eviction_order();
    test_fresh_prefetch();
    test_room();
    test_io_recovery();
    digest = test_digest();
    test_guards();
    test_overflow();
    printf("ok visited=%u flushes=%u digest=%016" PRIx64 "\n",
           visited, flushes, digest);
    return 0;
}
