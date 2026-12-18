/* SPDX-License-Identifier: Apache-2.0 */
#include "zscene/zscene.h"
#include <threads.h>

enum { ecs_rows = 10000, workers = 8 };
static alignas(64) unsigned char
    memory[ecs_rows * ZSC_ECS_ROW_BYTES + ZSC_ECS_PAD_BYTES];
static struct zsc_columns columns;
static alignas(64) uint32_t values[ecs_rows], indices[ecs_rows];

struct job {
    const struct zsc_ecs_world *w;
    uint64_t mask;
    uint32_t worker;
    alignas(64) struct zsc_range range;
};

static int query_worker(void *arg)
{
    struct job *j = arg;
    return !zsc_ecs_query_slice(j->w, j->mask, j->worker, workers,
                                indices, ecs_rows, &j->range);
}

static void coverage(const struct zsc_ecs_world *w, uint64_t mask)
{
    struct job jobs[workers];
    thrd_t threads[workers];
    unsigned launched = 0;
    for (; launched < workers; ++launched) {
        jobs[launched] = (struct job){w, mask, launched, {0, 0}};
        if (thrd_create(&threads[launched], query_worker, &jobs[launched]) != thrd_success)
            break;
    }
    check(__LINE__, launched == workers);
    unsigned char seen[ecs_rows] = {0};
    uint32_t last = 0;
    for (unsigned i = 0; i < launched; ++i) {
        int result = 1;
        check(__LINE__, thrd_join(threads[i], &result) == thrd_success);
        check(__LINE__, result == 0);
        struct zsc_range r = jobs[i].range;
        check(__LINE__, r.begin >= last && r.begin % 64 == 0);
        check(__LINE__, r.end >= r.begin && r.end <= w->count);
        for (uint32_t k = r.begin; k < r.end; ++k) {
            check(__LINE__, indices[k] < w->count);
            if (indices[k] < w->count)
                check(__LINE__, ++seen[indices[k]] == 1);
        }
        last = r.end;
    }
    for (uint32_t i = 0; i < w->count; ++i)
        check(__LINE__, seen[i] == ((columns.component_mask[i] & mask) == mask));
}

static void check_interest(struct zsc_cell_grid *grid)
{
    struct zsc_vec3 p = {0}, v = {512, 0, 0};
    struct zsc_coord c;
    check(__LINE__, zsc_cells_locate(grid, (struct zsc_vec3){-0.01, 128, -128}, &c));
    check(__LINE__, c.cx == -1 && c.cy == 1 && c.cz == -1);
    check(__LINE__, !zsc_cells_locate(grid, (struct zsc_vec3){DBL_MAX, 0, 0}, &c));
    struct zsc_cell *cells = grid->cells;
    check(__LINE__, zsc_cells_update_interest(grid, p, v, 1, 0, 1));
    check(__LINE__, cells[0].state == ZSC_LOADING);
    check(__LINE__, cells[1].state == ZSC_LOADING && cells[1].prefetch);
    check(__LINE__, cells[2].prefetch && !cells[3].prefetch);
    check(__LINE__, !zsc_cells_update_interest(grid, p, v, NAN, 0, 1));
    check(__LINE__, cells[0].state == ZSC_LOADING);
    check(__LINE__, zsc_cells_update_interest(grid, p, v, 1, 0, 1));
    check(__LINE__, cells[0].state == ZSC_ACTIVE_FULL && cells[0].budget == 100);
    check(__LINE__, cells[1].state == ZSC_ACTIVE_LOD && cells[1].budget == 10);
    v.x = -512;
    check(__LINE__, zsc_cells_update_interest(grid, p, v, 1, 0, 1));
    check(__LINE__, cells[1].state == ZSC_UNLOADING && cells[1].budget == 0);
    check(__LINE__, cells[3].prefetch);
    check(__LINE__, zsc_cells_update_interest(grid, p, v, 1, 0, 1));
    check(__LINE__, cells[1].state == ZSC_UNLOADED);
}

static void check_batch(struct zsc_ecs_world *w)
{
    struct zsc_command a[2], b[2];
    struct zsc_ecs_tx tx[] = {{a, 2, 0, false}, {b, 2, 0, false}};
    zsc_entity first = columns.entity[0], last = columns.entity[ecs_rows - 1];
    unsigned char before[32], after[32];
    check(__LINE__, zsc_ecs_digest(w, before));
    check(__LINE__, zsc_ecs_tx_record(tx, (struct zsc_command){ZSC_DESTROY, first, 0, 0}));
    check(__LINE__, zsc_ecs_tx_record(tx, (struct zsc_command){ZSC_SPAWN, 0, 8, 1}));
    check(__LINE__, zsc_ecs_tx_record(tx+1, (struct zsc_command){ZSC_SET_MASK, last, 11, 0}));
    check(__LINE__, zsc_ecs_tx_record(tx+1, (struct zsc_command){ZSC_MOVE_CELL, first, 0, 1}));
    check(__LINE__, !zsc_ecs_tx_commit(w, tx, 2));
    check(__LINE__, zsc_ecs_digest(w, after));
    check(__LINE__, memcmp(before, after, 32) == 0);
    check(__LINE__, w->grid->cells[0].count == ecs_rows && w->grid->cells[1].count == 0);
    b[1].entity = last;
    check(__LINE__, zsc_ecs_tx_commit(w, tx, 2));
    check(__LINE__, zsc_ecs_row(w, last) == 0 && columns.component_mask[0] == 11);
    check(__LINE__, columns.cell_id[0] == 1 && w->grid->cells[1].count == 2);
    check(__LINE__, w->grid->cells[0].count == ecs_rows - 2);
    check(__LINE__, zsc_ecs_row(w, a[1].entity) == ecs_rows - 1);
    check(__LINE__, zsc_ecs_row(w, first) == UINT32_MAX);
    check(__LINE__, zsc_ecs_digest(w, after));
    check(__LINE__, memcmp(before, after, 32) != 0);
    check(__LINE__, zsc_ecs_tx_record(tx, (struct zsc_command){ZSC_SPAWN, 0, 0, 0}));
    check(__LINE__, !zsc_ecs_tx_commit(w, tx, 1));
    zsc_ecs_tx_rollback(tx);
    check(__LINE__, zsc_ecs_tx_record(tx, (struct zsc_command){ZSC_DESTROY, last, 0, 0}));
    zsc_ecs_tx_rollback(tx);
    check(__LINE__, zsc_ecs_tx_commit(w, tx, 1));
    check(__LINE__, zsc_ecs_digest(w, before));
    check(__LINE__, memcmp(before, after, 32) == 0);
}

static void check_swap(struct zsc_ecs_world *w)
{
    uint32_t tail = ecs_rows - 1;
    zsc_entity stale = columns.entity[7], moved = columns.entity[tail];
    columns.pos_x[tail] = 1.0000000001;
    columns.rot_z[tail] = 0.25;
    columns.vel_y[tail] = 7;
    columns.scale[tail] = 2;
    check(__LINE__, zsc_ecs_destroy(w, stale));
    check(__LINE__, w->count == tail && zsc_ecs_row(w, moved) == 7);
    check(__LINE__, columns.pos_x[7] == 1.0000000001 && values[7] == tail);
    check(__LINE__, columns.rot_z[7] == 0.25 && columns.vel_y[7] == 7);
    check(__LINE__, columns.scale[7] == 2 && columns.component_mask[7] == 3);
    zsc_entity fresh = zsc_ecs_spawn(w, 1, 0);
    check(__LINE__, fresh != stale && (uint32_t)fresh == (uint32_t)stale);
    check(__LINE__, !zsc_ecs_destroy(w, stale));
    check(__LINE__, zsc_ecs_row(w, fresh) == tail && values[tail] == 0);
    for (uint32_t i = 0; i < w->count; ++i)
        check(__LINE__, zsc_ecs_row(w, columns.entity[i]) == i);
}

static void check_retirement(void)
{
    alignas(64) unsigned char bytes[ZSC_ECS_ROW_BYTES + ZSC_ECS_PAD_BYTES];
    struct zsc_columns one;
    struct zsc_ecs_world w;
    check(__LINE__, zsc_ecs_columns_carve(bytes, sizeof bytes, 1, &one));
    check(__LINE__, zsc_ecs_init(&w, one, 1, NULL));
    one.slots[0].generation = UINT32_MAX;
    zsc_entity e = zsc_ecs_spawn(&w, 0, 0);
    struct zsc_command cmds[2];
    struct zsc_ecs_tx tx = {.commands = cmds, .capacity = 2};
    check(__LINE__, zsc_ecs_tx_record(&tx, (struct zsc_command){ZSC_DESTROY, e, 0, 0}));
    check(__LINE__, zsc_ecs_tx_record(&tx, (struct zsc_command){ZSC_SPAWN, 0, 0, 0}));
    check(__LINE__, !zsc_ecs_tx_commit(&w, &tx, 1));
    check(__LINE__, zsc_ecs_row(&w, e) == 0);
    check(__LINE__, !zsc_ecs_tx_record(&tx, (struct zsc_command){0}));
    check(__LINE__, !zsc_ecs_tx_commit(&w, &tx, 1));
    zsc_ecs_tx_rollback(&tx);
    check(__LINE__, zsc_ecs_destroy(&w, e));
    check(__LINE__, !zsc_ecs_spawn(&w, 0, 0));
}

static void check_carve(void)
{
    enum { rows = 65, bytes = rows * ZSC_ECS_ROW_BYTES + ZSC_ECS_PAD_BYTES };
    static alignas(64) unsigned char raw[bytes + 1];
    struct zsc_columns c = {0};
    check(__LINE__, zsc_ecs_storage_bytes(rows) == bytes);
    check(__LINE__, zsc_ecs_storage_bytes(0) == 0);
    check(__LINE__, !zsc_ecs_columns_carve(NULL, bytes, rows, &c));
    check(__LINE__, !zsc_ecs_columns_carve(raw, bytes, rows, NULL));
    check(__LINE__, !zsc_ecs_columns_carve(raw, bytes - 1, rows, &c));
    check(__LINE__, !zsc_ecs_columns_carve(raw, bytes, 0, &c) && !c.pos_x);
    /* A misaligned base still yields aligned columns that stay in bounds. */
    check(__LINE__, zsc_ecs_columns_carve(raw + 1, bytes, rows, &c));
    struct zsc_ecs_world w;
    check(__LINE__, zsc_ecs_init(&w, c, rows, NULL));
    check(__LINE__, (uintptr_t)c.slots % 64 == 0);
    check(__LINE__, (unsigned char *)(c.slots + rows) <= raw + 1 + bytes);
}

static void test_ecs(void)
{
    struct zsc_cell cells[] = {
        {.coord = {0, 0, 0}}, {.coord = {4, 0, 0}},
        {.coord = {5, 0, 0}}, {.coord = {-4, 0, 0}}
    };
    struct zsc_cell_grid grid = {cells, 4, 128, 100, 10};
    struct zsc_ecs_world w;
    check_carve();
    check(__LINE__, zsc_ecs_columns_carve(memory, sizeof memory, ecs_rows,
                                          &columns));
    check(__LINE__, zsc_ecs_init(&w, columns, ecs_rows, &grid));
    unsigned char digest[32];
    static const unsigned char empty[] = {
        0x48,0xdd,0xa5,0xbb,0xe9,0x17,0x1a,0x66,0x56,0x20,0x6e,0xc5,0x6c,0x59,0x5c,0x58,
        0x34,0xb6,0xcf,0x38,0xc5,0xfe,0x71,0xbc,0xb4,0x4f,0xe4,0x38,0x33,0xae,0xe9,0xdf
    };
    check(__LINE__, zsc_ecs_digest(&w, digest));
    check(__LINE__, memcmp(empty, digest, sizeof digest) == 0);
    struct zsc_column col = {values, sizeof *values, 42};
    check(__LINE__, zsc_ecs_bind(&w, 0, col));
    check(__LINE__, !zsc_ecs_spawn(&w, 1, 4));
    for (uint32_t i = 0; i < ecs_rows; ++i) {
        check(__LINE__, zsc_ecs_spawn(&w, i % 3 ? 1 : 3, 0) != 0);
        values[i] = i;
    }
    struct zsc_archetype table;
    check(__LINE__, zsc_ecs_archetype(&w, 1, &table));
    check(__LINE__, table.mask == 1 && table.rows.begin == 1 && table.rows.end == 3);
    coverage(&w, 0);
    coverage(&w, 3);
    coverage(&w, UINT64_MAX);
    check_swap(&w);
    check_batch(&w);
    check_interest(&grid);
    check_retirement();
}
