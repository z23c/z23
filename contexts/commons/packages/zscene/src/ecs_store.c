/* SPDX-License-Identifier: Apache-2.0 */
#include "zscene/zscene.h"

#include <math.h>
#include <string.h>

static bool aligned(const void *p)
{
    return p && (uintptr_t)p % 64 == 0;
}

static bool columns_valid(struct zsc_columns c)
{
    const void *bases[] = {
        c.pos_x, c.pos_y, c.pos_z, c.vel_x, c.vel_y, c.vel_z,
        c.rot_w, c.rot_x, c.rot_y, c.rot_z, c.scale,
        c.component_mask, c.cell_id, c.entity
    };
    for (size_t i = 0; i < sizeof bases / sizeof *bases; ++i)
        if (!aligned(bases[i]))
            return false;
    return c.slots != NULL;
}

size_t zsc_ecs_storage_bytes(uint32_t capacity)
{
    size_t rows = capacity;
    if (!rows || rows > (SIZE_MAX - ZSC_ECS_PAD_BYTES) / ZSC_ECS_ROW_BYTES)
        return 0;
    return rows * ZSC_ECS_ROW_BYTES + ZSC_ECS_PAD_BYTES;
}

/* Hands out the next column and advances to the following 64-byte line. */
static void *take(unsigned char **cursor, size_t bytes)
{
    void *column = *cursor;
    *cursor += (bytes + 63) / 64 * 64;
    return column;
}

bool zsc_ecs_columns_carve(void *mem, size_t mem_bytes, uint32_t capacity,
                           struct zsc_columns *out)
{
    size_t needed = zsc_ecs_storage_bytes(capacity);
    if (!mem || !out || !needed || mem_bytes < needed)
        return false;
    unsigned char *at = mem;
    at += (64 - (uintptr_t)at % 64) % 64;
    size_t wide = (size_t)capacity * sizeof(double);
    struct zsc_columns c;
    c.pos_x = take(&at, wide);
    c.pos_y = take(&at, wide);
    c.pos_z = take(&at, wide);
    c.vel_x = take(&at, wide);
    c.vel_y = take(&at, wide);
    c.vel_z = take(&at, wide);
    c.rot_w = take(&at, wide);
    c.rot_x = take(&at, wide);
    c.rot_y = take(&at, wide);
    c.rot_z = take(&at, wide);
    c.scale = take(&at, wide);
    c.component_mask = take(&at, (size_t)capacity * sizeof *c.component_mask);
    c.cell_id = take(&at, (size_t)capacity * sizeof *c.cell_id);
    c.entity = take(&at, (size_t)capacity * sizeof *c.entity);
    c.slots = take(&at, (size_t)capacity * sizeof *c.slots);
    *out = c;
    return true;
}

bool zsc_ecs_init(struct zsc_ecs_world *w, struct zsc_columns c, uint32_t capacity,
                  struct zsc_cell_grid *g)
{
    if (!w || !capacity || !columns_valid(c))
        return false;
    if (g) {
        if (!g->cells || !g->count || !isfinite(g->cell_size_m) || g->cell_size_m <= 0)
            return false;
        for (uint32_t i = 0; i < g->count; ++i) {
            struct zsc_coord coord = g->cells[i].coord;
            g->cells[i] = (struct zsc_cell){.coord = coord};
        }
    }
    *w = (struct zsc_ecs_world){
        .col = c, .capacity = capacity, .available = capacity, .grid = g
    };
    for (uint32_t i = 0; i < capacity; ++i)
        c.slots[i] = (struct zsc_slot){1, UINT32_MAX, i + 1, false};
    return true;
}

bool zsc_ecs_bind(struct zsc_ecs_world *w, unsigned bit, struct zsc_column col)
{
    if (!w || !w->capacity || w->count || bit >= 64 || !aligned(col.data) ||
        !col.type_id || !col.stride || col.stride > SIZE_MAX / w->capacity)
        return false;
    w->extra[bit] = col;
    return true;
}

uint32_t zsc_ecs_row(const struct zsc_ecs_world *w, zsc_entity e)
{
    uint32_t index = (uint32_t)e;
    if (!w || index >= w->capacity)
        return UINT32_MAX;
    const struct zsc_slot *slot = &w->col.slots[index];
    return slot->generation == e >> 32 ? slot->row : UINT32_MAX;
}

static bool cell_valid(const struct zsc_ecs_world *w, uint32_t id)
{
    return !w->grid || id < w->grid->count;
}

static void change_count(struct zsc_ecs_world *w, uint32_t id, bool add)
{
    if (!w->grid)
        return;
    struct zsc_cell *c = &w->grid->cells[id];
    if (add)
        ++c->count;
    else
        --c->count;
}

static void extra_row(struct zsc_ecs_world *w, uint32_t dst, uint32_t src)
{
    for (unsigned b = 0; b < 64; ++b) {
        struct zsc_column c = w->extra[b];
        if (!c.data)
            continue;
        unsigned char *base = c.data;
        if (src == UINT32_MAX)
            memset(base + dst * c.stride, 0, c.stride);
        else
            memcpy(base + dst * c.stride, base + src * c.stride, c.stride);
    }
}

zsc_entity zsc_ecs_spawn(struct zsc_ecs_world *w, uint64_t mask, uint32_t cell)
{
    if (!w || !w->available || !cell_valid(w, cell))
        return 0;
    struct zsc_columns c = w->col;
    uint32_t index = w->free_head;
    struct zsc_slot *slot = &c.slots[index];
    w->free_head = slot->next;
    --w->available;
    uint32_t i = w->count++;
    slot->row = i;
    c.entity[i] = ((uint64_t)slot->generation << 32) | index;
    c.component_mask[i] = mask;
    c.cell_id[i] = cell;
    c.pos_x[i] = c.pos_y[i] = c.pos_z[i] = 0;
    c.vel_x[i] = c.vel_y[i] = c.vel_z[i] = 0;
    c.rot_x[i] = c.rot_y[i] = c.rot_z[i] = 0;
    c.rot_w[i] = c.scale[i] = 1;
    extra_row(w, i, UINT32_MAX);
    change_count(w, cell, true);
    return c.entity[i];
}

static void move_last(struct zsc_ecs_world *w, uint32_t dst, uint32_t src)
{
    struct zsc_columns c = w->col;
    c.entity[dst] = c.entity[src];
    c.slots[(uint32_t)c.entity[dst]].row = dst;
    c.component_mask[dst] = c.component_mask[src];
    c.cell_id[dst] = c.cell_id[src];
    c.pos_x[dst] = c.pos_x[src];
    c.pos_y[dst] = c.pos_y[src];
    c.pos_z[dst] = c.pos_z[src];
    c.vel_x[dst] = c.vel_x[src];
    c.vel_y[dst] = c.vel_y[src];
    c.vel_z[dst] = c.vel_z[src];
    c.rot_w[dst] = c.rot_w[src];
    c.rot_x[dst] = c.rot_x[src];
    c.rot_y[dst] = c.rot_y[src];
    c.rot_z[dst] = c.rot_z[src];
    c.scale[dst] = c.scale[src];
    extra_row(w, dst, src);
}

bool zsc_ecs_destroy(struct zsc_ecs_world *w, zsc_entity e)
{
    uint32_t i = zsc_ecs_row(w, e);
    if (i == UINT32_MAX)
        return false;
    change_count(w, w->col.cell_id[i], false);
    if (i != --w->count)
        move_last(w, i, w->count);
    struct zsc_slot *slot = &w->col.slots[(uint32_t)e];
    slot->row = UINT32_MAX;
    if (slot->generation != UINT32_MAX) {
        ++slot->generation;
        slot->next = w->free_head;
        w->free_head = (uint32_t)e;
        ++w->available;
    }
    return true;
}

bool zsc_ecs_archetype(const struct zsc_ecs_world *w, uint32_t row,
                       struct zsc_archetype *table)
{
    if (!w || !table || row >= w->count)
        return false;
    uint64_t mask = w->col.component_mask[row];
    uint32_t end = row + 1;
    while (end < w->count && w->col.component_mask[end] == mask)
        ++end;
    *table = (struct zsc_archetype){mask, {row, end}};
    return true;
}

/* A multiple of 64 rows keeps even byte-sized extensions on separate lines. */
static uint32_t boundary(uint32_t n, uint32_t i, uint32_t workers)
{
    uint64_t blocks = ((uint64_t)n + 63) / 64;
    uint64_t offset = blocks * i / workers * 64;
    return offset < n ? (uint32_t)offset : n;
}

bool zsc_ecs_query_slice(const struct zsc_ecs_world *w, uint64_t required,
                         uint32_t worker_idx, uint32_t worker_count,
                         uint32_t *indices, size_t length, struct zsc_range *out)
{
    if (!w || !out || worker_idx >= worker_count || !aligned(indices) || length < w->count)
        return false;
    uint32_t begin = boundary(w->count, worker_idx, worker_count);
    uint32_t limit = boundary(w->count, worker_idx + 1, worker_count);
    uint32_t end = begin;
    for (uint32_t i = begin; i < limit; ++i)
        if ((w->col.component_mask[i] & required) == required)
            indices[end++] = i;
    *out = (struct zsc_range){begin, end};
    return true;
}

bool zsc_ecs_tx_record(struct zsc_ecs_tx *tx, struct zsc_command cmd)
{
    if (!tx || tx->failed)
        return false;
    if (!tx->commands || tx->count >= tx->capacity) {
        tx->failed = true;
        return false;
    }
    tx->commands[tx->count++] = cmd;
    return true;
}

void zsc_ecs_tx_rollback(struct zsc_ecs_tx *tx)
{
    if (tx) {
        tx->count = 0;
        tx->failed = false;
    }
}

/* Only handles live before the frame boundary may be targeted. */
static bool validate(struct zsc_ecs_world *w, struct zsc_command cmd, uint32_t *available)
{
    if (cmd.op == ZSC_SPAWN) {
        if (!*available || !cell_valid(w, cmd.cell))
            return false;
        --*available;
        return true;
    }
    if (zsc_ecs_row(w, cmd.entity) == UINT32_MAX)
        return false;
    struct zsc_slot *slot = &w->col.slots[(uint32_t)cmd.entity];
    if (slot->pending_destroy)
        return false;
    if (cmd.op == ZSC_DESTROY) {
        slot->pending_destroy = true;
        if (slot->generation != UINT32_MAX)
            ++*available;
        return true;
    }
    return cmd.op == ZSC_SET_MASK || (cmd.op == ZSC_MOVE_CELL && cell_valid(w, cmd.cell));
}

static void apply(struct zsc_ecs_world *w, struct zsc_command *cmd)
{
    uint32_t row = zsc_ecs_row(w, cmd->entity);
    switch (cmd->op) {
    case ZSC_SPAWN:
        cmd->entity = zsc_ecs_spawn(w, cmd->mask, cmd->cell);
        break;
    case ZSC_DESTROY:
        zsc_ecs_destroy(w, cmd->entity);
        break;
    case ZSC_SET_MASK:
        w->col.component_mask[row] = cmd->mask;
        break;
    case ZSC_MOVE_CELL:
        change_count(w, w->col.cell_id[row], false);
        w->col.cell_id[row] = cmd->cell;
        change_count(w, cmd->cell, true);
        break;
    }
}

static bool validate_batch(struct zsc_ecs_world *w, struct zsc_ecs_tx *tx, size_t n)
{
    uint32_t available = w->available;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < tx[i].count; ++j)
            if (!validate(w, tx[i].commands[j], &available))
                return false;
    }
    return true;
}

static void finish_buffer(struct zsc_ecs_world *w, struct zsc_ecs_tx *tx, bool ok)
{
    for (size_t j = 0; j < tx->count; ++j) {
        struct zsc_command *cmd = &tx->commands[j];
        uint32_t index = (uint32_t)cmd->entity;
        if (cmd->op == ZSC_DESTROY && index < w->capacity)
            w->col.slots[index].pending_destroy = false;
        if (ok)
            apply(w, cmd);
    }
    if (ok)
        zsc_ecs_tx_rollback(tx);
}

bool zsc_ecs_tx_commit(struct zsc_ecs_world *w, struct zsc_ecs_tx *tx, size_t n)
{
    if (!w || !w->capacity || !tx || !n)
        return false;
    for (size_t i = 0; i < n; ++i)
        if (tx[i].failed || tx[i].count > tx[i].capacity ||
            (tx[i].count && !tx[i].commands))
            return false;
    bool ok = validate_batch(w, tx, n);
    for (size_t i = 0; i < n; ++i)
        finish_buffer(w, &tx[i], ok);
    return ok;
}
