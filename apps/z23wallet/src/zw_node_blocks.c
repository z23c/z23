/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zw.h"
#include "base/hex.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static size_t slot(const struct zw_node_blocks *b, int64_t height)
{
    size_t i = 0;
    while (i < b->count && b->rows[i].height > height) i++;
    return i;
}

static void queue_next(struct zw_worker *w, struct zw_model *m)
{
    struct zw_node_blocks *b = &m->node_blocks;
    for (unsigned i = 0; i < ZW_LATEST_BLOCKS && i <= (uint64_t)b->tip; i++) {
        if (b->attempted & (1u << i)) continue;
        int64_t height = b->tip - i;
        size_t index = slot(b, height);
        if (index < b->count && b->rows[index].height == height) continue;
        char query[32];
        snprintf(query, sizeof(query), "%" PRId64, height);
        b->attempted |= (uint8_t)(1u << i);
        b->waiting = true;
        zw_worker_enqueue_block(w, ZW_Q_NODE_BLOCK, m->generation, b->batch, query);
        return;
    }
}

static bool replaced_tip(const struct zw_node_blocks *b, const struct zw_chain *chain)
{
    if (!b->started || chain->blocks != b->tip || !chain->have_tip_hash) return false;
    if (b->have_tip_hash) return memcmp(b->tip_hash, chain->tip_hash, sizeof(b->tip_hash)) != 0;
    if (!b->count || b->rows[0].height != chain->blocks) return false;
    uint8_t hash[32];
    return zcl_hex_decode(b->rows[0].hash, hash, sizeof(hash)) && memcmp(hash, chain->tip_hash, sizeof(hash));
}

static void invalidate_height_lookup(struct zw_node_blocks *b)
{
    if (!b->height_lookup) return;
    b->lookup_ticket++;
    b->have_lookup = false;
    b->show_lookup = false;
    b->height_lookup = false;
    b->lookup_pending = false;
}

bool zw_node_lookup_visible(const struct zw_node_blocks *b)
{
    return b->show_lookup && !(b->height_lookup && b->check_parent);
}

static void zw_blocks_update_tip(struct zw_node_blocks *b, const struct zw_chain *chain)
{
    if (chain->blocks < b->tip || chain->blocks - b->tip > 1 || replaced_tip(b, chain)) {
        b->count = 0;
        invalidate_height_lookup(b);
    }
    b->check_parent = b->started && b->have_tip_hash && chain->blocks > b->tip && chain->blocks - b->tip == 1;
    if (b->check_parent) memcpy(b->prior_tip_hash, b->tip_hash, sizeof(b->prior_tip_hash));
    b->tip = chain->blocks;
    while (b->count && b->tip - b->rows[b->count - 1].height >= ZW_LATEST_BLOCKS) b->count--;
    b->have_tip_hash = chain->have_tip_hash;
    memcpy(b->tip_hash, chain->tip_hash, sizeof(b->tip_hash));
    b->batch++;
    b->waiting = false;
    b->started = true;
}

void zw_node_blocks_poll(struct zw_worker *w, struct zw_model *m)
{
    if (!m->have_chain || m->conn != ZW_CONN_ONLINE) return;
    struct zw_node_blocks *b = &m->node_blocks;
    if (b->generation != m->generation) *b = (struct zw_node_blocks){.generation = m->generation};
    if (!b->started || b->tip != m->chain.blocks || (m->chain.have_tip_hash &&
        (!b->have_tip_hash || memcmp(b->tip_hash, m->chain.tip_hash, sizeof(b->tip_hash))))) zw_blocks_update_tip(b, &m->chain);
    if (b->waiting) return;
    b->attempted = 0;
    queue_next(w, m);
}

static bool matches_tip(const struct zw_node_blocks *b, const struct zw_block *row)
{
    if (row->height != b->tip || !b->have_tip_hash) return true;
    uint8_t hash[32];
    return zcl_hex_decode(row->hash, hash, sizeof(hash)) && !memcmp(hash, b->tip_hash, sizeof(hash));
}

static void verify_previous_tip(struct zw_node_blocks *b, const struct zw_block *row)
{
    if (b->check_parent && row->height == b->tip) {
        uint8_t parent[32];
        if (!zcl_hex_decode(row->previous, parent, sizeof(parent)) || memcmp(parent, b->prior_tip_hash, sizeof(parent))) {
            b->count = 0;
            invalidate_height_lookup(b);
        }
        b->check_parent = false;
    }
}

static void insert_block(struct zw_node_blocks *b, const struct zw_block *row)
{
    if (row->height > b->tip || b->tip - row->height >= ZW_LATEST_BLOCKS || !matches_tip(b, row)) return;
    verify_previous_tip(b, row);
    size_t i = slot(b, row->height);
    if (i && b->rows[i - 1].height - row->height == 1 && b->rows[i - 1].previous[0] &&
        strcmp(b->rows[i - 1].previous, row->hash)) return;
    if (i < b->count && b->rows[i].height == row->height) return;
    if (i < b->count && row->height - 1 == b->rows[i].height && row->previous[0] &&
        strcmp(row->previous, b->rows[i].hash)) {
        b->count = i;
        invalidate_height_lookup(b);
    }
    memmove(b->rows + i + 1, b->rows + i, (b->count - i) * sizeof(*row));
    b->rows[i] = *row;
    b->count++;
}

bool zw_node_blocks_apply(struct zw_worker *w, struct zw_model *m, const struct zw_result *r, bool visible)
{
    struct zw_node_blocks *b = &m->node_blocks;
    if (!visible || !zw_node_result_current(m, r)) return false;
    if (r->kind == ZW_Q_NODE_LOOKUP) {
        if (r->block_ticket != b->lookup_ticket) return false;
        b->lookup_pending = false;
        b->show_lookup = true;
        b->have_lookup = r->err == ZW_OK;
        if (b->have_lookup) b->found = r->block;
        return true;
    }
    if (!b->waiting || r->block_ticket != b->batch) return false;
    b->waiting = false;
    if (r->err == ZW_OK) insert_block(b, &r->block);
    queue_next(w, m);
    return r->err == ZW_OK;
}

double zw_node_block_spacing(const struct zw_model *m)
{
    const struct zw_node_blocks *b = &m->node_blocks;
    if (m->conn != ZW_CONN_ONLINE || b->generation != m->generation || b->count < 2) return 0;
    int64_t span = b->rows[0].timestamp - b->rows[b->count - 1].timestamp;
    int64_t blocks = b->rows[0].height - b->rows[b->count - 1].height;
    return span > 0 && blocks > 0 ? (double)span / (double)blocks : 0;
}
