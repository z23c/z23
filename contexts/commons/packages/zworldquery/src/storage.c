/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static uint32_t handle_hash(const zwq_index *index, zcontract_handle handle)
{
    uint64_t h = handle;
    h ^= h >> 33;
    h *= UINT64_C(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h *= UINT64_C(0xc4ceb9fe1a85ec53);
    h ^= h >> 32;
    return (uint32_t)(h % index->handle_bucket_count);
}

uint32_t zwq_find_entity(const zwq_index *index, zcontract_handle handle)
{
    if (!zwq_ready(index) || !zcontract_handle_is_valid(handle))
        return ZWQ_NIL;
    uint32_t at = index->handle_buckets[handle_hash(index, handle)].head;
    while (at != ZWQ_NIL) {
        if (index->entities[at].handle == handle)
            return at;
        at = index->entities[at].handle_next;
    }
    return ZWQ_NIL;
}

void zwq_handle_attach(zwq_index *index, uint32_t entity)
{
    struct zwq_entity *e = &index->entities[entity];
    uint32_t bucket = handle_hash(index, e->handle);
    uint32_t old = index->handle_buckets[bucket].head;
    e->handle_next = old;
    e->handle_prev = ZWQ_NIL;
    if (old != ZWQ_NIL)
        index->entities[old].handle_prev = entity;
    index->handle_buckets[bucket].head = entity;
}

void zwq_handle_detach(zwq_index *index, uint32_t entity)
{
    struct zwq_entity *e = &index->entities[entity];
    uint32_t bucket = handle_hash(index, e->handle);
    if (e->handle_prev == ZWQ_NIL)
        index->handle_buckets[bucket].head = e->handle_next;
    else
        index->entities[e->handle_prev].handle_next = e->handle_next;
    if (e->handle_next != ZWQ_NIL)
        index->entities[e->handle_next].handle_prev = e->handle_prev;
}

void zwq_component_attach(zwq_index *index, uint32_t entity, uint64_t mask)
{
    struct zwq_entity *e = &index->entities[entity];
    for (unsigned bit = 0; bit < 64; ++bit) {
        if (!(mask & (UINT64_C(1) << bit)))
            continue;
        uint32_t old = index->component_head[bit];
        e->component_next[bit] = old;
        e->component_prev[bit] = ZWQ_NIL;
        if (old != ZWQ_NIL)
            index->entities[old].component_prev[bit] = entity;
        index->component_head[bit] = entity;
        ++index->component_count[bit];
    }
}

void zwq_component_detach(zwq_index *index, uint32_t entity, uint64_t mask)
{
    struct zwq_entity *e = &index->entities[entity];
    for (unsigned bit = 0; bit < 64; ++bit) {
        if (!(mask & (UINT64_C(1) << bit)))
            continue;
        uint32_t next = e->component_next[bit];
        uint32_t prev = e->component_prev[bit];
        if (prev == ZWQ_NIL)
            index->component_head[bit] = next;
        else
            index->entities[prev].component_next[bit] = next;
        if (next != ZWQ_NIL)
            index->entities[next].component_prev[bit] = prev;
        --index->component_count[bit];
    }
}

void zwq_links_attach(zwq_index *index, uint32_t entity)
{
    struct zwq_entity *e = &index->entities[entity];
    for (int64_t x = e->cell_min.x; x <= e->cell_max.x; ++x) {
        for (int64_t y = e->cell_min.y; y <= e->cell_max.y; ++y) {
            for (int64_t z = e->cell_min.z; z <= e->cell_max.z; ++z) {
                uint32_t slot = index->open_link;
                index->open_link = index->links[slot].open_next;
                zcell_coord cell = {x, y, z};
                uint32_t bucket = zwq_cell_hash(index, cell);
                uint32_t old = index->buckets[bucket].head;
                index->links[slot] = (struct zwq_cell_link){
                    .cell = cell, .entity = entity, .bucket_next = old,
                    .bucket_prev = ZWQ_NIL, .entity_next = e->first_link
                };
                if (old != ZWQ_NIL)
                    index->links[old].bucket_prev = slot;
                index->buckets[bucket].head = slot;
                e->first_link = slot;
                ++e->link_count;
                ++index->link_count;
            }
        }
    }
}

void zwq_links_detach(zwq_index *index, uint32_t entity)
{
    struct zwq_entity *e = &index->entities[entity];
    while (e->first_link != ZWQ_NIL) {
        uint32_t slot = e->first_link;
        struct zwq_cell_link *link = &index->links[slot];
        uint32_t bucket = zwq_cell_hash(index, link->cell);
        if (link->bucket_prev == ZWQ_NIL)
            index->buckets[bucket].head = link->bucket_next;
        else
            index->links[link->bucket_prev].bucket_next = link->bucket_next;
        if (link->bucket_next != ZWQ_NIL)
            index->links[link->bucket_next].bucket_prev = link->bucket_prev;
        e->first_link = link->entity_next;
        *link = (struct zwq_cell_link){.open_next = index->open_link};
        index->open_link = slot;
        --e->link_count;
        --index->link_count;
    }
}
