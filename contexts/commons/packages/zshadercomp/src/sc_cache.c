/* SPDX-License-Identifier: Apache-2.0 */
#include "zsc_internal.h"

enum zsc_status zsc_cache_init(zsc_cache *c, void *slab, size_t bytes, size_t slots)
{
    if (!c || !slab || !slots || slots > ZSC_MAX_ITEMS || slots > bytes)
        return ZSC_ERR_INVALID;
    *c = (zsc_cache){.slab = slab, .slot_size = bytes / slots, .capacity = slots};
    return ZSC_OK;
}

static bool valid(const zsc_cache *c)
{
    return c && c->slab && c->capacity && c->capacity <= ZSC_MAX_ITEMS &&
           c->count <= c->capacity && c->slot_size && c->slot_size <= SIZE_MAX / c->capacity;
}

static size_t find(const zsc_cache *c, const zsc_hash *key)
{
    for (size_t i = 0; i < c->count; ++i)
        if (!memcmp(c->entries[i].key.bytes, key->bytes, 32))
            return i;
    return c->count;
}

/* Move only metadata. Slot addresses remain stable across hits. */
static void promote(zsc_cache *c, size_t i, zsc_entry entry)
{
    memmove(c->entries + 1, c->entries, i * sizeof entry);
    c->entries[0] = entry;
}

enum zsc_status zsc_put(zsc_cache *c, const zsc_hash *key, const void *blob, size_t size)
{
    if (!valid(c) || !key || !blob || !size)
        return ZSC_ERR_INVALID;
    if (size > c->slot_size)
        return ZSC_ERR_CAPACITY;
    size_t i = find(c, key);
    if (i == c->capacity)
        --i;
    size_t slot = i < c->count ? c->entries[i].slot : i;
    if (slot >= c->capacity)
        return ZSC_ERR_CORRUPT;
    zsc_entry e = {.key = *key, .size = size, .slot = slot};
    zsc_digest(blob, size, &e.checksum);
    memmove(c->slab + slot * c->slot_size, blob, size);
    if (i == c->count)
        ++c->count;
    promote(c, i, e);
    return ZSC_OK;
}

static bool verified(const zsc_cache *c, const zsc_entry *e)
{
    if (!e->size || e->size > c->slot_size || e->slot >= c->capacity)
        return false;
    zsc_hash digest;
    zsc_digest(c->slab + e->slot * c->slot_size, e->size, &digest);
    return !memcmp(digest.bytes, e->checksum.bytes, 32);
}

enum zsc_status zsc_get(zsc_cache *c, const zsc_hash *key, const uint8_t **blob, size_t *size)
{
    if (!blob || !size)
        return ZSC_ERR_INVALID;
    *blob = NULL;
    *size = 0;
    if (!valid(c) || !key)
        return ZSC_ERR_INVALID;
    size_t i = find(c, key);
    if (i == c->count)
        return ZSC_ERR_MISS;
    zsc_entry e = c->entries[i];
    if (!verified(c, &e))
        return ZSC_ERR_CORRUPT;
    *blob = c->slab + e.slot * c->slot_size;
    *size = e.size;
    promote(c, i, e);
    return ZSC_OK;
}

enum zsc_status zsc_manifest(const zsc_cache *c, void *out, size_t capacity, size_t *used)
{
    if (!used)
        return ZSC_ERR_INVALID;
    *used = 0;
    if (!valid(c) || !out)
        return ZSC_ERR_INVALID;
    if (capacity < c->count * 64)
        return ZSC_ERR_CAPACITY;
    const zsc_entry *order[ZSC_MAX_ITEMS];
    for (size_t i = 0; i < c->count; ++i) {
        const zsc_entry *e = &c->entries[i];
        if (!verified(c, e))
            return ZSC_ERR_CORRUPT;
        size_t j = i;
        while (j && memcmp(order[j-1]->key.bytes, e->key.bytes, 32) > 0) {
            order[j] = order[j-1];
            --j;
        }
        order[j] = e;
    }
    uint8_t *bytes = out;
    for (size_t i = 0; i < c->count; ++i) {
        memcpy(bytes + 64*i, order[i]->key.bytes, 32);
        memcpy(bytes + 64*i + 32, order[i]->checksum.bytes, 32);
    }
    *used = c->count * 64;
    return ZSC_OK;
}
