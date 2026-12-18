/* SPDX-License-Identifier: Apache-2.0 */
#include "zvirtualmesh/zvirtualmesh.h"
#include <string.h>

static bool valid(const struct zvm_page_cache *c)
{
    return c && c->slots && c->max_resident_pages &&
           c->resident <= c->max_resident_pages && c->vram_bytes <= c->max_vram_bytes;
}

static struct zvm_page_slot *lookup(struct zvm_page_cache *c, uint32_t id)
{
    if (valid(c))
        for (size_t i = c->resident; i; --i)
            if (c->slots[i-1].page_id == id) return &c->slots[i-1];
    return NULL;
}

bool zvm_cache_touch(struct zvm_page_cache *c, uint32_t id)
{
    struct zvm_page_slot *s = lookup(c, id);
    if (!s) return false;
    struct zvm_page_slot *last = c->slots + (c->resident - 1);
    if (s != last) {
        struct zvm_page_slot saved = *s;
        memmove(s, s+1, (size_t)(last-s) * sizeof *s);
        *last = saved;
    }
    return true;
}

bool zvm_cache_pin(struct zvm_page_cache *c, uint32_t id)
{
    struct zvm_page_slot *s = lookup(c, id);
    if (!s || s->pins == UINT32_MAX) return false;
    ++s->pins;
    return true;
}

bool zvm_cache_unpin(struct zvm_page_cache *c, uint32_t id)
{
    struct zvm_page_slot *s = lookup(c, id);
    if (!s || !s->pins) return false;
    --s->pins;
    return true;
}

/* Plan first so a failed admission cannot partially evict the cache. */
static bool reserve(struct zvm_page_cache *c, uint64_t bytes)
{
    uint64_t limit = c->max_vram_bytes - bytes;
    uint64_t used = c->vram_bytes;
    size_t end = 0, victims = 0;
    while (used > limit || c->resident - victims >= c->max_resident_pages) {
        if (end == c->resident) return false;
        const struct zvm_page_slot *s = &c->slots[end++];
        if (s->root || s->pins) continue;
        used -= s->bytes;
        ++victims;
    }
    if (!victims) return true;
    size_t kept = 0;
    for (size_t i = 0; i < c->resident; ++i) {
        struct zvm_page_slot s = c->slots[i];
        if (i >= end || s.root || s.pins) c->slots[kept++] = s;
    }
    c->resident = kept;
    c->vram_bytes = used;
    return true;
}

bool zvm_cache_install(struct zvm_page_cache *c, uint32_t id,
                       uint64_t digest, uint64_t bytes, bool root)
{
    if (!valid(c) || !bytes || bytes > c->max_vram_bytes) return false;
    struct zvm_page_slot *s = lookup(c, id);
    if (s) {
        if (s->digest != digest || s->bytes != bytes) return false;
        s->root |= root;
        return zvm_cache_touch(c, id);
    }
    if (!reserve(c, bytes)) return false;
    c->slots[c->resident++] = (struct zvm_page_slot){digest, bytes, id, 0, root};
    c->vram_bytes += bytes;
    return true;
}
