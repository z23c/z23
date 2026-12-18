/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zshader_pso_init(struct zshader_pso_cache *c, struct zshader_pso_slot *slots,
                      uint32_t capacity, void *storage, size_t bytes, uint32_t stride)
{
    if (!c || !slots || !storage || !stride || !capacity || capacity > bytes / stride ||
        SIZE_MAX / capacity < sizeof *slots)
        return false;
    *c = (struct zshader_pso_cache){
        .slots = slots, .storage = storage, .capacity = capacity, .stride = stride
    };
    return true;
}

static bool ready(const struct zshader_pso_cache *c)
{
    return c && c->capacity && c->storage && c->slots && c->stride && c->count <= c->capacity;
}

static uint32_t find(const struct zshader_pso_cache *c, uint64_t key)
{
    for (uint32_t i = 0; i < c->count; ++i)
        if (c->slots[i].key == key)
            return i;
    return c->count;
}

/* Only metadata moves. The final slot is the most recently used. */
static unsigned char *touch(struct zshader_pso_cache *c, uint32_t i)
{
    struct zshader_pso_slot s = c->slots[i];
    memmove(c->slots+i, c->slots+i+1, (c->count-i-1) * sizeof s);
    c->slots[c->count-1] = s;
    return c->storage + (size_t)s.index * c->stride;
}

bool zshader_pso_put(struct zshader_pso_cache *c, uint64_t key,
                     const void *blob, size_t size)
{
    if (!ready(c) || !key || !blob || !size || size > c->stride)
        return false;
    uint32_t i = find(c, key);
    if (i == c->capacity) {
        i = 0;
        ++c->evictions;
    } else if (i == c->count) {
        c->slots[i].index = i;
        ++c->count;
    }
    c->slots[i].key = key;
    c->slots[i].size = (uint32_t)size;
    memmove(touch(c, i), blob, size);
    return true;
}

const void *zshader_pso_get(struct zshader_pso_cache *c, uint64_t key, size_t *size)
{
    if (!size)
        return NULL;
    *size = 0;
    if (!ready(c) || !key)
        return NULL;
    uint32_t i = find(c, key);
    if (i == c->count) {
        ++c->misses;
        return NULL;
    }
    ++c->hits;
    *size = c->slots[i].size;
    return touch(c, i);
}

enum { HEADER = 8, RECORD = 12, DIGEST = 32 };

size_t zshader_pso_serialize(const struct zshader_pso_cache *c, void *dst, size_t cap)
{
    if (!ready(c))
        return 0;
    size_t total = HEADER + DIGEST;
    for (uint32_t i = 0; i < c->count; ++i) {
        size_t n = c->slots[i].size;
        if (SIZE_MAX-total < RECORD || n > SIZE_MAX-total-RECORD)
            return 0;
        total += RECORD+n;
    }
    if (!dst)
        return total;
    if (cap < total)
        return 0;
    unsigned char *p = dst;
    memcpy(p, "PSO1", 4);
    zs_write(p+4, c->count, 4);
    p += HEADER;
    for (uint32_t i = 0; i < c->count; ++i) {
        struct zshader_pso_slot s = c->slots[i];
        zs_write(p, s.key, 8);
        zs_write(p+8, s.size, 4);
        memcpy(p+RECORD, c->storage + (size_t)s.index*c->stride, s.size);
        p += RECORD;
        p += s.size;
    }
    zs_sha3(dst, total-DIGEST, p);
    return total;
}

static bool records(const unsigned char *start, size_t left, uint32_t count, uint32_t stride)
{
    const unsigned char *p = start;
    for (uint32_t i = 0; i < count; ++i) {
        if (left < RECORD)
            return false;
        uint64_t key = zs_read(p, 8);
        size_t n = zs_read(p+8, 4);
        if (!key || !n || n > stride || n > left-RECORD)
            return false;
        for (const unsigned char *q = start; q < p; q += RECORD + zs_read(q+8, 4))
            if (zs_read(q, 8) == key)
                return false;
        left -= RECORD+n;
        p += RECORD+n;
    }
    return left == 0;
}

bool zshader_pso_deserialize(struct zshader_pso_cache *c, const void *src, size_t size)
{
    const unsigned char *p = src;
    if (!ready(c) || !p || size < HEADER+DIGEST || memcmp(p, "PSO1", 4))
        return false;
    uint32_t count = (uint32_t)zs_read(p+4, 4);
    if (count > c->capacity)
        return false;
    unsigned char digest[DIGEST];
    size -= DIGEST;
    zs_sha3(src, size, digest);
    p += HEADER;
    if (memcmp(digest, (const unsigned char *)src+size, DIGEST) ||
        !records(p, size-HEADER, count, c->stride))
        return false;
    c->hits = c->misses = c->evictions = 0;
    c->count = count;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t n = (uint32_t)zs_read(p+8, 4);
        c->slots[i] = (struct zshader_pso_slot){zs_read(p, 8), n, i};
        memcpy(c->storage + (size_t)i*c->stride, p+RECORD, n);
        p += RECORD;
        p += n;
    }
    return true;
}
