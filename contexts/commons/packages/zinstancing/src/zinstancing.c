// SPDX-License-Identifier: Apache-2.0
#include "zins_internal.h"

bool zins_add(zins_ranges *r, const void *p, size_t n, size_t width)
{
    uintptr_t a = (uintptr_t)p;
    if (!a || !n || n > (UINTPTR_MAX - a) / width || r->count >= 24)
        return false;
    uintptr_t end = a + n * width;
    for (unsigned i = 0; i < r->count; ++i)
        if (a < r->span[i].end && end > r->span[i].begin)
            return false;
    r->span[r->count].begin = a;
    r->span[r->count++].end = end;
    return true;
}

bool zins_buffers(zins_ranges *r, const zins_output *o)
{
    return zins_add(r, o, 1, sizeof *o) &&
           zins_add(r, o->ids, o->capacity, sizeof *o->ids) &&
           zins_add(r, o->items, o->capacity, sizeof *o->items) &&
           zins_add(r, o->cursor, o->buckets, sizeof *o->cursor) &&
           zins_add(r, o->draw_key, o->buckets, sizeof *o->draw_key) &&
           zins_add(r, o->draw, o->buckets, sizeof *o->draw);
}

static bool storage(zins_ranges *r, const zins_world *w)
{
    return zins_add(r, w->x, w->count, sizeof(float)) &&
           zins_add(r, w->y, w->count, sizeof(float)) &&
           zins_add(r, w->z, w->count, sizeof(float)) &&
           zins_add(r, w->radius, w->count, sizeof(float)) &&
           zins_add(r, w->mesh_id, w->count, sizeof(uint32_t)) &&
           zins_add(r, w->material_id, w->count, sizeof(uint32_t)) &&
           zins_add(r, w->cluster_sphere, w->clusters, sizeof(zins_sphere)) &&
           zins_add(r, w->start, w->clusters + 1, sizeof(uint32_t)) &&
           zins_add(r, w->geometry, w->meshes * 4, sizeof(zins_geometry));
}

static bool enclosed(const zins_world *w, uint32_t i, zins_sphere s)
{
    double x = (double)w->x[i] - s.x, y = (double)w->y[i] - s.y;
    double z = (double)w->z[i] - s.z, gap = (double)s.radius - w->radius[i];
    return w->mesh_id[i] < w->meshes && w->material_id[i] < w->materials &&
           w->radius[i] > 0 && gap >= 0 && x*x + y*y + z*z <= gap*gap;
}

static bool cluster(const zins_world *w, uint32_t c)
{
    zins_sphere s = w->cluster_sphere[c];
    if (!isfinite(s.radius) || w->start[c] >= w->start[c+1] ||
        w->start[c+1] > w->count)
        return false;
    for (uint32_t i = w->start[c]; i < w->start[c+1]; ++i)
        if (!enclosed(w, i, s))
            return false;
    return true;
}

bool zins_validate(zins_ranges *r, const zins_world *w)
{
    if (!zins_add(r, w, 1, sizeof *w) || w->clusters == UINT32_MAX ||
        !w->materials || w->meshes > UINT32_MAX / 4 / w->materials ||
        !storage(r, w) || w->start[0] || w->start[w->clusters] != w->count)
        return false;
    for (uint32_t i = 0; i < w->meshes * 4; ++i) {
        zins_geometry g = w->geometry[i];
        if (!g.index_count || g.index_count % 3 || g.first_index > UINT32_MAX - g.index_count)
            return false;
    }
    for (uint32_t c = 0; c < w->clusters; ++c)
        if (!cluster(w, c))
            return false;
    return true;
}

// Portable SHA3-256 sponge, absorbing little-endian 32-bit words.
static uint64_t rotate(uint64_t x, unsigned n)
{
    return (x << n) | (x >> (64-n));
}

static void permute(uint64_t a[25])
{
    static const unsigned shift[24] = {
        1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44
    };
    static const unsigned lane[24] = {
        10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1
    };
    uint8_t rc = 1;
    for (unsigned round = 0; round < 24; ++round) {
        uint64_t row[5];
        for (unsigned i = 0; i < 5; ++i)
            row[i] = a[i] ^ a[i+5] ^ a[i+10] ^ a[i+15] ^ a[i+20];
        for (unsigned i = 0; i < 5; ++i) {
            uint64_t delta = row[(i+4)%5] ^ rotate(row[(i+1)%5], 1);
            for (unsigned j = i; j < 25; j += 5)
                a[j] ^= delta;
        }
        uint64_t carry = a[1];
        for (unsigned i = 0; i < 24; ++i) {
            uint64_t next = a[lane[i]];
            a[lane[i]] = rotate(carry, shift[i]);
            carry = next;
        }
        for (unsigned j = 0; j < 25; j += 5) {
            for (unsigned i = 0; i < 5; ++i)
                row[i] = a[j+i];
            for (unsigned i = 0; i < 5; ++i)
                a[j+i] = row[i] ^ (~row[(i+1)%5] & row[(i+2)%5]);
        }
        for (unsigned j = 0; j < 7; ++j) {
            if (rc & 1)
                a[0] ^= UINT64_C(1) << ((1u << j)-1);
            rc = (uint8_t)((rc << 1) ^ ((rc >> 7) * 0x71));
        }
    }
}

typedef struct { uint64_t a[25]; unsigned used; } sponge;

static void absorb(sponge *s, uint32_t word)
{
    s->a[s->used/2] ^= (uint64_t)word << (32 * (s->used%2));
    if (++s->used == 34) {
        permute(s->a);
        s->used = 0;
    }
}

bool zins_digest(const zins_output *o, uint8_t digest[32])
{
    zins_ranges r = {0};
    if (!zins_buffers(&r, o) || !zins_add(&r, digest, 32, 1) ||
        o->visible > o->capacity || o->draws > o->buckets)
        return false;
    sponge s = {0};
    absorb(&s, o->draws);
    absorb(&s, o->visible);
    for (uint32_t i = 0; i < o->draws; ++i) {
        zins_draw_indirect d = o->draw[i];
        absorb(&s, o->draw_key[i]);
        absorb(&s, d.index_count);
        absorb(&s, d.instance_count);
        absorb(&s, d.first_index);
        absorb(&s, (uint32_t)d.vertex_offset);
        absorb(&s, d.first_instance);
    }
    for (uint32_t i = 0; i < o->visible; ++i)
        absorb(&s, o->ids[i]);
    s.a[s.used/2] ^= UINT64_C(6) << (32 * (s.used%2));
    s.a[16] ^= UINT64_C(1) << 63;
    permute(s.a);
    for (unsigned i = 0; i < 32; ++i)
        digest[i] = (uint8_t)(s.a[i/8] >> (8 * (i%8)));
    return true;
}
