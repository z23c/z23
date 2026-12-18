/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmeshcook/zmeshcook.h"
#include "zassetgraph/zassetgraph.h"

#include <float.h>
#include <math.h>
#include <stdbit.h>
#include <string.h>

#define MAGIC UINT32_C(0x31434d5a)
#define HEADER_BYTES 24u
#define RECORD_BYTES 36u
#define OVERHEAD (HEADER_BYTES + ZMC_DIGEST_BYTES)
static_assert(sizeof(float) == 4 && FLT_RADIX == 2 && FLT_MANT_DIG == 24);
static_assert(ZMC_MIN_PAGE_BYTES >= OVERHEAD + RECORD_BYTES +
              20 * ZMESHLET_MAX_VERTS + 3 * ZMESHLET_MAX_TRIS);

static void put(uint8_t *p, uint64_t n, unsigned width)
{
    for (unsigned i = 0; i < width; ++i) p[i] = (uint8_t)(n >> (8*i));
}

static uint64_t get(const uint8_t *p, unsigned width)
{
    uint64_t n = 0;
    for (unsigned i = 0; i < width; ++i) n |= (uint64_t)p[i] << (8*i);
    return n;
}

static void put_float(uint8_t *p, float f)
{
    uint32_t bits;
    memcpy(&bits, &f, sizeof bits);
    put(p, bits, 4);
}

static float get_float(const uint8_t *p)
{
    uint32_t bits = (uint32_t)get(p, 4);
    float f;
    memcpy(&f, &bits, sizeof f);
    return f;
}

static void put_point(uint8_t *p, struct zmsh_vec3 v)
{
    put_float(p, v.x);
    put_float(p+4, v.y);
    put_float(p+8, v.z);
}

static struct zmsh_vec3 get_point(const uint8_t *p)
{
    return (struct zmsh_vec3){get_float(p), get_float(p+4), get_float(p+8)};
}

static uint64_t vertex_mask(uint32_t count)
{
    return UINT64_MAX >> (ZMESHLET_MAX_VERTS-count);
}

static size_t record_size(struct zml_packed_meshlet m, uint64_t exact)
{
    return RECORD_BYTES + 8u*m.vert_count + 3u*m.tri_count + 12u*stdc_count_ones(exact);
}

static void cross(const struct zmsh_vec3 *p, const uint8_t *t, double n[3])
{
    struct zmsh_vec3 a = p[t[0]], b = p[t[1]], c = p[t[2]];
    double u[] = {(double)b.x-a.x, (double)b.y-a.y, (double)b.z-a.z};
    double v[] = {(double)c.x-a.x, (double)c.y-a.y, (double)c.z-a.z};
    for (unsigned i = 0; i < 3; ++i) {
        unsigned j = (i+1)%3, k = (i+2)%3;
        n[i] = u[j]*v[k] - u[k]*v[j];
    }
}

/* Keep decoded positions within the cooked sphere. A triangle with an
 * unsafe normal after rounding makes the entire cluster use exact positions. */
static uint64_t safe_mask(const struct zmc_cluster *c, struct zmsh_vec3 *p, bool lossless)
{
    uint64_t exact = c->exact;
    for (uint32_t i = 0; i < c->vertex_count; ++i) {
        double x = (double)p[i].x-c->bounds.center[0], y = (double)p[i].y-c->bounds.center[1];
        double z = (double)p[i].z-c->bounds.center[2];
        if (lossless && memcmp(p+i, c->position+i, sizeof *p) != 0)
            exact |= UINT64_C(1) << i;
        if (sqrt(x*x + y*y + z*z) > c->bounds.radius) exact |= UINT64_C(1) << i;
        if ((exact >> i) & 1u) p[i] = c->position[i];
    }
    for (uint32_t i = 0; i < c->triangle_count; ++i) {
        double a[3], b[3];
        cross(c->position, c->triangle+3*i, a);
        cross(p, c->triangle+3*i, b);
        if (a[0]*b[0] + a[1]*b[1] + a[2]*b[2] <= 0) return vertex_mask(c->vertex_count);
        for (unsigned k = 0; k < 3; ++k)
            if (a[k] != 0 && a[k]*b[k] <= 0) return vertex_mask(c->vertex_count);
    }
    return exact;
}

static size_t encode(const struct zmc_cluster *c, uint8_t *out, size_t capacity,
                     bool lossless)
{
    uint32_t ids[ZMESHLET_MAX_VERTS];
    uint64_t words[ZMESHLET_MAX_VERTS];
    uint8_t tris[3 * ZMESHLET_MAX_TRIS];
    struct zmsh_vec3 decoded[ZMESHLET_MAX_VERTS];
    struct zml_packed_meshlet m;
    for (uint32_t i = 0; i < ZMESHLET_MAX_VERTS; ++i) ids[i] = i;
    struct zml_cluster_view view = {c->position, c->vertex_count, ids, c->vertex_count,
                                    c->triangle, c->triangle_count};
    if (!zml_pack_meshlet(&view, c->normal, &m, words, ZMESHLET_MAX_VERTS, tris, sizeof tris) ||
        !zml_unpack_meshlet(&m, words, decoded, NULL, ZMESHLET_MAX_VERTS)) return SIZE_MAX;
    uint64_t mask = safe_mask(c, decoded, lossless);
    size_t size = record_size(m, mask);
    if (size > capacity) return 0;
    for (unsigned i = 0; i < 3; ++i) {
        put_float(out+4*i, m.origin[i]);
        put_float(out+12+4*i, m.step[i]);
    }
    put(out+24, m.vert_count, 2);
    put(out+26, m.tri_count, 2);
    put(out+28, mask, 8);
    out += RECORD_BYTES;
    for (uint32_t i = 0; i < m.vert_count; ++i) put(out+8*i, words[i], 8);
    out += 8u*m.vert_count;
    memcpy(out, tris, 3u*m.tri_count);
    out += 3u*m.tri_count;
    for (uint32_t i = 0; i < m.vert_count; ++i) {
        if (!((mask >> i) & 1u)) continue;
        put_point(out, c->position[i]);
        out += 12;
    }
    return size;
}

static bool header(uint8_t *buffer, size_t used, struct zmc_page *page)
{
    page->bytes = (uint32_t)(used + ZMC_DIGEST_BYTES);
    put(buffer, MAGIC, 4);
    put(buffer+4, page->id, 4);
    put(buffer+8, page->group, 4);
    put(buffer+12, page->first_cluster, 4);
    put(buffer+16, page->cluster_count, 4);
    put(buffer+20, page->bytes, 4);
    if (zag_sha3_256(buffer, used, page->digest) != ZAG_OK) return false;
    memcpy(buffer+used, page->digest, ZMC_DIGEST_BYTES);
    return true;
}

struct page_writer {
    uint8_t *buffer;
    size_t budget;
    zmc_page_sink sink;
    void *context;
    uint64_t next_id;
};

static uint32_t page_run(const struct zmc_hierarchy *mesh, struct page_writer *w,
                         uint32_t group, uint32_t first, uint32_t end)
{
    struct zmc_page page = {.id = (uint32_t)w->next_id, .group = group, .first_cluster = first};
    size_t used = HEADER_BYTES;
    if (w->next_id > UINT32_MAX) return 0;
    for (uint32_t i = first; i < end; ++i) {
        size_t n = encode(mesh->clusters+i, w->buffer+used, w->budget-used-ZMC_DIGEST_BYTES,
                          mesh->groups[group].child_count == 0);
        if (n == SIZE_MAX) return 0;
        if (!n) break;
        used += n;
        ++page.cluster_count;
    }
    if (!page.cluster_count || !header(w->buffer, used, &page) ||
        !w->sink(w->context, &page, w->buffer)) return 0;
    ++w->next_id;
    return page.cluster_count;
}

bool zmc_pack_pages(const struct zmc_hierarchy *mesh, uint32_t first_page_id,
                    uint8_t *buffer, size_t budget, zmc_page_sink sink, void *context)
{
    if (!mesh || !mesh->groups || !mesh->clusters || !mesh->group_count || !first_page_id ||
        !buffer || budget < ZMC_MIN_PAGE_BYTES || budget > UINT32_MAX || !sink) return false;
    struct page_writer w = {buffer, budget, sink, context, first_page_id};
    for (uint32_t i = mesh->group_count; i-- > 0;) {
        const struct zmc_group *g = mesh->groups+i;
        uint32_t end = g->first_cluster + g->cluster_count;
        for (uint32_t j = g->first_cluster; j < end;) {
            uint32_t count = page_run(mesh, &w, i, j, end);
            if (!count) return false;
            j += count;
        }
    }
    return true;
}

static bool decode_indices(struct zmc_cluster *c, const uint8_t *p)
{
    for (uint32_t i = 0; i < c->triangle_count; ++i) {
        const uint8_t *t = p+3*i;
        if (t[0] >= c->vertex_count || t[1] >= c->vertex_count || t[2] >= c->vertex_count ||
            t[0] == t[1] || t[1] == t[2] || t[2] == t[0]) return false;
    }
    memcpy(c->triangle, p, 3*c->triangle_count);
    return true;
}

static bool decode_exact(struct zmc_cluster *c, const uint8_t *p)
{
    for (uint32_t i = 0; i < c->vertex_count; ++i) {
        if (!((c->exact >> i) & 1u)) continue;
        struct zmsh_vec3 v = get_point(p);
        if (!isfinite(v.x) || !isfinite(v.y) || !isfinite(v.z)) return false;
        c->position[i] = v;
        p += 12;
    }
    return true;
}

static size_t decode(const uint8_t *p, size_t available, uint32_t group, struct zmc_cluster *c)
{
    if (available < RECORD_BYTES) return 0;
    struct zml_packed_meshlet m = {
        .vert_count = (uint16_t)get(p+24, 2), .tri_count = (uint16_t)get(p+26, 2)
    };
    if (m.vert_count < 3 || m.vert_count > ZMESHLET_MAX_VERTS ||
        !m.tri_count || m.tri_count > ZMESHLET_MAX_TRIS) return 0;
    uint64_t mask = get(p+28, 8);
    size_t length = record_size(m, mask);
    if (length > available || (mask & ~vertex_mask(m.vert_count))) return 0;
    for (unsigned i = 0; i < 3; ++i) {
        m.origin[i] = get_float(p+4*i);
        m.step[i] = get_float(p+12+4*i);
    }
    *c = (struct zmc_cluster){.group = group, .vertex_count = m.vert_count,
        .triangle_count = m.tri_count, .exact = mask, .bounds.cone.cutoff = 1};
    uint64_t words[ZMESHLET_MAX_VERTS];
    p += RECORD_BYTES;
    for (uint32_t i = 0; i < m.vert_count; ++i) words[i] = get(p+8*i, 8);
    p += 8u*m.vert_count;
    if (!zml_unpack_meshlet(&m, words, c->position, c->normal, ZMESHLET_MAX_VERTS) ||
        !decode_indices(c, p) || !decode_exact(c, p+3u*m.tri_count)) return 0;
    return length;
}

static bool read_header(const uint8_t *bytes, size_t size, struct zmc_page *p, size_t capacity)
{
    if (!bytes || size < OVERHEAD || size > UINT32_MAX || get(bytes, 4) != MAGIC ||
        get(bytes+20, 4) != size) return false;
    *p = (struct zmc_page){
        .id = (uint32_t)get(bytes+4, 4), .group = (uint32_t)get(bytes+8, 4),
        .first_cluster = (uint32_t)get(bytes+12, 4), .cluster_count = (uint32_t)get(bytes+16, 4),
        .bytes = (uint32_t)size
    };
    if (!p->id || !p->cluster_count || p->cluster_count > capacity ||
        p->cluster_count > UINT32_MAX-p->first_cluster) return false;
    size_t data = size-ZMC_DIGEST_BYTES;
    return zag_sha3_256(bytes, data, p->digest) == ZAG_OK &&
           memcmp(p->digest, bytes+data, ZMC_DIGEST_BYTES) == 0;
}

bool zmc_unpack_page(const uint8_t *bytes, size_t size, struct zmc_page *page,
                     struct zmc_cluster *out, size_t capacity)
{
    if (!page) return false;
    *page = (struct zmc_page){0};
    struct zmc_page p;
    if (!out || !read_header(bytes, size, &p, capacity)) return false;
    size_t end = size-ZMC_DIGEST_BYTES, offset = HEADER_BYTES;
    for (uint32_t i = 0; i < p.cluster_count; ++i) {
        size_t n = decode(bytes+offset, end-offset, p.group, out+i);
        if (!n) return false;
        offset += n;
    }
    if (offset != end) return false;
    *page = p;
    return true;
}
