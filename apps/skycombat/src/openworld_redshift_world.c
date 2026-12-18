/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_redshift.h"
#include "external/glad.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    LAND_STEPS = 160, LAND_TEX_SIZE = 2048, TREE_COUNT = 2600,
    COACH_COUNT = 8, LOCO_RED_BOXES = 6, BOX_INDICES = 36
};
static const float land_x = -1600.0f;
static const float land_z = -900.0f;
static const float land_w = 3400.0f;
static const float land_d = 3500.0f;
static const float tau = 6.28318530718f;

struct vertex {
    float p[3], n[3], uv[2];
};

struct geometry {
    struct vertex *vertices;
    uint32_t *indices;
    unsigned nv, ni, cv, ci;
    bool failed;
};

struct dimensions {
    struct rs_vec3 p, size;
};

static struct rs_basis at(struct rs_basis b, float x, float y, float z)
{
    b.o = rs_basis_local(b, x, y, z);
    return b;
}

static struct rs_basis identity(void)
{
    return (struct rs_basis){{0,0,0}, {1,0,0}, {0,1,0}, {0,0,1}};
}

static struct rs_basis yaw_basis(float x, float y, float z, float angle)
{
    return rs_basis_facing(rs_v3(x, y, z), rs_v3(sinf(angle), 0, cosf(angle)), 0);
}

static uint32_t hash(uint32_t n)
{
    n ^= n >> 16;
    n *= UINT32_C(0x7feb352d);
    n ^= n >> 15;
    n *= UINT32_C(0x846ca68b);
    return n ^ (n >> 16);
}

static float random01(uint32_t n)
{
    return (float)(hash(n) >> 8) * (1.0f / 16777216.0f);
}

static float unit(float n)
{
    return fminf(1, fmaxf(0, n));
}

static float smooth(float n)
{
    n = unit(n);
    return n * n * (3 - 2 * n);
}

static float mix(float a, float b, float t)
{
    return a + (b - a) * t;
}

static float noise(float x, float z)
{
    int i = (int)floorf(x), k = (int)floorf(z);
    float u = smooth(x - i), v = smooth(z - k);
    uint32_t key = (uint32_t)i + UINT32_C(1973) * (uint32_t)k;
    float a = mix(random01(key), random01(key + 1), u);
    float b = mix(random01(key + 1973), random01(key + 1974), u);
    return mix(a, b, v);
}

static void *grow(void *previous, unsigned *capacity, size_t stride)
{
    unsigned next = *capacity ? 2 * *capacity : 512;
    void *p = realloc(previous, next * stride);
    if (p) *capacity = next;
    return p;
}

static void vertex_add(struct geometry *g, struct rs_vec3 p, struct rs_vec3 n,
                       float u, float v)
{
    if (g->failed) return;
    if (g->nv == g->cv) {
        void *p_new = grow(g->vertices, &g->cv, sizeof(*g->vertices));
        if (!p_new) {
            g->failed = true;
            return;
        }
        g->vertices = p_new;
    }
    g->vertices[g->nv++] = (struct vertex){{p.x,p.y,p.z}, {n.x,n.y,n.z}, {u,v}};
}

static void index_add(struct geometry *g, uint32_t index)
{
    if (g->failed) return;
    if (g->ni == g->ci) {
        void *p = grow(g->indices, &g->ci, sizeof(*g->indices));
        if (!p) {
            g->failed = true;
            return;
        }
        g->indices = p;
    }
    g->indices[g->ni++] = index;
}

static void triangle_indices(struct geometry *g, uint32_t a, uint32_t b, uint32_t c)
{
    index_add(g, a);
    index_add(g, b);
    index_add(g, c);
}

static void face(struct geometry *g, struct rs_basis b, const struct rs_vec3 *p,
                 unsigned count)
{
    uint32_t base = g->nv;
    struct rs_vec3 a = rs_v3_sub(p[1], p[0]), c = rs_v3_sub(p[2], p[0]);
    struct rs_vec3 n = rs_v3_cross(a, c);
    if (rs_v3_dot(n, n) < 1e-12f && count == 4) {
        c = rs_v3_sub(p[3], p[0]);
        n = rs_v3_cross(a, c);
    }
    n = rs_v3_norm(rs_v3_add(rs_v3_mul(b.x, n.x),
                   rs_v3_add(rs_v3_mul(b.y, n.y), rs_v3_mul(b.z, n.z))));
    for (unsigned i = 0; i < count; ++i)
        vertex_add(g, rs_basis_local(b, p[i].x, p[i].y, p[i].z), n,
                   (i == 1 || i == 2) ? 1 : 0, i >= 2 ? 1 : 0);
    triangle_indices(g, base, base + 1, base + 2);
    if (count == 4) triangle_indices(g, base, base + 2, base + 3);
}

static void box(struct geometry *g, struct rs_basis basis, float x, float y, float z,
                float sx, float sy, float sz)
{
    float l = x - sx * .5f, r = x + sx * .5f;
    float b = y - sy * .5f, t = y + sy * .5f;
    float f = z - sz * .5f, a = z + sz * .5f;
    const struct rs_vec3 p[] = {
        {l,b,f}, {r,b,f}, {r,t,f}, {l,t,f},
        {l,b,a}, {r,b,a}, {r,t,a}, {l,t,a}
    };
    static const unsigned side[][4] = {
        {0,3,2,1}, {4,5,6,7}, {0,4,7,3},
        {1,2,6,5}, {3,7,6,2}, {0,1,5,4}
    };
    for (unsigned i = 0; i < 6; ++i) {
        const unsigned *q = side[i];
        const struct rs_vec3 panel[] = {p[q[0]], p[q[1]], p[q[2]], p[q[3]]};
        face(g, basis, panel, 4);
    }
}

static void boxes(struct geometry *g, struct rs_basis b, const struct dimensions *parts,
                  unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        struct rs_vec3 p = parts[i].p, s = parts[i].size;
        box(g, b, p.x, p.y, p.z, s.x, s.y, s.z);
    }
}

static void cone(struct geometry *g, struct rs_basis b, unsigned sides,
                 float height, float r0, float r1)
{
    for (unsigned i = 0; i < sides; ++i) {
        float a = tau * i / sides, c = tau * (i + 1) / sides;
        float x = cosf(a), z = sinf(a), u = cosf(c), v = sinf(c);
        const struct rs_vec3 wall[] = {{x*r0,0,z*r0}, {x*r1,height,z*r1},
                                      {u*r1,height,v*r1}, {u*r0,0,v*r0}};
        const struct rs_vec3 top[] = {{0,height,0}, wall[2], wall[1]};
        const struct rs_vec3 bottom[] = {{0,0,0}, wall[0], wall[3]};
        face(g, b, wall, 4);
        face(g, b, top, 3);
        face(g, b, bottom, 3);
    }
}

static struct rs_vec3 basis_dir(struct rs_basis b, struct rs_vec3 v)
{
    return rs_v3_add(rs_v3_mul(b.x, v.x),
                     rs_v3_add(rs_v3_mul(b.y, v.y), rs_v3_mul(b.z, v.z)));
}

static struct rs_basis basis_along(struct rs_basis b, struct rs_vec3 p0,
                                   struct rs_vec3 p1, float *length_out)
{
    struct rs_vec3 d = rs_v3_sub(p1, p0);
    float len = rs_v3_len(d);
    if (length_out) *length_out = len;
    struct rs_vec3 dir = len > 1e-5f ? rs_v3_mul(d, 1.0f / len) : rs_v3(0, 1, 0);
    struct rs_vec3 ref = fabsf(dir.y) < .9f ? rs_v3(0, 1, 0) : rs_v3(1, 0, 0);
    struct rs_vec3 lx = rs_v3_norm(rs_v3_cross(dir, ref));
    struct rs_vec3 lz = rs_v3_cross(lx, dir);
    return (struct rs_basis){
        rs_basis_local(b, p0.x, p0.y, p0.z),
        basis_dir(b, lx), basis_dir(b, dir), basis_dir(b, lz)
    };
}

static void strut_cone(struct geometry *g, struct rs_basis b, struct rs_vec3 p0,
                       struct rs_vec3 p1, unsigned sides, float r0, float r1)
{
    float len = 0;
    struct rs_basis axis = basis_along(b, p0, p1, &len);
    if (len > 1e-4f) cone(g, axis, sides, len, r0, r1);
}

static void strut_box(struct geometry *g, struct rs_basis b, struct rs_vec3 p0,
                      struct rs_vec3 p1, float wx, float wz)
{
    float len = 0;
    struct rs_basis axis = basis_along(b, p0, p1, &len);
    if (len > 1e-4f) box(g, axis, 0, len * .5f, 0, wx, len, wz);
}

static void dome(struct geometry *g, struct rs_basis b, unsigned sides, unsigned rings,
                 float rx, float ry, float rz)
{
    const float qpi = tau * .25f;
    for (unsigned j = 0; j < rings; ++j) {
        float t0 = qpi * (float)j / rings, t1 = qpi * (float)(j + 1) / rings;
        float c0 = cosf(t0), s0 = sinf(t0), c1 = cosf(t1), s1 = sinf(t1);
        for (unsigned i = 0; i < sides; ++i) {
            float a = tau * i / sides, c = tau * (i + 1) / sides;
            struct rs_vec3 p0 = {cosf(a)*c0*rx, s0*ry, sinf(a)*c0*rz};
            struct rs_vec3 p1 = {cosf(a)*c1*rx, s1*ry, sinf(a)*c1*rz};
            struct rs_vec3 p2 = {cosf(c)*c1*rx, s1*ry, sinf(c)*c1*rz};
            struct rs_vec3 p3 = {cosf(c)*c0*rx, s0*ry, sinf(c)*c0*rz};
            if (j + 1 == rings) {
                const struct rs_vec3 cap[] = {p0, {0, ry, 0}, p3};
                face(g, b, cap, 3);
            } else {
                const struct rs_vec3 quad[] = {p0, p1, p2, p3};
                face(g, b, quad, 4);
            }
        }
    }
}

static void mesh_free(struct rs_mesh_gpu *m)
{
    if (m->inst_vbo) glDeleteBuffers(1, &m->inst_vbo);
    if (m->ebo) glDeleteBuffers(1, &m->ebo);
    if (m->vbo) glDeleteBuffers(1, &m->vbo);
    if (m->vao) glDeleteVertexArrays(1, &m->vao);
    *m = (struct rs_mesh_gpu){0};
}

static bool mesh_upload(struct rs_mesh_gpu *m, struct geometry *g)
{
    if (g->failed || !g->ni) return false;
    glGenVertexArrays(1, &m->vao);
    glGenBuffers(1, &m->vbo);
    glGenBuffers(1, &m->ebo);
    if (!m->vao || !m->vbo || !m->ebo) return false;
    glBindVertexArray(m->vao);
    glDisableVertexAttribArray(7);
    glBindBuffer(GL_ARRAY_BUFFER, m->vbo);
    glBufferData(GL_ARRAY_BUFFER, (GLsizeiptr)(sizeof(*g->vertices)*g->nv), g->vertices,
                 GL_STATIC_DRAW);
    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, m->ebo);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, (GLsizeiptr)(sizeof(*g->indices)*g->ni), g->indices,
                 GL_STATIC_DRAW);
    const size_t offsets[] = {offsetof(struct vertex, p), offsetof(struct vertex, n),
                              offsetof(struct vertex, uv)};
    for (unsigned i = 0; i < 3; ++i) {
        glEnableVertexAttribArray(i);
        glVertexAttribPointer(i, i == 2 ? 2 : 3, GL_FLOAT, GL_FALSE,
                              sizeof(struct vertex), (const void *)(uintptr_t)offsets[i]);
    }
    glBindVertexArray(0);
    m->index_count = g->ni;
    return glGetError() == GL_NO_ERROR;
}

static bool upload_and_release(struct rs_mesh_gpu *const *m, struct geometry *g, unsigned count)
{
    bool ok = true;
    for (unsigned i = 0; i < count; ++i) {
        if (ok && (g[i].ni || g[i].failed)) ok = mesh_upload(m[i], &g[i]);
        free(g[i].vertices);
        free(g[i].indices);
    }
    return ok;
}

static void grid_cell(struct geometry *g, unsigned x, unsigned z, unsigned stride)
{
    unsigned a = x + z * stride, b = a + stride;
    triangle_indices(g, a, b, b + 1);
    triangle_indices(g, a, b + 1, a + 1);
}

static void terrain_geometry(struct geometry *g)
{
    for (unsigned j = 0; j <= LAND_STEPS; ++j) {
        float v = (float)j / LAND_STEPS, z = land_z + land_d * v;
        for (unsigned i = 0; i <= LAND_STEPS; ++i) {
            float u = (float)i / LAND_STEPS, x = land_x + land_w * u;
            float dx = rs_sim_terrain_height(x - 1, z) - rs_sim_terrain_height(x + 1, z);
            float dz = rs_sim_terrain_height(x, z - 1) - rs_sim_terrain_height(x, z + 1);
            vertex_add(g, rs_v3(x, rs_sim_terrain_height(x, z), z),
                       rs_v3_norm(rs_v3(dx, 2, dz)), u, v);
        }
    }
    for (unsigned j = 0; j < LAND_STEPS; ++j)
        for (unsigned i = 0; i < LAND_STEPS; ++i)
            grid_cell(g, i, j, LAND_STEPS + 1);
}

static struct rs_vec3 field_parcel(float x, float z, float grain, float *seam_out)
{
    static const struct rs_vec3 palette[] = {
        {78,124,62}, {174,158,84}, {186,147,73}, {84,126,55}, {49,98,48},
        {103,131,59}, {154,162,79}, {194,161,76}, {54,114,58}, {148,116,74},
        {122,140,68}, {132,102,68}
    };
    float wx = 22 * noise(x * .0055f + 1.3f, z * .0038f) + 6 * noise(x * .017f, z * .015f + 11);
    float wz = 15 * noise(x * .0045f + 29, z * .0062f) + 5 * noise(x * .014f, z * .012f + 33);
    float xx = x + .275f * z + wx, zz = z - .275f * x + wz;
    int i = (int)floorf(xx / 128), j = (int)floorf(zz / 72);
    uint32_t id = hash((uint32_t)i + UINT32_C(737) * (uint32_t)j);
    float lx = xx - i * 128.0f, lz = zz - j * 72.0f;
    float u = 64 - fabsf(lx - 64), v = 36 - fabsf(lz - 36);
    if ((id & 3u) == 0 && lx > 64) {
        u = 32 - fabsf(lx - 96);
        id = hash(id + 91u);
    }
    float seam = fminf(u, v);
    *seam_out = seam;
    float t = (id % 3 == 0) ? xx : (id % 3 == 1 ? zz : (xx + zz) * .707f);
    float row = .5f + .5f * cosf(t * 1.75f);
    float headland = smooth((seam - 3.0f) / 4.5f);
    float furrow = (.13f * row * row * row + .10f * unit((sinf(.52f * t) - .90f) * 16)) * headland;
    struct rs_vec3 color = rs_v3_mul(palette[id % 12], .97f * (1 - furrow));
    float hedge = 1 - smooth((seam - 1.5f - 1.6f * grain) / 1.9f);
    color = rs_v3_mix(color, rs_v3_mul(rs_v3(44, 66, 33), .68f + .45f * grain), hedge);
    if (seam >= 2.2f && seam < 4.1f && (id & 7u) == 2u)
        color = rs_v3_mix(color, rs_v3(144, 138, 124), .65f);
    else if (seam >= 2.6f && seam < 6.0f && (id % 5u) == 1u)
        color = rs_v3_mix(color, rs_v3(166, 141, 104), 1 - smooth((seam - 3.6f) / 2.4f));
    return rs_v3_mul(color, .90f + .10f * smooth((seam - 2.0f) / 5.5f));
}

static struct rs_vec3 field_shore_and_lanes(struct rs_vec3 color, float x, float z, float grain)
{
    float shore = rs_sim_shore_dist(x, z);
    float reed = 1 - smooth((shore - 3.2f) / 9.5f);
    color = rs_v3_mix(color, rs_v3_mul(rs_v3(62, 86, 43), .85f + .28f * grain), reed);
    float silt = 1 - smooth((shore - 1.1f) / 3.4f);
    color = rs_v3_mix(color, rs_v3_mul(rs_v3(158, 148, 118), .86f + .26f * grain), silt);
    if (shore < 1.2f) {
        float pebble = .74f + .38f * noise(x * 2.4f + 7, z * 2.4f - 13);
        color = rs_v3_mul(rs_v3(138, 132, 116), pebble);
    }
    float sx = rs_sim_stream_x(z);
    float road_e = fabsf(x - sx - 68 - 4 * sinf(.038f * z));
    float road_w = fabsf(x - sx + 178 + 14 * sinf(.014f * z + 1.1f));
    float lane = fminf(road_e, road_w);
    float verge = 1 - smooth((lane - 2.2f) / 2.6f);
    color = rs_v3_mix(color, rs_v3(96, 108, 60), verge * .45f);
    float gravel = 1 - smooth((lane - 1.35f) / 1.55f);
    float rut = .92f + .14f * cosf(lane * 4.5f) * grain;
    return rs_v3_mix(color, rs_v3_mul(rs_v3(182, 158, 116), rut), gravel);
}

static struct rs_vec3 field(float x, float z)
{
    float grain = noise(x * 1.11f + 235, z * 1.43f);
    float patch = .62f * noise(x * .022f, z * .022f) + .38f * noise(x * .054f, z * .058f);
    float seam = 0;
    struct rs_vec3 color = field_parcel(x, z, grain, &seam);
    color = rs_v3_mix(color, rs_v3(47, 67, 42), smooth((patch - .60f) * 7.5f));
    float highland = smooth((fabsf(x - rs_sim_stream_x(z)) - 420.0f) / 380.0f);
    color = rs_v3_mix(color, rs_v3(62, 82, 48), highland * .38f);
    color = field_shore_and_lanes(color, x, z, grain);
    float sunlit = smooth((noise(x * .0028f, z * .0036f) - .20f) * 2.1f);
    return rs_v3_mul(color, (.76f + .28f * sunlit) * (.70f + .48f * patch + .24f * grain));
}

static bool terrain_texture(unsigned int *texture)
{
    uint8_t *pixels = malloc(LAND_TEX_SIZE * LAND_TEX_SIZE * 4u);
    if (!pixels) return false;
    uint8_t linear[256];
    for (unsigned i = 0; i < 256; ++i) {
        float s = i / 255.0f;
        float value = s <= .04045f ? s / 12.92f : powf((s + .055f) / 1.055f, 2.4f);
        linear[i] = (uint8_t)(255 * value + .5f);
    }
    for (unsigned j = 0; j < LAND_TEX_SIZE; ++j) {
        float z = land_z + land_d * (j + .5f) / LAND_TEX_SIZE;
        for (unsigned i = 0; i < LAND_TEX_SIZE; ++i) {
            float x = land_x + land_w * (i + .5f) / LAND_TEX_SIZE;
            struct rs_vec3 c = field(x, z);
            size_t p = 4u * (i + LAND_TEX_SIZE * j);
            pixels[p] = linear[(unsigned)fminf(255, c.x)];
            pixels[p + 1] = linear[(unsigned)fminf(255, c.y)];
            pixels[p + 2] = linear[(unsigned)fminf(255, c.z)];
            pixels[p + 3] = 255;
        }
    }
    glGenTextures(1, texture);
    if (!*texture) {
        free(pixels);
        return false;
    }
    glBindTexture(GL_TEXTURE_2D, *texture);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, LAND_TEX_SIZE, LAND_TEX_SIZE, 0,
                 GL_RGBA, GL_UNSIGNED_BYTE, pixels);
    free(pixels);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR_MIPMAP_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    if (GLAD_GL_EXT_texture_filter_anisotropic || GLAD_GL_ARB_texture_filter_anisotropic) {
        float limit = 1;
        glGetFloatv(GL_MAX_TEXTURE_MAX_ANISOTROPY_EXT, &limit);
        glTexParameterf(GL_TEXTURE_2D, GL_TEXTURE_MAX_ANISOTROPY_EXT, fminf(limit, 16));
    }
    glGenerateMipmap(GL_TEXTURE_2D);
    glBindTexture(GL_TEXTURE_2D, 0);
    return glGetError() == GL_NO_ERROR;
}

static float bank_range(float center, float z, float side)
{
    float lo = 0, hi = 65;
    for (int j = 0; j < 8; ++j) {
        float mid = (lo + hi)*.5f;
        if (rs_sim_shore_dist(center + mid*side,z) < 0) lo = mid;
        else hi = mid;
    }
    return fmaxf(hi, 1);
}

static void river_geometry(struct geometry *g)
{
    enum { STRIPS = 700, ACROSS = 12 };
    for (unsigned j = 0; j <= STRIPS; ++j) {
        float z = land_z + j * land_d / STRIPS;
        float center = rs_sim_stream_x(z);
        float west = bank_range(center, z, -1), east = bank_range(center, z, 1);
        for (unsigned i = 0; i <= ACROSS; ++i) {
            float u = (float)i / ACROSS;
            float offset = (2*u - 1)*(u < .5f ? west : east);
            vertex_add(g, rs_v3(center + offset, .07f, z),
                       rs_v3(0,1,0), u, (z - land_z) / 100);
        }
    }
    for (unsigned j = 0; j < STRIPS; ++j)
        for (unsigned i = 0; i < ACROSS; ++i)
            grid_cell(g, i, j, ACROSS + 1);
}

static void arch_faces(struct geometry *g, struct rs_basis b, float x, float y,
                       float nx, float ny, int side)
{
    const struct rs_vec3 stone[] = {{x,y,5.34f*side}, {nx,ny,5.34f*side},
                                    {nx,27.51f,5.34f*side}, {x,27.51f,5.34f*side}};
    const float z = 5.58f*side;
    struct rs_vec3 a0 = rs_v3(x,y,z), a1 = rs_v3(nx,ny,z);
    struct rs_vec3 a = rs_v3_mix(a0,a1,.018f), c = rs_v3_mix(a0,a1,.982f);
    const struct rs_vec3 trim[] = {
        a, c, {c.x*1.066f,7+(c.y-7)*1.066f,z},
        {a.x*1.066f,7+(a.y-7)*1.066f,z}
    };
    if (side < 0) {
        const struct rs_vec3 panel[] = {stone[1],stone[0],stone[3],stone[2]};
        const struct rs_vec3 t[] = {trim[1],trim[0],trim[3],trim[2]};
        face(&g[0], b, panel, 4);
        face(&g[1], b, t, 4);
    } else {
        face(&g[0], b, stone, 4);
        face(&g[1], b, trim, 4);
    }
}

static void arch_ring(struct geometry *g, struct rs_basis b)
{
    enum { ARCH_STEPS = 44 };
    for (unsigned j = 0; j < ARCH_STEPS; ++j) {
        float a = tau * .5f * ((float)j / ARCH_STEPS - .5f);
        float c = tau * .5f * ((float)(j + 1) / ARCH_STEPS - .5f);
        float x = 20 * sinf(a), nx = 20 * sinf(c);
        float y = 7 + 20 * cosf(a), ny = 7 + 20 * cosf(c);
        const struct rs_vec3 inside[] = {{x,y,-5.6f}, {nx,ny,-5.6f},
                                         {nx,ny,5.6f}, {x,y,5.6f}};
        face(&g[2], b, inside, 4);
        arch_faces(g, b, x, y, nx, ny, -1);
        arch_faces(g, b, x, y, nx, ny, 1);
    }
    for (int s = -1; s <= 1; s += 2)
        box(&g[1], b, 0, 27.77f, s*5.55f, 1.22f, 1.54f, .44f);
}

static void pier(struct geometry *g, struct rs_basis b, bool close)
{
    box(&g[0], b, 0, 11, 0, 8, 33.2f, 11.43f);
    box(&g[2], b, 0, 2.2f, 0, 9, 9.2f, 12.6f);
    box(&g[1], b, 0, 6.99f, 0, 9.6f, .57f, 13.1f);
    if (!close) return;
    for (int j = 0; j < 18; ++j) {
        float y = 7.55f + 1.12f*j;
        float shift = (random01(156u + (unsigned)j) - .5f) * 6;
        box(&g[2], b, 0, y, 0, 8.015f, .045f, 11.455f);
        box(&g[2], b, shift, y - .55f, 0, .052f, 1.09f, 11.455f);
    }
}

static void deck(struct geometry *g, struct rs_basis b)
{
    box(&g[0], b, 0, 30, 0, 48.04f, 5.5f, 10.7f);
    box(&g[1], b, 0, 32.76f, 0, 48.06f, .57f, 11.5f);
    box(&g[2], b, 0, 33.37f, 0, 48.02f, .71f, 10.92f);
    for (int s = -1; s <= 1; s += 2) {
        for (int j = 0; j < 12; ++j)
            box(&g[3], b, j*4 - 22, 34.39f, s*5.15f, .117f, 1.55f, .17f);
        box(&g[3], b, 0, 35.14f, s*5.15f, 48, .185f, .21f);
        box(&g[3], b, 0, 34.64f, s*5.15f, 48, .09f, .12f);
        box(&g[3], b, 0, 33.92f, s*1.16f, 48, .37f, .18f);
    }
    for (int j = 0; j < 48; ++j) box(&g[2], b, j - 23.5f, 33.8f, 0, .29f, .24f, 3.02f);
}

static bool make_viaduct(struct rs_world_gpu *w)
{
    struct geometry g[4] = {0};
    for (int k = -6; k <= 6; ++k) {
        struct rs_basis b = at(identity(), k*48, 0, 0);
        arch_ring(g, b);
        deck(g, b);
        pier(g, at(b, 24, 0, 0), abs(k) < 3);
    }
    pier(g, at(identity(), -312, 0, 0), false);
    struct rs_mesh_gpu *const meshes[] = {
        &w->viaduct_stone, &w->viaduct_pale, &w->viaduct_soot, &w->viaduct_iron
    };
    return upload_and_release(meshes, g, 4);
}

static void wheels(struct geometry *g, struct rs_basis b, float x, float radius, bool spoked)
{
    for (int s = -1; s <= 1; s += 2) {
        struct rs_basis axis = at(b, x, radius, s * 1.06f);
        axis.y = rs_v3_mul(b.z, (float)s);
        axis.z = rs_v3_mul(b.y, (float)-s);
        cone(&g[0], axis, 18, .30f, radius, radius);
        cone(&g[0], at(axis, 0, .02f, 0), 18, .08f, radius + .07f, radius + .07f);
        axis.o = rs_v3_mad(axis.o, axis.y, .28f);
        cone(&g[1], axis, 12, .08f, radius * .26f, radius * .21f);
        if (spoked) {
            for (int k = 0; k < 4; ++k) {
                float a = tau * k / 8.0f;
                struct rs_vec3 p0 = {cosf(a) * radius * .86f, .02f, sinf(a) * radius * .86f};
                struct rs_vec3 p1 = {-p0.x, .02f, -p0.z};
                strut_box(&g[1], axis, p0, p1, .06f, .04f);
            }
            box(&g[0], axis, 0, .03f, -radius * .52f, radius * .72f, .06f, radius * .24f);
        }
    }
}

static void loco_chassis_and_rods(struct geometry *g, struct rs_basis b)
{
    const struct dimensions frame[] = {
        {{-3.4f, 1.14f, 0}, {11.8f, 1.12f, 3.16f}},
        {{-3.2f, 1.82f, 0}, {11.6f, .18f, 3.74f}},
        {{2.68f, .78f, 0}, {.56f, .64f, 3.56f}},
        {{.95f, 1.12f, 1.48f}, {1.62f, .96f, .78f}},
        {{.95f, 1.12f, -1.48f}, {1.62f, .96f, .78f}}
    };
    boxes(&g[0], b, frame, sizeof(frame) / sizeof(*frame));
    for (int s = -1; s <= 1; s += 2) {
        strut_box(&g[0], b, rs_v3(2.65f, .62f, s * 1.48f), rs_v3(3.85f, .24f, 0), .12f, .16f);
        strut_box(&g[0], b, rs_v3(2.65f, 1.12f, s * 1.32f), rs_v3(3.85f, .34f, 0), .10f, .10f);
        struct rs_basis buf = {rs_basis_local(b, 2.75f, .90f, s * .94f), b.z, b.x, b.y};
        cone(&g[1], buf, 12, .42f, .18f, .28f);
        box(&g[1], b, -3.55f, .90f, s * 1.44f, 5.20f, .14f, .07f);
        box(&g[1], b, -.20f, 1.06f, s * 1.50f, 2.65f, .11f, .06f);
    }
    for (int i = -3; i <= 3; ++i) {
        float z = i * .42f;
        strut_box(&g[0], b, rs_v3(2.70f, 1.12f, z), rs_v3(3.78f - fabsf(z) * .52f, .24f, z * .65f),
                  .07f, .07f);
    }
    wheels(g, b, 1.65f, .48f, false);
    wheels(g, b, .35f, .48f, false);
    for (int i = 0; i < 3; ++i) wheels(g, b, -1.45f - i * 2.10f, .90f, true);
}

static void loco_boiler_fittings(struct geometry *g, struct rs_basis b)
{
    struct rs_basis boiler = {rs_basis_local(b, -6.20f, 3.05f, 0), b.z, b.x, b.y};
    cone(&g[0], boiler, 24, 8.35f, 1.52f, 1.52f);
    cone(&g[0], at(boiler, 0, 6.55f, 0), 24, 1.92f, 1.59f, 1.59f);
    dome(&g[0], at(boiler, 0, 8.46f, 0), 20, 4, 1.38f, .44f, 1.38f);
    cone(&g[1], at(boiler, 0, 8.42f, 0), 24, .09f, 1.595f, 1.595f);
    box(&g[1], b, 2.72f, 3.05f, 0, .09f, .52f, .09f);
    for (int i = 0; i < 5; ++i)
        cone(&g[1], at(boiler, 0, .95f + 1.42f * i, 0), 24, .11f, 1.545f, 1.545f);
    cone(&g[0], at(b, 1.30f, 4.35f, 0), 20, .38f, .64f, .46f);
    cone(&g[0], at(b, 1.30f, 4.70f, 0), 20, 1.48f, .42f, .58f);
    cone(&g[1], at(b, 1.30f, 6.14f, 0), 20, .20f, .59f, .68f);
    cone(&g[1], at(b, -1.25f, 4.42f, 0), 18, .66f, .58f, .54f);
    dome(&g[1], at(b, -1.25f, 5.08f, 0), 18, 4, .54f, .46f, .54f);
    cone(&g[0], at(b, -3.65f, 4.42f, 0), 16, .62f, .54f, .50f);
    dome(&g[1], at(b, -3.65f, 5.04f, 0), 16, 3, .50f, .28f, .50f);
    box(&g[0], b, .10f, 4.72f, 0, .14f, .58f, .64f);
    cone(&g[1], at(b, .10f, 4.72f, 0), 12, .38f, .24f, .10f);
    cone(&g[1], at(b, -5.05f, 4.46f, -.22f), 10, .58f, .12f, .10f);
    cone(&g[1], at(b, -5.05f, 4.46f, .22f), 10, .48f, .10f, .09f);
    box(&g[0], b, 2.28f, 4.34f, 0, .54f, .58f, .58f);
    box(&g[1], b, 2.55f, 4.34f, 0, .08f, .56f, .56f);
    box(&g[3], b, 2.60f, 4.34f, 0, .06f, .44f, .44f);
    for (int s = -1; s <= 1; s += 2) {
        strut_cone(&g[1], b, rs_v3(-5.70f, 3.56f, s * 1.66f), rs_v3(2.05f, 3.56f, s * 1.66f),
                   8, .04f, .04f);
        for (int k = 0; k < 4; ++k)
            box(&g[1], b, -5.0f + k * 2.15f, 3.56f, s * 1.56f, .06f, .06f, .22f);
    }
}

static void loco_cab_and_tender(struct geometry *g, struct rs_basis b)
{
    const struct dimensions cab_tender[] = {
        {{-7.40f, 3.12f, 0}, {3.50f, 4.18f, 3.92f}},
        {{-7.50f, 5.26f, 0}, {4.28f, .30f, 4.36f}},
        {{-7.50f, 5.48f, 0}, {4.05f, .22f, 3.56f}},
        {{-7.50f, 5.66f, 0}, {1.35f, .18f, 1.45f}},
        {{-11.20f, 1.10f, 0}, {3.86f, .86f, 3.30f}},
        {{-11.20f, 2.38f, 0}, {3.64f, 1.98f, 3.82f}},
        {{-11.20f, 3.44f, 0}, {3.82f, .22f, 4.02f}},
        {{-11.20f, 3.68f, 0}, {2.95f, .54f, 3.10f}}
    };
    boxes(&g[0], b, cab_tender, sizeof(cab_tender) / sizeof(*cab_tender));
    dome(&g[0], at(b, -11.15f, 3.52f, 0), 12, 3, 1.55f, .86f, 1.48f);
    box(&g[0], b, -7.40f, 3.84f, 0, 1.88f, 1.18f, 3.96f);
    box(&g[3], b, -7.40f, 3.84f, 0, 1.58f, .94f, 3.99f);
    box(&g[1], b, -7.40f, 3.84f, 0, .08f, .96f, 4.02f);
    box(&g[3], b, -9.16f, 2.45f, 0, .08f, 1.12f, 1.52f);
    for (int s = -1; s <= 1; s += 2) {
        struct rs_basis spec = {rs_basis_local(b, -5.64f, 4.02f, s * 1.18f), b.z, b.x, b.y};
        cone(&g[1], spec, 12, .08f, .34f, .34f);
        cone(&g[3], at(spec, 0, .03f, 0), 12, .07f, .25f, .25f);
        box(&g[1], b, -11.20f, 3.04f, s * 1.96f, 3.52f, .09f, .06f);
        box(&g[1], b, -9.28f, 2.65f, s * 1.88f, .06f, 1.55f, .06f);
    }
    for (int i = 0; i < 3; ++i) wheels(g, b, -10.02f - i * 1.18f, .54f, false);
}

static void locomotive(struct geometry *g, struct rs_basis b)
{
    loco_chassis_and_rods(g, b);
    loco_boiler_fittings(g, b);
    loco_cab_and_tender(g, b);
    /* Exactly LOCO_RED_BOXES crimson livery boxes in g[2] before coach red bodies. */
    const struct dimensions red_parts[LOCO_RED_BOXES] = {
        {{2.68f, .90f, 0}, {.58f, .58f, 3.60f}},
        {{-13.12f, .90f, 0}, {.36f, .54f, 3.50f}},
        {{-7.40f, 2.24f, 1.97f}, {3.30f, 1.46f, .07f}},
        {{-7.40f, 2.24f, -1.97f}, {3.30f, 1.46f, .07f}},
        {{-11.20f, 2.22f, 1.93f}, {3.48f, 1.54f, .07f}},
        {{-11.20f, 2.22f, -1.93f}, {3.48f, 1.54f, .07f}}
    };
    boxes(&g[2], b, red_parts, LOCO_RED_BOXES);
}

static void coach_bogie(struct geometry *g, struct rs_basis b, float cx)
{
    wheels(g, b, cx - .86f, .52f, false);
    wheels(g, b, cx + .86f, .52f, false);
    for (int s = -1; s <= 1; s += 2) {
        box(&g[0], b, cx, .62f, s * 1.38f, 2.45f, .32f, .16f);
        box(&g[0], b, cx, .82f, s * 1.38f, .78f, .24f, .22f);
    }
    box(&g[0], b, cx, .86f, 0, .62f, .24f, 2.84f);
}

static void coach(struct geometry *g, struct rs_basis b)
{
    const struct dimensions shell[] = {
        {{0, 4.40f, 0}, {15.72f, .44f, 4.08f}},
        {{0, 4.72f, 0}, {15.46f, .26f, 3.48f}},
        {{0, 5.04f, 0}, {13.60f, .42f, 2.18f}},
        {{0, 5.30f, 0}, {13.78f, .18f, 2.38f}},
        {{0, .86f, 0}, {15.76f, .38f, 3.04f}},
        {{0, .54f, 0}, {4.20f, .46f, 2.35f}},
        {{-7.90f, 2.74f, 0}, {.56f, 3.16f, 2.48f}},
        {{7.90f, 2.74f, 0}, {.56f, 3.16f, 2.48f}}
    };
    boxes(&g[0], b, shell, sizeof(shell) / sizeof(*shell));
    box(&g[2], b, 0, 3.30f, 0, 15.50f, 1.54f, 3.785f);
    box(&g[2], b, 0, 4.98f, 0, 13.40f, .26f, 2.22f);
    box(&g[3], b, 0, 5.02f, 0, 12.60f, .18f, 2.24f);
    for (int s = -1; s <= 1; s += 2) {
        box(&g[1], b, 0, 2.52f, s * 1.91f, 15.54f, .10f, .05f);
        box(&g[1], b, 0, 4.10f, s * 1.91f, 15.54f, .09f, .05f);
    }
    for (int k = -2; k <= 2; ++k)
        cone(&g[0], at(b, k * 2.55f, 5.38f, 0), 10, .30f, .16f, .24f);
    coach_bogie(g, b, -5.45f);
    coach_bogie(g, b, 5.45f);
    for (int j = 0; j < 8; ++j) {
        float x = j * 1.84f - 6.44f;
        box(&g[0], b, x, 3.28f, 0, 1.32f, 1.16f, 3.815f);
        box(&g[3], b, x, 3.28f, 0, 1.08f, .94f, 3.835f);
        box(&g[2], b, x, 3.28f, 0, .072f, .96f, 3.865f);
        box(&g[2], b, x, 3.50f, 0, 1.12f, .065f, 3.865f);
    }
}

static bool make_train(struct rs_world_gpu *w)
{
    struct geometry g[4] = {0};
    locomotive(g, identity());
    /* The shared coach index buffer stores all crimson bodies before the cream trim. */
    for (int i = 0; i < COACH_COUNT; ++i)
        box(&g[2], identity(), -21.4f - 16.2f * i, 2.26f, 0, 15.46f, 3.60f, 3.74f);
    for (int i = 0; i < COACH_COUNT; ++i) coach(g, at(identity(), -21.4f - 16.2f * i, 0, 0));
    struct rs_mesh_gpu *const meshes[] = {
        &w->train_dark, &w->train_brass, &w->train_coach, &w->train_windows
    };
    return upload_and_release(meshes, g, 4);
}

static const float village_x[] = {238,-165,316,-159,507};
static const float village_z[] = {612,428,909,1276,1346};
static const float strip_x = -455, strip_z = 792;

static bool near_viaduct(struct rs_basis viaduct, float x, float z, float margin)
{
    struct rs_vec3 offset = rs_v3(x - viaduct.o.x, 0, z - viaduct.o.z);
    return fabsf(rs_v3_dot(offset, viaduct.z)) < margin &&
           fabsf(rs_v3_dot(offset, viaduct.x)) < 312 + margin;
}

static void pitched_roof_x(struct geometry *g, struct rs_basis b,
                           float hx, float hz, float eave, float top, float thick)
{
    const struct rs_vec3 n_top[] = {{-hx, eave, hz}, {hx, eave, hz}, {hx, top, 0}, {-hx, top, 0}};
    const struct rs_vec3 s_top[] = {{hx, eave, -hz}, {-hx, eave, -hz}, {-hx, top, 0}, {hx, top, 0}};
    const struct rs_vec3 n_bot[] = {{hx, eave - thick, hz}, {-hx, eave - thick, hz},
                                    {-hx, top - thick, 0}, {hx, top - thick, 0}};
    const struct rs_vec3 s_bot[] = {{-hx, eave - thick, -hz}, {hx, eave - thick, -hz},
                                    {hx, top - thick, 0}, {hx, top - thick, 0}};
    const struct rs_vec3 n_fas[] = {{-hx, eave - thick, hz}, {hx, eave - thick, hz},
                                    {hx, eave, hz}, {-hx, eave, hz}};
    const struct rs_vec3 s_fas[] = {{hx, eave - thick, -hz}, {-hx, eave - thick, -hz},
                                    {-hx, eave, -hz}, {hx, eave, -hz}};
    face(g, b, n_top, 4);
    face(g, b, s_top, 4);
    face(g, b, n_bot, 4);
    face(g, b, s_bot, 4);
    face(g, b, n_fas, 4);
    face(g, b, s_fas, 4);
    box(g, b, 0, top + .05f, 0, hx * 2.02f, .24f, .34f);
}

static void cottage_window(struct geometry *g, struct rs_basis b, float x, float y, float z,
                           float side, float ww, float wh)
{
    box(&g[2], b, x, y, z + side * .05f, ww + .24f, wh + .24f, .14f);
    box(&g[3], b, x, y, z + side * .09f, ww, wh, .08f);
    box(&g[2], b, x, y, z + side * .12f, .08f, wh + .04f, .06f);
    box(&g[2], b, x, y + wh * .05f, z + side * .12f, ww + .04f, .07f, .06f);
    box(&g[0], b, x, y - wh * .5f - .12f, z + side * .16f, ww + .44f, .15f, .28f);
    for (int s = -1; s <= 1; s += 2)
        box(&g[2], b, x + s * (ww * .5f + .26f), y, z + side * .10f, .32f, wh + .14f, .07f);
}

static void cottage_trim(struct geometry *g, struct rs_basis b, float w, float d,
                         float h, float top)
{
    for (int s = -1; s <= 1; s += 2) {
        float zs = s * (d + .035f);
        for (int j = -2; j <= 2; ++j)
            box(&g[2], b, j * w * .49f, h * .51f, zs, .18f, h * .99f, .08f);
        box(&g[2], b, 0, h * .46f, zs, w * 2.02f, .20f, .09f);
        box(&g[2], b, 0, h - .14f, zs, w * 2.02f, .21f, .09f);
        strut_box(&g[2], b, rs_v3(-w * .98f, h * .48f, zs), rs_v3(-w * .52f, h - .16f, zs),
                  .13f, .07f);
        strut_box(&g[2], b, rs_v3(w * .98f, h * .48f, zs), rs_v3(w * .52f, h - .16f, zs),
                  .13f, .07f);
        strut_box(&g[2], b, rs_v3(s * (w + .04f), h, -d), rs_v3(s * (w + .04f), top, 0),
                  .16f, .16f);
        strut_box(&g[2], b, rs_v3(s * (w + .04f), h, d), rs_v3(s * (w + .04f), top, 0),
                  .16f, .16f);
        for (int j = 1; j <= 5; ++j) {
            float t = (float)j / 6;
            struct rs_vec3 p[] = {
                {-w - .56f, mix(h, top, t) + .022f, s * (d + .46f) * (1 - t)},
                {w + .56f, mix(h, top, t) + .022f, s * (d + .46f) * (1 - t)},
                {w + .56f, mix(h, top, t + .018f) + .022f, s * (d + .46f) * (1 - t - .018f)},
                {-w - .56f, mix(h, top, t + .018f) + .022f, s * (d + .46f) * (1 - t - .018f)}
            };
            if (s < 0) {
                const struct rs_vec3 rev[] = {p[1], p[0], p[3], p[2]};
                face(&g[2], b, rev, 4);
            } else face(&g[2], b, p, 4);
        }
    }
}

static void cottage_dormer(struct geometry *g, struct rs_basis b, unsigned roof,
                           float x, float d, float h, float top)
{
    float dy = mix(h, top, .46f);
    float dz = d * .62f;
    box(&g[0], b, x, dy, dz, 1.92f, 1.56f, 1.85f);
    struct rs_basis db = {rs_basis_local(b, x, 0, dz + .15f), b.z, b.y, rs_v3_mul(b.x, -1)};
    pitched_roof_x(&g[roof], db, 1.18f, 1.24f, dy + .76f, dy + 1.54f, .14f);
    const struct rs_vec3 gable[] = {
        {x - .96f, dy + .76f, dz + .94f}, {x + .96f, dy + .76f, dz + .94f},
        {x, dy + 1.50f, dz + .94f}
    };
    face(&g[0], b, gable, 3);
    box(&g[2], b, x, dy + .02f, dz + .95f, 1.18f, 1.06f, .10f);
    box(&g[3], b, x, dy + .02f, dz + .98f, .92f, .84f, .06f);
    box(&g[2], b, x, dy + .02f, dz + 1.01f, .07f, .86f, .05f);
}

static void cottage_porch(struct geometry *g, struct rs_basis b, unsigned roof, float x, float d)
{
    box(&g[2], b, x, 1.26f, d + .03f, 1.38f, 2.46f, .12f);
    box(&g[0], b, x, .16f, d + .62f, 2.24f, .32f, 1.26f);
    for (int s = -1; s <= 1; s += 2)
        box(&g[2], b, x + s * .94f, 1.48f, d + 1.06f, .17f, 2.38f, .17f);
    struct rs_basis pb = {rs_basis_local(b, x, 0, d + .62f), b.z, b.y, rs_v3_mul(b.x, -1)};
    pitched_roof_x(&g[roof], pb, .78f, 1.28f, 2.66f, 3.36f, .14f);
    const struct rs_vec3 pg[] = {
        {x - 1.12f, 2.66f, d + 1.20f}, {x + 1.12f, 2.66f, d + 1.20f},
        {x, 3.32f, d + 1.20f}
    };
    face(&g[0], b, pg, 3);
}

static void cottage(struct geometry *g, struct rs_basis b, uint32_t key)
{
    float w = 4.2f + random01(71 + key) * 3.6f;
    float d = 3.6f + random01(193 + key) * .8f;
    float h = 4.4f + random01(32 * key + 5) * 3.6f;
    float top = h + 2.6f + .9f * random01(key + 949);
    unsigned roof = key % 3 ? 1 : 2;
    box(&g[2], b, 0, .06f, 0, w * 2.08f, 1.42f, d * 2.08f);
    box(&g[0], b, 0, h * .5f + .1f, 0, w * 2, h, d * 2);
    pitched_roof_x(&g[roof], b, w + .58f, d + .48f, h, top, .22f);
    const struct rs_vec3 end_a[] = {{-w, h, -d}, {-w, h, d}, {-w, top, 0}};
    const struct rs_vec3 end_b[] = {{w, h, d}, {w, h, -d}, {w, top, 0}};
    face(&g[0], b, end_a, 3);
    face(&g[0], b, end_b, 3);
    float cx = w * .62f;
    box(&g[0], b, cx, h + 1.75f, .95f, 1.04f, 3.70f, 1.04f);
    box(&g[2], b, cx, h + 3.62f, .95f, 1.22f, .24f, 1.22f);
    cone(&g[1], at(b, cx - .24f, h + 3.72f, .95f), 8, .66f, .19f, .14f);
    cone(&g[1], at(b, cx + .24f, h + 3.72f, .95f), 8, .66f, .19f, .14f);
    cottage_trim(g, b, w, d, h, top);
    for (int j = -1; j <= 1; ++j) {
        float wx = (j * .58f + .10f) * w;
        cottage_window(g, b, wx, h * .72f, d, 1, 1.02f, 1.18f);
        cottage_window(g, b, wx, h * .72f, -d, -1, 1.02f, 1.18f);
        if (j != 0) cottage_window(g, b, wx, 2.05f, d, 1, 1.02f, 1.16f);
    }
    cottage_porch(g, b, roof, w * .12f, d);
    if (w > 5.3f) cottage_dormer(g, b, roof, -w * .28f, d, h, top);
}

static void church_lancet(struct geometry *g, struct rs_basis b, float x, float y, float z,
                          float sx, float sy, float side_x)
{
    box(&g[2], b, x, y, z, .28f, sy + .30f, sx + .30f);
    box(&g[3], b, x + side_x * .06f, y, z, .16f, sy, sx);
    box(&g[0], b, x + side_x * .11f, y, z, .09f, sy + .04f, .11f);
    box(&g[0], b, x + side_x * .11f, y + sy * .15f, z, .09f, .11f, sx + .04f);
    float gx = x + side_x * .13f, hy = y + sy * .5f, hz = sx * .5f;
    const struct rs_vec3 tip_p[] = {{gx, hy, z - hz}, {gx, hy, z + hz}, {gx, hy + .82f, z}};
    const struct rs_vec3 tip_n[] = {{gx, hy, z + hz}, {gx, hy, z - hz}, {gx, hy + .82f, z}};
    face(&g[3], b, side_x > 0 ? tip_p : tip_n, 3);
}

static void church_nave(struct geometry *g, struct rs_basis b)
{
    box(&g[2], b, 0, .20f, -11.8f, 12.6f, 1.80f, 21.8f);
    box(&g[0], b, 0, 5.10f, -11.8f, 11.8f, 9.60f, 20.6f);
    const struct rs_vec3 r_e[] = {{6.45f, 9.55f, -1.6f}, {6.45f, 9.55f, -22.2f},
                                  {0, 15.2f, -22.2f}, {0, 15.2f, -1.6f}};
    const struct rs_vec3 r_w[] = {{-6.45f, 9.55f, -22.2f}, {-6.45f, 9.55f, -1.6f},
                                  {0, 15.2f, -1.6f}, {0, 15.2f, -22.2f}};
    const struct rs_vec3 g_s[] = {{5.90f, 9.55f, -22.1f}, {-5.90f, 9.55f, -22.1f}, {0, 15.1f, -22.1f}};
    face(&g[2], b, r_e, 4);
    face(&g[2], b, r_w, 4);
    face(&g[0], b, g_s, 3);
    box(&g[2], b, 0, 15.25f, -11.9f, .52f, .46f, 20.8f);
    cone(&g[0], at(b, 0, -.3f, -22.0f), 6, 8.9f, 4.9f, 4.7f);
    cone(&g[2], at(b, 0, 8.5f, -22.0f), 6, 4.8f, 5.35f, .18f);
    for (int s = -1; s <= 1; s += 2) {
        box(&g[2], b, s * 6.22f, 9.48f, -11.9f, .55f, .42f, 20.8f);
        for (int i = 0; i < 5; ++i) {
            float z = -3.8f - i * 4.25f;
            box(&g[0], b, s * 6.38f, 3.0f, z, 1.38f, 6.4f, 1.12f);
            box(&g[0], b, s * 6.18f, 7.2f, z, .98f, 2.8f, .96f);
            box(&g[2], b, s * 6.38f, 6.22f, z, 1.48f, .24f, 1.22f);
            box(&g[2], b, s * 6.18f, 8.68f, z, 1.08f, .24f, 1.06f);
        }
        for (int i = 0; i < 4; ++i)
            church_lancet(g, b, s * 5.92f, 5.25f, -5.92f - i * 4.25f, 1.24f, 3.55f, (float)s);
    }
    box(&g[0], b, 0, 2.65f, 6.55f, 5.2f, 5.7f, 3.6f);
    box(&g[2], b, 0, 2.05f, 8.38f, 2.35f, 3.95f, .18f);
    box(&g[0], b, 0, .20f, 8.85f, 3.6f, .44f, 1.4f);
    const struct rs_vec3 p_e[] = {{3.0f, 5.35f, 8.6f}, {3.0f, 5.35f, 4.6f},
                                  {0, 7.75f, 4.6f}, {0, 7.75f, 8.6f}};
    const struct rs_vec3 p_w[] = {{-3.0f, 5.35f, 4.6f}, {-3.0f, 5.35f, 8.6f},
                                  {0, 7.75f, 8.6f}, {0, 7.75f, 4.6f}};
    const struct rs_vec3 p_f[] = {{-2.6f, 5.35f, 8.35f}, {2.6f, 5.35f, 8.35f}, {0, 7.65f, 8.35f}};
    face(&g[2], b, p_e, 4);
    face(&g[2], b, p_w, 4);
    face(&g[0], b, p_f, 3);
}

static void church_tower_and_spire(struct geometry *g, struct rs_basis b)
{
    box(&g[2], b, 0, .25f, 0, 11.2f, 1.9f, 11.2f);
    box(&g[0], b, 0, 12.1f, 0, 10.2f, 24.4f, 10.2f);
    box(&g[0], b, 0, 8.6f, 0, 10.75f, .48f, 10.75f);
    box(&g[0], b, 0, 16.4f, 0, 10.75f, .48f, 10.75f);
    box(&g[2], b, 0, 23.85f, 0, 10.95f, .62f, 10.95f);
    for (int sx = -1; sx <= 1; sx += 2)
        for (int sz = -1; sz <= 1; sz += 2) {
            box(&g[0], b, sx * 5.05f, 7.8f, sz * 5.05f, 1.55f, 16.2f, 1.55f);
            box(&g[0], b, sx * 4.88f, 19.6f, sz * 4.88f, 1.25f, 9.2f, 1.25f);
            box(&g[0], b, sx * 4.78f, 25.1f, sz * 4.78f, 1.48f, 2.2f, 1.48f);
            cone(&g[2], at(b, sx * 4.78f, 26.2f, sz * 4.78f), 8, 3.65f, .76f, .08f);
        }
    box(&g[2], b, 0, 19.6f, 0, 2.65f, 5.4f, 10.35f);
    box(&g[2], b, 0, 19.6f, 0, 10.35f, 5.4f, 2.65f);
    for (int k = 0; k < 6; ++k) {
        float ly = 17.35f + k * .84f;
        box(&g[0], b, 0, ly, 0, 2.72f, .18f, 10.48f);
        box(&g[0], b, 0, ly, 0, 10.48f, .18f, 2.72f);
    }
    cone(&g[3], (struct rs_basis){rs_basis_local(b, 0, 13.4f, 5.14f), b.x, b.z, rs_v3_mul(b.y, -1)},
         16, .10f, 1.28f, 1.28f);
    cone(&g[2], at(b, 0, 24.1f, 0), 8, 21.8f, 5.15f, .14f);
    for (int i = 0; i < 4; ++i) {
        float a = tau * i / 4.0f;
        struct rs_basis lb = yaw_basis(sinf(a) * 3.85f, 27.6f, cosf(a) * 3.85f, a);
        struct rs_basis wb = {rs_basis_local(b, lb.o.x, lb.o.y, lb.o.z),
                              basis_dir(b, lb.x), basis_dir(b, lb.y), basis_dir(b, lb.z)};
        box(&g[0], wb, 0, 0, 0, 1.35f, 2.2f, 1.35f);
        cone(&g[2], at(wb, 0, 1.1f, 0), 4, 1.45f, 1.05f, .06f);
    }
    cone(&g[2], at(b, 0, 45.7f, 0), 10, .48f, .34f, .34f);
    box(&g[2], b, 0, 47.05f, 0, .18f, 2.35f, .18f);
    box(&g[2], b, 0, 47.55f, 0, 1.36f, .18f, .18f);
}

static void church(struct geometry *g, struct rs_basis b)
{
    church_nave(g, b);
    church_tower_and_spire(g, b);
}

static struct rs_world_inst ground_site(float x, float z, float yaw, float scale)
{
    return (struct rs_world_inst){x, rs_sim_terrain_height(x, z) - .28f, z, yaw, scale};
}

static struct rs_basis inst_basis(struct rs_world_inst i)
{
    struct rs_basis b = yaw_basis(i.x, i.y, i.z, i.yaw);
    b.x = rs_v3_mul(b.x, i.scale);
    b.y = rs_v3_mul(b.y, i.scale);
    b.z = rs_v3_mul(b.z, i.scale);
    return b;
}

static bool village_site(struct rs_basis viaduct, float x, float z, float margin)
{
    return rs_sim_shore_dist(x, z) >= margin && !near_viaduct(viaduct, x, z, margin);
}

static void village_sites(struct rs_world_gpu *w, struct rs_basis viaduct)
{
    for (unsigned k = 0; k < sizeof village_x / sizeof *village_x; ++k) {
        float x = village_x[k], z = village_z[k];
        float church_x = x + (k & 1 ? -17 : 17);
        float church_z = z + (k == 2 ? 31 : -31);
        if (w->church_count < RS_MAX_WORLD_CHURCHES &&
            village_site(viaduct, church_x, church_z, 31))
            w->church_insts[w->church_count++] = ground_site(church_x, church_z, .11f, .86f);
        for (int i = 0; i < 9 && w->cottage_count < RS_MAX_WORLD_COTTAGES; ++i) {
            uint32_t key = k * 633u + (unsigned)i * 7421u;
            float px = x + 23 * (i % 3 - 1) + 6 * (random01(key + 1) - .5f);
            float dz = 24 * (i / 3) + 5 * (random01(key + 2) - .5f);
            float pz = z + (k == 2 ? -dz : dz);
            if (!village_site(viaduct, px, pz, 17)) continue;
            w->cottage_insts[w->cottage_count++] =
                ground_site(px, pz, .42f * (random01(key + 3) - .5f),
                            mix(.82f, 1.15f, random01(key + 4)));
        }
    }
}

static bool make_villages(struct rs_world_gpu *w)
{
    struct geometry g[4] = {0};
    if (!w->has_vault_cottage)
        for (int i = 0; i < w->cottage_count; ++i)
            cottage(g, inst_basis(w->cottage_insts[i]), 7421u * (unsigned)i);
    if (!w->has_vault_church)
        for (int i = 0; i < w->church_count; ++i)
            church(g, inst_basis(w->church_insts[i]));
    struct rs_mesh_gpu *const meshes[] = {
        &w->village_walls, &w->village_roofs, &w->village_slate, &w->village_windows
    };
    return upload_and_release(meshes, g, 4);
}

static void canopy_vertex(struct geometry *g, struct rs_basis basis, struct rs_vec3 size,
                          struct rs_vec3 direction)
{
    struct rs_vec3 q = rs_v3_norm(direction);
    const struct rs_vec3 u = {4.1f,2.8f,-3.5f}, v = {2.4f,-5.2f,1.5f};
    float a = rs_v3_dot(q,u), c = rs_v3_dot(q,v);
    float bulge = 1 + .12f*sinf(a) + .08f*cosf(c);
    struct rs_vec3 slope = rs_v3_add(rs_v3_mul(u, .12f*cosf(a)), rs_v3_mul(v, -.08f*sinf(c)));
    struct rs_vec3 n = rs_v3_sub(rs_v3_mul(q, bulge + rs_v3_dot(slope,q)), slope);
    n = rs_v3_norm(rs_v3_add(rs_v3_mul(basis.x,n.x/size.x),
                   rs_v3_add(rs_v3_mul(basis.y,n.y/size.y), rs_v3_mul(basis.z,n.z/size.z))));
    vertex_add(g, rs_basis_local(basis, q.x*size.x*bulge, q.y*size.y*bulge, q.z*size.z*bulge),
               n, q.x*.5f + .5f, q.y*.5f + .5f);
}

static void canopy_facet(struct geometry *g, struct rs_basis basis, struct rs_vec3 size,
                         struct rs_vec3 a, struct rs_vec3 b, struct rs_vec3 c)
{
    unsigned base = g->nv;
    canopy_vertex(g, basis, size, a);
    canopy_vertex(g, basis, size, b);
    canopy_vertex(g, basis, size, c);
    triangle_indices(g, base, base + 1, base + 2);
}

static void canopy_subdivide(struct geometry *g, struct rs_basis basis, struct rs_vec3 size,
                             struct rs_vec3 a, struct rs_vec3 b, struct rs_vec3 c)
{
    struct rs_vec3 ab = rs_v3_mix(a,b,.5f), bc = rs_v3_mix(b,c,.5f), ca = rs_v3_mix(c,a,.5f);
    canopy_facet(g, basis, size, a,ab,ca);
    canopy_facet(g, basis, size, b,bc,ab);
    canopy_facet(g, basis, size, c,ca,bc);
    canopy_facet(g, basis, size, ab,bc,ca);
}

static void canopy_lobe(struct geometry *g, struct rs_basis basis, struct rs_vec3 size,
                        bool subdivide)
{
    const float phi = 1.61803398875f;
    const struct rs_vec3 v[] = {
        {-1,phi,0}, {1,phi,0}, {-1,-phi,0}, {1,-phi,0},
        {0,-1,phi}, {0,1,phi}, {0,-1,-phi}, {0,1,-phi},
        {phi,0,-1}, {phi,0,1}, {-phi,0,-1}, {-phi,0,1}
    };
    static const unsigned f[][3] = {
        {0,11,5}, {0,5,1}, {0,1,7}, {0,7,10}, {0,10,11},
        {1,5,9}, {5,11,4}, {11,10,2}, {10,7,6}, {7,1,8},
        {3,9,4}, {3,4,2}, {3,2,6}, {3,6,8}, {3,8,9},
        {4,9,5}, {2,4,11}, {6,2,10}, {8,6,7}, {9,8,1}
    };
    for (unsigned i = 0; i < sizeof(f) / sizeof(*f); ++i) {
        struct rs_vec3 a = v[f[i][0]], b = v[f[i][1]], c = v[f[i][2]];
        if (subdivide) canopy_subdivide(g, basis, size, a,b,c);
        else canopy_facet(g, basis, size, a,b,c);
    }
}

static void tree_trunk(struct geometry *g)
{
    cone(g, at(identity(), 0, -.35f, 0), 10, 1.45f, .86f, .52f);
    cone(g, at(identity(), 0, .95f, 0), 10, 4.95f, .53f, .24f);
    for (int i = 0; i < 4; ++i) {
        float a = tau * (i * .25f + .06f * (float)i);
        float c = cosf(a), s = sinf(a);
        strut_cone(g, identity(), rs_v3(c * .25f, 1.05f, s * .25f),
                   rs_v3(c * 1.18f, -.32f, s * 1.18f), 6, .26f, .12f);
        float ba = a + .42f;
        float bc = cosf(ba), bs = sinf(ba);
        float by = 4.35f + .32f * (float)(i & 1);
        strut_cone(g, identity(), rs_v3(bc * .14f, by, bs * .14f),
                   rs_v3(bc * 2.15f, by + 2.35f, bs * 2.15f), 6, .21f, .09f);
    }
}

static void tree_canopy(struct geometry *g)
{
    const struct dimensions lobes[] = {
        {{-.30f, 7.25f, .18f}, {2.85f, 3.65f, 2.82f}},
        {{2.20f, 7.15f, .68f}, {2.55f, 2.85f, 2.30f}},
        {{-2.25f, 7.65f, 1.12f}, {2.24f, 2.48f, 2.60f}},
        {{.52f, 7.20f, -2.32f}, {2.62f, 2.68f, 2.12f}},
        {{-.15f, 9.85f, -.25f}, {2.15f, 1.92f, 2.05f}},
        {{1.15f, 6.25f, -1.55f}, {2.10f, 1.75f, 2.00f}},
        {{-2.82f, 6.02f, -1.32f}, {1.76f, 1.48f, 1.98f}},
        {{.68f, 5.75f, 2.45f}, {1.98f, 1.62f, 1.52f}},
        {{1.75f, 9.45f, -.52f}, {1.65f, 1.70f, 1.50f}},
        {{-.68f, 10.35f, .48f}, {1.52f, 1.48f, 1.68f}},
        {{-1.42f, 8.75f, -2.58f}, {1.98f, 1.60f, 1.42f}},
        {{2.92f, 6.62f, -1.38f}, {1.62f, 1.66f, 1.48f}},
        {{2.72f, 8.15f, 2.02f}, {1.72f, 1.45f, 1.58f}},
        {{-.98f, 8.32f, 3.02f}, {1.80f, 1.62f, 1.35f}},
        {{-3.24f, 8.22f, -.55f}, {1.56f, 1.48f, 1.28f}},
        {{.65f, 9.08f, 2.18f}, {1.44f, 1.76f, 1.38f}},
        {{3.18f, 5.85f, .45f}, {1.48f, 1.32f, 1.45f}},
        {{-2.10f, 5.65f, 2.35f}, {1.52f, 1.36f, 1.42f}}
    };
    for (unsigned i = 0; i < sizeof(lobes) / sizeof(*lobes); ++i) {
        struct rs_vec3 p = lobes[i].p;
        canopy_lobe(g, yaw_basis(p.x, p.y, p.z, tau * random01(827u + i)),
                    lobes[i].size, i < 6);
    }
}

static void pine_bough_tier(struct geometry *g, float y_bot, float y_top,
                            float r_bot, float r_top, unsigned branches, float phase)
{
    unsigned steps = branches * 2;
    float y_under = y_bot + .45f;
    for (unsigned k = 0; k < steps; ++k) {
        float a0 = tau * k / steps + phase, a1 = tau * (k + 1) / steps + phase;
        bool tip0 = (k & 1u) == 0;
        float r0 = r_bot * (tip0 ? 1.14f : .74f);
        float r1 = r_bot * (tip0 ? .74f : 1.14f);
        float yb0 = y_bot + (tip0 ? -.34f : .18f);
        float yb1 = y_bot + (tip0 ? .18f : -.34f);
        struct rs_vec3 p0 = {cosf(a0) * r0, yb0, sinf(a0) * r0};
        struct rs_vec3 p1 = {cosf(a0) * r_top, y_top, sinf(a0) * r_top};
        struct rs_vec3 p2 = {cosf(a1) * r_top, y_top, sinf(a1) * r_top};
        struct rs_vec3 p3 = {cosf(a1) * r1, yb1, sinf(a1) * r1};
        const struct rs_vec3 upper[] = {p0, p1, p2, p3};
        const struct rs_vec3 under[] = {{0, y_under, 0}, p0, p3};
        face(g, identity(), upper, 4);
        face(g, identity(), under, 3);
    }
}

static void pine_tree_geom(struct geometry *trunk, struct geometry *canopy)
{
    cone(trunk, at(identity(), 0, -.35f, 0), 8, 1.30f, .60f, .40f);
    cone(trunk, at(identity(), 0, .85f, 0), 8, 13.0f, .40f, .06f);
    static const float tiers[][5] = {
        {2.65f, 6.20f, 3.35f, .52f, 0.00f},
        {5.20f, 8.85f, 2.80f, .44f, 0.35f},
        {7.85f, 11.35f, 2.24f, .36f, 0.72f},
        {10.35f, 13.55f, 1.66f, .26f, 1.08f},
        {12.60f, 15.40f, 1.08f, .14f, 1.44f}
    };
    for (unsigned i = 0; i < sizeof(tiers) / sizeof(*tiers); ++i)
        pine_bough_tier(canopy, tiers[i][0], tiers[i][1], tiers[i][2], tiers[i][3],
                        9 - i / 2, tiers[i][4]);
    cone(canopy, at(identity(), 0, 14.55f, 0), 7, 2.15f, .52f, .03f);
}

static bool geom_to_prim(const struct geometry *g, struct rs_prim_cpu *p,
                         int mat_class, const float rgba[4], float metal, float rough)
{
    if (g->failed || !g->nv || !g->ni) return false;
    *p = (struct rs_prim_cpu){
        .vert_count = g->nv, .index_count = g->ni,
        .base_color = {rgba[0], rgba[1], rgba[2], rgba[3]},
        .metallic = metal, .roughness = rough,
        .base_tex = -1, .mr_tex = -1, .norm_tex = -1, .mat_class = mat_class
    };
    p->pos = malloc(g->nv * 3 * sizeof(float));
    p->norm = malloc(g->nv * 3 * sizeof(float));
    p->uv = malloc(g->nv * 2 * sizeof(float));
    p->indices = malloc(g->ni * sizeof(uint32_t));
    if (!p->pos || !p->norm || !p->uv || !p->indices) return false;
    for (unsigned i = 0; i < g->nv; ++i) {
        memcpy(p->pos + 3 * i, g->vertices[i].p, 3 * sizeof(float));
        memcpy(p->norm + 3 * i, g->vertices[i].n, 3 * sizeof(float));
        memcpy(p->uv + 2 * i, g->vertices[i].uv, 2 * sizeof(float));
    }
    memcpy(p->indices, g->indices, g->ni * sizeof(uint32_t));
    return true;
}

static bool make_procedural_pine(struct rs_world_gpu *w)
{
    struct geometry trunk = {0}, canopy = {0};
    pine_tree_geom(&trunk, &canopy);
    struct rs_model_cpu cpu = {0};
    const float bark[4] = {.28f, .16f, .09f, 1.0f};
    const float needles[4] = {.10f, .24f, .095f, 1.0f};
    bool ok = geom_to_prim(&trunk, &cpu.prims[0], RS_MAT_WOOD, bark, 0, .94f) &&
              geom_to_prim(&canopy, &cpu.prims[1], RS_MAT_FOLIAGE, needles, 0, .90f);
    if (ok) {
        cpu.prim_count = 2;
        cpu.total_triangles = (trunk.ni + canopy.ni) / 3;
        cpu.loaded = true;
        ok = rs_model_upload_gpu(&cpu, &w->vault_pine, false);
    }
    rs_glb_free_cpu(&cpu);
    free(trunk.vertices);
    free(trunk.indices);
    free(canopy.vertices);
    free(canopy.indices);
    return ok;
}

static void basis_matrix(float *m, struct rs_basis b)
{
    const float data[16] = {b.x.x,b.x.y,b.x.z,0, b.y.x,b.y.y,b.y.z,0,
                            b.z.x,b.z.y,b.z.z,0, b.o.x,b.o.y,b.o.z,1};
    memcpy(m, data, sizeof(data));
}

static bool mesh_instances(struct rs_mesh_gpu *m, float *matrix, unsigned count)
{
    glGenBuffers(1, &m->inst_vbo);
    if (!m->inst_vbo) return false;
    glBindVertexArray(m->vao);
    glBindBuffer(GL_ARRAY_BUFFER, m->inst_vbo);
    glBufferData(GL_ARRAY_BUFFER, (GLsizeiptr)(count * 16 * sizeof(float)), matrix, GL_STATIC_DRAW);
    for (unsigned i = 0; i < 4; ++i) {
        glEnableVertexAttribArray(3 + i);
        glVertexAttribPointer(3 + i, 4, GL_FLOAT, GL_FALSE, 16*sizeof(float),
                              (const void *)(uintptr_t)(i * 4 * sizeof(float)));
        glVertexAttribDivisor(3 + i, 1);
    }
    glBindVertexArray(0);
    m->instance_count = count;
    return glGetError() == GL_NO_ERROR;
}

static bool near_village(float x, float z)
{
    for (unsigned j = 0; j < 5; ++j)
        if (fabsf(x - village_x[j]) < 92 && fabsf(z - village_z[j]) < 117) return true;
    return false;
}

static bool near_airfield(float x, float z)
{
    return fabsf(x - strip_x) < 130 && fabsf(z - strip_z) < 56;
}

struct grove {
    float x, z, dx, dz;
    int cols, rows;
    bool pine;
};

static const struct grove groves[] = {
    {355,490,14,12,9,6,false}, {-330,496,13,11,7,8,false},
    {535,1095,13,12,8,7,false}, {-335,1030,13,12,9,6,false},
    {192,365,8,3,22,1,false}, {-288,639,9,1,21,1,false},
    {360,1040,9,2,19,1,false}, {-296,1418,9,2,18,1,false},
    {-525,270,11,10,9,7,true}, {520,947,10,11,7,7,true},
    {-455,1170,11,10,8,7,true}
};

static bool near_grove(float x, float z)
{
    for (unsigned i = 0; i < sizeof groves / sizeof *groves; ++i) {
        const struct grove *g = &groves[i];
        float width = g->dx * (g->cols - 1), depth = g->dz * ((g->rows == 1 ? g->cols : g->rows) - 1);
        if (x > g->x - 14 && x < g->x + width + 14 &&
            z > g->z - 14 && z < g->z + depth + 14) return true;
    }
    return false;
}

static void grove_sites(struct rs_world_gpu *w, struct rs_basis viaduct, unsigned index)
{
    const struct grove *g = &groves[index];
    struct rs_world_inst *insts = g->pine ? w->pine_insts : w->oak_insts;
    int *count = g->pine ? &w->pine_count : &w->oak_count;
    int cap = g->pine ? RS_MAX_WORLD_PINES : RS_MAX_WORLD_OAKS;
    for (int i = 0; i < g->cols * g->rows && *count < cap; ++i) {
        uint32_t key = 9433u * index + 71u * (unsigned)i;
        float x = g->x + g->dx * (i % g->cols) + 7 * (random01(key + 1) - .5f);
        float z = g->z + g->dz * (g->rows == 1 ? i : i / g->cols) + 7 * (random01(key + 2) - .5f);
        if (!village_site(viaduct, x, z, 15) || near_village(x, z) || near_airfield(x, z))
            continue;
        insts[(*count)++] =
            ground_site(x, z, tau * random01(key + 3), mix(.72f, 1.25f, random01(key + 4)));
    }
}

static void tree_candidate_xz(unsigned i, uint32_t key, float *x_out, float *z_out)
{
    float z = -675 + random01(key + 2) * 3050;
    float x = rs_sim_stream_x(z) + (float)((int)(i % 22) - 11) * 102 + 24 * (random01(key + 4) - .5f);
    unsigned mode = i % 10;
    if (mode < 2) {
        float bank = 52 + 26 * random01(key + 13);
        x = rs_sim_stream_x(z) + (i & 1 ? bank : -bank);
    } else if (mode < 6) {
        uint32_t ck = 311u * (i % 28u) + 77u;
        float cz = -520 + random01(ck + 1) * 2780;
        float side = (ck & 1u) ? 1.0f : -1.0f;
        float cx = rs_sim_stream_x(cz) + side * (155 + 520 * random01(ck + 2));
        float ang = tau * random01(key + 9), rad = (10 + 46 * random01(key + 11));
        x = cx + cosf(ang) * rad;
        z = cz + sinf(ang) * rad;
    } else if (mode < 9) {
        int line = (int)(i % 19) - 9;
        float along = -640 + random01(key + 15) * 2920;
        float base_x = line * 128.0f;
        float perp = -.275f * along;
        x = base_x + perp + 6 * (random01(key + 19) - .5f);
        z = along + 6 * (random01(key + 23) - .5f);
    }
    *x_out = x;
    *z_out = z;
}

static unsigned tree_sites(float *matrices, struct rs_basis viaduct)
{
    unsigned count = 0;
    for (unsigned i = 0; i < 4u * TREE_COUNT && count < TREE_COUNT; ++i) {
        uint32_t key = 7919u * i;
        float x = 0, z = 0;
        tree_candidate_xz(i, key, &x, &z);
        if (rs_sim_shore_dist(x, z) < 13 || near_viaduct(viaduct, x, z, 18) ||
            near_village(x, z) || near_airfield(x, z) || near_grove(x, z)) continue;
        float r = .62f + random01(key + 5) * 1.18f;
        struct rs_basis b = yaw_basis(x, rs_sim_terrain_height(x, z) - .4f, z,
                                      tau * random01(key + 17));
        float shape = random01(key + 53);
        float breadth = mix(1.16f, .82f, shape) * r;
        b.x = rs_v3_mul(b.x, breadth);
        b.y = rs_v3_mul(b.y, mix(.82f, 1.34f, shape) * r);
        b.z = rs_v3_mul(b.z, breadth * mix(.86f, 1.18f, random01(key + 61)));
        basis_matrix(&matrices[count++ * 16], b);
    }
    return count;
}

static unsigned fallback_tree_sites(float *matrix, const struct rs_world_inst *insts,
                                    int count, bool pine)
{
    for (int i = 0; i < count; ++i) {
        struct rs_basis b = inst_basis(insts[i]);
        if (pine) {
            b.x = rs_v3_mul(b.x, .48f);
            b.z = rs_v3_mul(b.z, .48f);
            b.y = rs_v3_mul(b.y, 1.48f);
        }
        basis_matrix(matrix + 16 * i, b);
    }
    return (unsigned)count;
}

static bool make_trees(struct rs_world_gpu *w, struct rs_basis viaduct)
{
    float *matrices = malloc((TREE_COUNT + RS_MAX_WORLD_OAKS + RS_MAX_WORLD_PINES) *
                             16 * sizeof(float));
    if (!matrices) return false;
    struct geometry g[2] = {0};
    tree_trunk(&g[0]);
    tree_canopy(&g[1]);
    struct rs_mesh_gpu *const meshes[] = {&w->tree_trunks, &w->tree_canopies};
    unsigned count = tree_sites(matrices, viaduct);
    if (!w->has_vault_oak)
        count += fallback_tree_sites(matrices + 16 * count, w->oak_insts, w->oak_count, false);
    bool pine_ready = w->has_vault_pine || make_procedural_pine(w);
    if (!pine_ready)
        count += fallback_tree_sites(matrices + 16 * count, w->pine_insts, w->pine_count, true);
    bool ok = upload_and_release(meshes, g, 2) &&
              mesh_instances(&w->tree_trunks, matrices, count) &&
              mesh_instances(&w->tree_canopies, matrices, count);
    free(matrices);
    return ok;
}

static void tower_accents(struct geometry *g, struct rs_basis b, struct rs_vec3 size,
                          uint32_t key)
{
    for (int s = -1; s <= 1; s += 2) {
        uint32_t seed = key + (s < 0 ? 19u : 37u);
        float offset = mix(-.38f,.38f,random01(seed));
        float length = size.y*mix(.12f,.36f,random01(seed + 1));
        float y = size.y*mix(.28f,.75f,random01(seed + 2));
        unsigned color = random01(seed + 3) < .68f ? 1 : 2;
        box(&g[color], b, size.x*offset, y, s*size.z*.5f, .44f, length, .4f);
        if (random01(seed + 4) < .43f)
            box(&g[3 - color], b, s*size.x*.5f, y*.87f, size.z*offset, .4f, length*.64f, .48f);
    }
}

static void tower(struct geometry *g, struct rs_basis b, uint32_t key)
{
    float w = 25 + random01(key)*29, h = 22 + random01(key + 727)*186;
    float d = mix(33,47,random01(key + 71));
    float cap = mix(4,9,random01(key + 73));
    box(&g[0], b, 0, h*.5f, 0, w, h, d);
    box(&g[0], b, 0, h + cap*.5f, 0, w*.77f, cap, d*.77f);
    box(&g[1], b, 0, h + cap*.87f, 0, w*.79f, .68f, d*.79f);
    box(&g[0], b, 0, h + cap + 1.8f, 0, w*.55f, 3.6f, d*.52f);
    if (random01(key + 77) < .48f) {
        box(&g[0], b, 0, h + cap + 8.4f, 0, .78f, 9.6f, .81f);
        box(&g[2], b, 0, h + cap + 13.4f, 0, 1.1f, .66f, 1.1f);
    }
    tower_accents(g, b, rs_v3(w,h,d), key);
}

static bool make_city(struct rs_world_gpu *w)
{
    struct geometry g[3] = {0};
    for (int k = -5; k <= 5; ++k) {
        if (abs(k) < 2) continue;
        for (int i = -10; i <= 10; ++i) {
            uint32_t key = (uint32_t)(k*173 + i);
            tower(g, at(identity(), 62*k + random01(key + 3)*12, -24, i*64), key);
        }
    }
    struct rs_mesh_gpu *const meshes[] = {&w->city_towers, &w->city_neon_cyan, &w->city_neon_amber};
    return upload_and_release(meshes, g, 3);
}

static bool make_land_and_water(struct rs_world_gpu *w)
{
    struct geometry g[2] = {0};
    terrain_geometry(&g[0]);
    river_geometry(&g[1]);
    struct rs_mesh_gpu *const meshes[] = {&w->terrain, &w->river};
    return upload_and_release(meshes, g, 2) && terrain_texture(&w->terrain_tex);
}

enum { STRIP_MARKINGS = 24, STRIP_GRASS_INDICES = BOX_INDICES, RING_SEGMENTS = 48 };

static void runway(struct geometry *g)
{
    struct rs_basis b = at(identity(), strip_x, 0, strip_z);
    box(g, b, 0, .055f, 0, 228, .11f, 25);
    box(g, b, 0, .12f, 0, 224, .02f, 8);
    for (int i = 0; i < STRIP_MARKINGS; ++i) {
        float x = 18.8f * (i / 2 - 5.5f);
        float z = i % 2 ? 10.5f : -10.5f;
        box(g, b, x, .12f, z, 3.05f, .035f, .62f);
    }
}

static struct rs_vec3 hangar_roof(float angle, float z)
{
    return rs_v3(10.5f * cosf(angle), 4.7f + 5.1f * sinf(angle), z);
}

static void hangar(struct geometry *g)
{
    struct rs_basis b = at(identity(), strip_x - 70, 0, strip_z + 31);
    box(g, b, -10.15f, 2.25f, 0, .68f, 4.9f, 24);
    box(g, b, 10.15f, 2.25f, 0, .68f, 4.9f, 24);
    box(g, b, 0, 2.25f, 11.75f, 20, 4.9f, .48f);
    for (int i = 0; i < 14; ++i) {
        float a = tau * i / 28, next = tau * (i + 1) / 28;
        const struct rs_vec3 roof[] = {
            hangar_roof(a, -12.6f), hangar_roof(next, -12.6f),
            hangar_roof(next, 12.6f), hangar_roof(a, 12.6f)
        };
        const struct rs_vec3 rear[] = {rs_v3(0,4.7f,12), hangar_roof(a,12), hangar_roof(next,12)};
        face(g, b, roof, 4);
        face(g, b, rear, 3);
    }
    for (int i = -1; i <= 1; i += 2) {
        box(g, b, i * 8.4f, 2.2f, -11.9f, 3.9f, 4.4f, .35f);
        for (int j = 0; j < 5; ++j)
            box(g, b, i * 8.4f + .75f * (j - 2), 2.2f, -12.13f, .07f, 4.4f, .14f);
    }
}

static void prop_disc(struct geometry *g)
{
    enum { RADII = 8, SECTORS = 64 };
    for (unsigned j = 0; j <= SECTORS; ++j) {
        float turn = (float)j / SECTORS;
        float x = cosf(turn * tau), y = sinf(turn * tau);
        for (unsigned i = 0; i <= RADII; ++i) {
            float r = (float)i / RADII;
            /* The prop shader recovers radius and angle from UV centered at .5. */
            vertex_add(g, rs_v3(1.12f * r * x, 1.12f * r * y, 0),
                       rs_v3(0, 0, 1), .5f + .5f * r * x, .5f + .5f * r * y);
        }
    }
    for (unsigned j = 0; j < SECTORS; ++j)
        for (unsigned i = 0; i < RADII; ++i) {
            /* The local normal points along the propeller shaft (+Z). */
            unsigned a = i + j * (RADII + 1), b = a + RADII + 1;
            triangle_indices(g, a, a + 1, b + 1);
            if (i) triangle_indices(g, a, b + 1, b);
        }
}

static struct rs_vec3 ring_section(float a, unsigned facet, unsigned facets,
                                   float major, float rx, float rz)
{
    float c = (facet + .5f) * tau / facets;
    float r = major + rx * cosf(c);
    return rs_v3(r * cosf(a), r * sinf(a), rz * sinf(c));
}

static void ring_torus(struct geometry *g, float major, float rx, float rz, unsigned facets)
{
    for (unsigned i = 0; i < RING_SEGMENTS; ++i)
        for (unsigned j = 0; j < facets; ++j) {
            float a = i * tau / RING_SEGMENTS, b = (i + 1) * tau / RING_SEGMENTS;
            const struct rs_vec3 panel[] = {
                ring_section(a, j, facets, major, rx, rz),
                ring_section(b, j, facets, major, rx, rz),
                ring_section(b, j + 1, facets, major, rx, rz),
                ring_section(a, j + 1, facets, major, rx, rz)
            };
            face(g, identity(), panel, 4);
        }
}

static struct rs_basis ring_radial_basis(float angle, float radius)
{
    float c = cosf(angle), s = sinf(angle);
    return (struct rs_basis){
        {c * radius, s * radius, 0},
        {s, -c, 0},
        {c, s, 0},
        {0, 0, 1}
    };
}

static void ring_gate(struct geometry *g)
{
    ring_torus(g, 1.075f, .042f, .052f, 8);
    ring_torus(g, .992f, .016f, .022f, 6);
    for (unsigned i = 0; i < 12; ++i) {
        struct rs_basis rb = ring_radial_basis(tau * i / 12.0f, 1.033f);
        box(g, rb, 0, 0, 0, .026f, .085f, .058f);
    }
    for (unsigned i = 0; i < 4; ++i) {
        struct rs_basis pb = ring_radial_basis(tau * i / 4.0f, 1.045f);
        cone(g, pb, 4, .25f, .082f, .026f);
        box(g, pb, 0, .04f, 0, .14f, .07f, .095f);
        for (int s = -1; s <= 1; s += 2)
            strut_box(g, pb, rs_v3(s * .075f, .01f, 0), rs_v3(s * .028f, .19f, 0), .022f, .046f);
    }
    for (unsigned i = 0; i < 8; ++i) {
        struct rs_basis cb = ring_radial_basis((i + .5f) * tau / 8.0f, 1.055f);
        for (int s = -1; s <= 1; s += 2)
            strut_box(g, cb, rs_v3(s * .048f, .005f, -.058f),
                      rs_v3(0, -.092f, .068f), .018f, .026f);
    }
}

static bool make_flight_props(struct rs_world_gpu *w)
{
    struct geometry g[4] = {0};
    runway(&g[0]);
    hangar(&g[1]);
    prop_disc(&g[2]);
    ring_gate(&g[3]);
    struct rs_mesh_gpu *const meshes[] = {
        &w->airfield_strip, &w->airfield_hangar, &w->prop_blur_disc, &w->fallback_ring
    };
    return upload_and_release(meshes, g, 4);
}

struct vault_asset {
    const char *name;
    struct rs_model_gpu *model;
    bool *loaded;
    float size;
};

static void vault_assets(struct rs_world_gpu *w, struct vault_asset a[6])
{
    a[0] = (struct vault_asset){"OakTree.glb", &w->vault_oak, &w->has_vault_oak, 11};
    a[1] = (struct vault_asset){"PineTree.glb", &w->vault_pine, &w->has_vault_pine, 16};
    a[2] = (struct vault_asset){"Cottage.glb", &w->vault_cottage, &w->has_vault_cottage, 8.5f};
    a[3] = (struct vault_asset){"Church.glb", &w->vault_church, &w->has_vault_church, 46};
    a[4] = (struct vault_asset){"SteamTrain.glb", &w->vault_train, &w->has_vault_train, 17};
    a[5] = (struct vault_asset){"RingGate.glb", &w->vault_ring, &w->has_vault_ring, 2.13f};
}

static struct rs_vec3 vault_axis(struct rs_vec3 v, unsigned turn)
{
    if (turn == 1) return rs_v3(v.z, v.y, -v.x);
    if (turn == 2) return rs_v3(v.x, -v.z, v.y);
    return v;
}

static struct rs_vec3 vertex_vec(const float *v)
{
    return rs_v3(v[0], v[1], v[2]);
}

static void store_vertex_vec(float *v, struct rs_vec3 p)
{
    v[0] = p.x;
    v[1] = p.y;
    v[2] = p.z;
}

static void fit_primitive(struct rs_prim_cpu *p, struct rs_vec3 origin, float scale, unsigned turn)
{
    for (uint32_t i = 0; i < p->vert_count; ++i) {
        size_t k = 3 * (size_t)i;
        struct rs_vec3 v = rs_v3_mul(rs_v3_sub(vertex_vec(p->pos + k), origin), scale);
        store_vertex_vec(p->pos + k, vault_axis(v, turn));
        store_vertex_vec(p->norm + k, vault_axis(vertex_vec(p->norm + k), turn));
    }
}

static bool fit_vault(struct rs_model_cpu *cpu, float size, bool train, bool ring)
{
    if (cpu->has_skin) return false;
    struct rs_vec3 lo = vertex_vec(cpu->bounds_min), hi = vertex_vec(cpu->bounds_max);
    struct rs_vec3 span = rs_v3_sub(hi, lo), origin = rs_v3_mix(lo, hi, .5f);
    unsigned turn = 0;
    float extent = span.y;
    if (ring) {
        extent = fmaxf(span.x, fmaxf(span.y, span.z));
        if (span.x < span.y && span.x < span.z) turn = 1;
        else if (span.y < span.z) turn = 2;
    } else {
        origin.y = lo.y;
        if (train) {
            extent = fmaxf(span.x, span.z);
            if (span.z > span.x) {
                origin.z = hi.z - extent * .18f;
                turn = 1;
            } else origin.x = hi.x - extent * .18f;
        }
    }
    if (!isfinite(extent) || extent < .0001f) return false;
    for (int i = 0; i < cpu->prim_count; ++i) fit_primitive(&cpu->prims[i], origin, size / extent, turn);
    return true;
}

void rs_world_load_vault_assets(struct rs_world_gpu *w)
{
    /* Resolve assets before building the batched fallback geometry. */
    if (!w || w->initialized) return;
    const char *no_ext = getenv("Z23_REDSHIFT_NO_EXTERNAL_WORLD");
    if (no_ext && no_ext[0] && strcmp(no_ext, "0") != 0) {
        fprintf(stderr, "Redshift: using built-in Apache-2.0 procedural world geometry\n");
        return;
    }
    struct vault_asset assets[6];
    vault_assets(w, assets);
    unsigned count = 0;
    for (unsigned i = 0; i < sizeof assets / sizeof *assets; ++i) {
        const struct vault_asset *a = &assets[i];
        if (!*a->loaded) {
            struct rs_model_cpu cpu;
            if (rs_vault_load_glb("redshift-world-v2", a->name, &cpu)) {
                if (fit_vault(&cpu, a->size, a->model == &w->vault_train, a->model == &w->vault_ring))
                    *a->loaded = rs_model_upload_gpu(&cpu, a->model, false);
                rs_glb_free_cpu(&cpu);
            }
        }
        count += *a->loaded;
    }
    fprintf(stderr, "Redshift: loaded %u/6 GLBs from the Z23 P2P asset vault\n", count);
}

bool rs_world_init_gpu(struct rs_world_gpu *w, struct rs_basis viaduct)
{
    if (!w) return false;
    *w = (struct rs_world_gpu){0};
    rs_world_load_vault_assets(w);
    village_sites(w, viaduct);
    for (unsigned i = 0; i < sizeof groves / sizeof *groves; ++i) grove_sites(w, viaduct, i);
    if (!make_land_and_water(w) || !make_viaduct(w) ||
        (!w->has_vault_train && !make_train(w)) ||
        !make_villages(w) || !make_trees(w, viaduct) || !make_city(w) || !make_flight_props(w)) {
        fprintf(stderr, "Redshift: failed to create world geometry or terrain texture\n");
        rs_world_free_gpu(w);
        return false;
    }
    w->initialized = true;
    return true;
}

void rs_world_free_gpu(struct rs_world_gpu *w)
{
    if (!w) return;
    struct rs_mesh_gpu *const meshes[] = {
        &w->terrain, &w->river,
        &w->viaduct_stone, &w->viaduct_pale, &w->viaduct_soot, &w->viaduct_iron,
        &w->train_dark, &w->train_brass, &w->train_coach, &w->train_windows,
        &w->village_walls, &w->village_roofs, &w->village_slate, &w->village_windows,
        &w->tree_trunks, &w->tree_canopies, &w->city_towers,
        &w->city_neon_cyan, &w->city_neon_amber,
        &w->airfield_strip, &w->airfield_hangar, &w->prop_blur_disc, &w->fallback_ring
    };
    for (unsigned i = 0; i < sizeof(meshes) / sizeof(*meshes); ++i) mesh_free(meshes[i]);
    if (w->terrain_tex) glDeleteTextures(1, &w->terrain_tex);
    struct vault_asset assets[6];
    vault_assets(w, assets);
    for (unsigned i = 0; i < sizeof assets / sizeof *assets; ++i) rs_model_free_gpu(assets[i].model);
    *w = (struct rs_world_gpu){0};
}

struct pass {
    uint64_t *draws, *tris;
    GLint model, instanced, material, base, metallic, roughness;
    GLint texture_flag[3], sampler[3], encoded;
    bool shaded;
};

struct appearance {
    const struct rs_mesh_gpu *mesh;
    enum rs_mat_class kind;
    float r, g, b, metal, rough;
};

static struct pass world_pass(unsigned shader, bool shaded, uint64_t *draws, uint64_t *tris)
{
    struct pass p = {
        .draws = draws, .tris = tris, .shaded = shaded,
        .model = glGetUniformLocation(shader, "uModel"),
        .instanced = glGetUniformLocation(shader, "uInstanced")
    };
    if (shaded) {
        p.material = glGetUniformLocation(shader, "uMatClass");
        p.base = glGetUniformLocation(shader, "uBaseColor");
        p.metallic = glGetUniformLocation(shader, "uMetallic");
        p.roughness = glGetUniformLocation(shader, "uRoughness");
        const char *const flags[] = {"uHasBaseTex", "uHasMrTex", "uHasNormTex"};
        const char *const samplers[] = {"uBaseTex", "uMrTex", "uNormTex"};
        for (int i = 0; i < 3; ++i) {
            p.texture_flag[i] = glGetUniformLocation(shader, flags[i]);
            p.sampler[i] = glGetUniformLocation(shader, samplers[i]);
            glUniform1i(p.texture_flag[i], 0);
        }
        p.encoded = glGetUniformLocation(shader, "uBaseTexEncoded");
        glUniform1i(p.encoded, 0);
        glVertexAttrib4f(7, 1, 1, 1, 1);
    }
    return p;
}

static void place(const struct pass *p, struct rs_basis b)
{
    float v[16];
    basis_matrix(v, b);
    glUniformMatrix4fv(p->model, 1, GL_FALSE, v);
}

static void set_material(const struct pass *p, int kind, const float rgba[4], float metal, float rough)
{
    glUniform1i(p->material, kind);
    glUniform4fv(p->base, 1, rgba);
    glUniform1f(p->metallic, metal);
    glUniform1f(p->roughness, rough);
}

static void draw_mesh(const struct pass *p, const struct rs_mesh_gpu *m, unsigned first,
                      unsigned count)
{
    if (!count) return;
    glUniform1i(p->instanced, m->instance_count > 0);
    glBindVertexArray(m->vao);
    const void *offset = (const void *)(uintptr_t)(first * sizeof(uint32_t));
    if (m->instance_count)
        glDrawElementsInstanced(GL_TRIANGLES, (GLsizei)count, GL_UNSIGNED_INT, offset,
                                (GLsizei)m->instance_count);
    else
        glDrawElements(GL_TRIANGLES, (GLsizei)count, GL_UNSIGNED_INT, offset);
    if (p->draws) ++*p->draws;
    if (p->tris) *p->tris += (uint64_t)(count / 3) * (m->instance_count ? m->instance_count : 1);
}

static void draw_range(const struct pass *p, const struct appearance *a, unsigned first,
                       unsigned count)
{
    if (p->shaded)
        set_material(p, a->kind, (float[4]){a->r,a->g,a->b,1}, a->metal, a->rough);
    draw_mesh(p, a->mesh, first, count);
}

static void vault_textures(const struct pass *p, const struct rs_model_gpu *model,
                           const struct rs_prim_gpu *prim)
{
    const int index[] = {prim->base_tex, prim->mr_tex, prim->norm_tex};
    for (int i = 0; i < 3; ++i) {
        bool present = index[i] >= 0 && index[i] < model->tex_count;
        glUniform1i(p->texture_flag[i], present);
        if (present) {
            glUniform1i(p->sampler[i], i);
            glActiveTexture(GL_TEXTURE0 + (GLenum)i);
            glBindTexture(GL_TEXTURE_2D, model->textures[index[i]]);
        }
    }
}

static void clear_vault_textures(const struct pass *p)
{
    if (!p->shaded) return;
    for (int i = 0; i < 3; ++i) glUniform1i(p->texture_flag[i], 0);
    glUniform1i(p->encoded, 0);
    glVertexAttrib4f(7, 1, 1, 1, 1);
    glActiveTexture(GL_TEXTURE0);
}

static void draw_vault(const struct pass *p, const struct rs_model_gpu *model,
                       struct rs_basis basis, int kind, const float tint[4])
{
    place(p, basis);
    glUniform1i(p->instanced, 0);
    if (p->shaded) glUniform1i(p->encoded, 1);
    for (int i = 0; i < model->prim_count; ++i) {
        const struct rs_prim_gpu *prim = &model->prims[i];
        if (!p->shaded && prim->mat_class == RS_MAT_GLASS) continue;
        if (p->shaded) {
            glVertexAttrib4f(7, 1, 1, 1, 1);
            set_material(p, tint ? kind : prim->mat_class, tint ? tint : prim->base_color,
                         prim->metallic, prim->roughness);
            vault_textures(p, model, prim);
        }
        glBindVertexArray(prim->vao);
        if (prim->indexed)
            glDrawElements(GL_TRIANGLES, (GLsizei)prim->draw_count, GL_UNSIGNED_INT, NULL);
        else
            glDrawArrays(GL_TRIANGLES, 0, (GLsizei)prim->draw_count);
        if (p->draws) ++*p->draws;
        if (p->tris) *p->tris += prim->draw_count / 3;
    }
}

static void draw_group(const struct pass *p, const struct appearance *items, unsigned count)
{
    for (unsigned i = 0; i < count; ++i)
        draw_range(p, &items[i], 0, items[i].mesh->index_count);
}

static void draw_bridge(const struct rs_world_gpu *w, const struct pass *p, struct rs_basis b)
{
    const struct appearance items[] = {
        {&w->viaduct_stone, RS_MAT_STONE, .57f,.44f,.29f, 0,.88f},
        {&w->viaduct_pale, RS_MAT_STONE, .79f,.65f,.44f, 0,.78f},
        {&w->viaduct_soot, RS_MAT_STONE, .18f,.136f,.096f, 0,.97f},
        {&w->viaduct_iron, RS_MAT_WIRE_DARK, .11f,.099f,.084f, .77f,.42f}
    };
    place(p, b);
    draw_group(p, items, sizeof(items) / sizeof(*items));
}

static void draw_train(const struct rs_world_gpu *w, const struct pass *p, struct rs_basis b,
                       float time_sec)
{
    float lt = time_sec;
    if (lt > 37.9f) {
        float cycle = fmodf(lt - 15.9f + 22.0f, 44.0f);
        if (cycle < 0.0f) cycle += 44.0f;
        lt = cycle - 22.0f + 15.9f;
    }
    float dx = 8 + (lt - 15.9f) * 16;
    if (w->has_vault_train) {
        if (dx - 14 >= -312 && dx + 4 <= 312) {
            draw_vault(p, &w->vault_train, at(b, dx, 34.27f, 0), 0, NULL);
            clear_vault_textures(p);
        }
        return;
    }
    if (dx - 21.4f - 16.2f * (COACH_COUNT - 1) - 8.5f < -312 || dx + 4 > 312) return;
    place(p, at(b, dx, 34.27f, 0));
    const struct appearance body[] = {
        {&w->train_dark, RS_MAT_WIRE_DARK, .07f,.063f,.055f, .52f,.51f},
        {&w->train_brass, RS_MAT_METAL_BRASS, .66f,.39f,.104f, .81f,.32f}
    };
    draw_group(p, body, sizeof(body) / sizeof(*body));
    const struct appearance red = {&w->train_coach, RS_MAT_PAINT, .38f,.068f,.038f, .16f,.51f};
    const struct appearance cream = {&w->train_coach, RS_MAT_PAINT, .81f,.68f,.44f, .06f,.50f};
    const struct appearance windows = {&w->train_windows, RS_MAT_EMISSIVE, 3.4f,1.9f,.58f, 0,.24f};
    unsigned red_indices = (LOCO_RED_BOXES + COACH_COUNT) * BOX_INDICES;
    draw_range(p, &red, 0, red_indices);
    draw_range(p, &cream, red_indices, w->train_coach.index_count - red_indices);
    if (p->shaded) draw_range(p, &windows, 0, w->train_windows.index_count);
}

static void draw_airfield(const struct rs_world_gpu *w, const struct pass *p)
{
    place(p, identity());
    const struct appearance meadow = {&w->airfield_strip, RS_MAT_FOLIAGE, .22f,.28f,.086f, 0,.96f};
    const struct appearance dirt = {&w->airfield_strip, RS_MAT_STONE, .32f,.24f,.113f, 0,.99f};
    const struct appearance chalk = {&w->airfield_strip, RS_MAT_STONE, .91f,.88f,.75f, 0,.95f};
    const struct appearance shed = {&w->airfield_hangar, RS_MAT_WOOD, .26f,.17f,.093f, 0,.87f};
    if (p->shaded) {
        draw_range(p, &meadow, 0, STRIP_GRASS_INDICES);
        draw_range(p, &dirt, STRIP_GRASS_INDICES, BOX_INDICES);
        draw_range(p, &chalk, STRIP_GRASS_INDICES + BOX_INDICES, STRIP_MARKINGS * BOX_INDICES);
    } else draw_mesh(p, &w->airfield_strip, 0, w->airfield_strip.index_count);
    draw_range(p, &shed, 0, w->airfield_hangar.index_count);
}

static void draw_vault_sites(const struct pass *p, const struct rs_model_gpu *model,
                             const struct rs_world_inst *sites, int count)
{
    if (!model->uploaded) return;
    for (int i = 0; i < count; ++i) draw_vault(p, model, inst_basis(sites[i]), 0, NULL);
}

static void draw_valley(const struct rs_world_gpu *w, const struct pass *p)
{
    const struct appearance items[] = {
        {&w->village_walls, RS_MAT_STONE, .75f,.59f,.36f, 0,.86f},
        {&w->village_roofs, RS_MAT_PAINT, .38f,.17f,.10f, 0,.87f},
        {&w->village_slate, RS_MAT_STONE, .23f,.26f,.24f, 0,.87f},
        {&w->tree_trunks, RS_MAT_WOOD, .24f,.16f,.10f, 0,.95f},
        {&w->tree_canopies, RS_MAT_FOLIAGE, .19f,.33f,.091f, 0,.91f}
    };
    place(p, identity());
    draw_group(p, items, sizeof(items) / sizeof(*items));
    const struct appearance windows = {
        &w->village_windows, RS_MAT_EMISSIVE, 2.25f,1.35f,.67f, 0,.52f
    };
    if (p->shaded) draw_range(p, &windows, 0, w->village_windows.index_count);
    draw_airfield(w, p);
    draw_vault_sites(p, &w->vault_oak, w->oak_insts, w->oak_count);
    draw_vault_sites(p, &w->vault_pine, w->pine_insts, w->pine_count);
    draw_vault_sites(p, &w->vault_cottage, w->cottage_insts, w->cottage_count);
    draw_vault_sites(p, &w->vault_church, w->church_insts, w->church_count);
    clear_vault_textures(p);
}

static void draw_city(const struct rs_world_gpu *w, const struct pass *p, struct rs_basis b)
{
    const struct appearance items[] = {
        {&w->city_towers, RS_MAT_FUTURE_TOWER, .047f,.075f,.12f, .88f,.21f},
        {&w->city_neon_cyan, RS_MAT_EMISSIVE, .18f,2.7f,4.35f, 0,.24f},
        {&w->city_neon_amber, RS_MAT_EMISSIVE, 3.7f,1.72f,.29f, 0,.24f}
    };
    place(p, b);
    draw_group(p, items, p->shaded ? sizeof(items) / sizeof(*items) : 1);
}

struct translucent_state {
    GLboolean blend, depth_write;
    GLint src_rgb, dst_rgb, src_alpha, dst_alpha;
    GLint shader_alpha, shader_alpha_previous;
};

static struct translucent_state begin_translucent(unsigned shader)
{
    struct translucent_state saved = {.blend = glIsEnabled(GL_BLEND)};
    glGetBooleanv(GL_DEPTH_WRITEMASK, &saved.depth_write);
    glGetIntegerv(GL_BLEND_SRC_RGB, &saved.src_rgb);
    glGetIntegerv(GL_BLEND_DST_RGB, &saved.dst_rgb);
    glGetIntegerv(GL_BLEND_SRC_ALPHA, &saved.src_alpha);
    glGetIntegerv(GL_BLEND_DST_ALPHA, &saved.dst_alpha);
    saved.shader_alpha = glGetUniformLocation(shader, "uPbrAlphaBlend");
    if (saved.shader_alpha >= 0) {
        glGetUniformiv(shader, saved.shader_alpha, &saved.shader_alpha_previous);
        glUniform1i(saved.shader_alpha, 1);
    }
    glEnable(GL_BLEND);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glDepthMask(GL_FALSE);
    return saved;
}

static void end_translucent(struct translucent_state saved)
{
    glBindVertexArray(0);
    glUniform1i(saved.shader_alpha, saved.shader_alpha_previous);
    glDepthMask(saved.depth_write);
    glBlendFuncSeparate((GLenum)saved.src_rgb, (GLenum)saved.dst_rgb,
                        (GLenum)saved.src_alpha, (GLenum)saved.dst_alpha);
    if (!saved.blend) glDisable(GL_BLEND);
}

static struct rs_basis ring_basis(const struct rs_ring *ring)
{
    struct rs_basis b = rs_basis_facing(ring->pos, ring->fwd, 0);
    b.x = rs_v3_mul(b.x, ring->radius);
    b.y = rs_v3_mul(b.y, ring->radius);
    b.z = rs_v3_mul(b.z, ring->radius);
    return b;
}

static void draw_ring(const struct rs_world_gpu *w, const struct pass *p,
                      const struct rs_ring *ring, bool next, float time_sec)
{
    float pulse = .5f + .5f * sinf(5.7f * time_sec);
    float color[] = {1.0f, .44f, .075f, .67f};
    int kind = RS_MAT_RING_GATE;
    if (ring->cleared) {
        color[0] = .16f;
        color[1] = .95f;
        color[2] = .58f;
        color[3] = .36f;
        kind = RS_MAT_EMISSIVE;
    } else if (next) {
        color[0] = 2.3f + pulse;
        color[1] = 1.24f + .63f * pulse;
        color[2] = .26f + .16f * pulse;
        color[3] = .80f + .20f * pulse;
        kind = RS_MAT_EMISSIVE;
    }
    struct rs_basis basis = ring_basis(ring);
    if (w->has_vault_ring) draw_vault(p, &w->vault_ring, basis, kind, color);
    else {
        place(p, basis);
        set_material(p, kind, color, .83f, .27f);
        draw_mesh(p, &w->fallback_ring, 0, w->fallback_ring.index_count);
    }
}

void rs_world_draw_rings(const struct rs_world_gpu *w, const struct rs_session *s,
                         unsigned int shader, float time_sec, uint64_t *draws, uint64_t *tris)
{
    if (!w || !w->initialized || !s || s->ring_count <= 0) return;
    glUseProgram(shader);
    struct pass p = world_pass(shader, true, draws, tris);
    struct translucent_state saved = begin_translucent(shader);
    int count = s->ring_count < RS_MAX_RINGS ? s->ring_count : RS_MAX_RINGS;
    for (int i = count - 1; i >= 0; --i)
        if (s->rings[i].radius > 0) draw_ring(w, &p, &s->rings[i], i == s->next_ring, time_sec);
    clear_vault_textures(&p);
    end_translucent(saved);
}

void rs_world_draw_prop_blur(const struct rs_world_gpu *w, unsigned int shader,
                             struct rs_basis prop_basis, float prop_angle, float rpm_norm,
                             uint64_t *draws, uint64_t *tris)
{
    if (!w || !w->initialized) return;
    glUseProgram(shader);
    struct pass p = world_pass(shader, true, draws, tris);
    struct translucent_state saved = begin_translucent(shader);
    GLboolean cull = glIsEnabled(GL_CULL_FACE);
    if (cull) glDisable(GL_CULL_FACE);
    float c = cosf(prop_angle), s = sinf(prop_angle);
    struct rs_vec3 x = prop_basis.x, y = prop_basis.y;
    prop_basis.x = rs_v3_mad(rs_v3_mul(x, c), y, s);
    prop_basis.y = rs_v3_mad(rs_v3_mul(y, c), x, -s);
    place(&p, prop_basis);
    float rpm = unit(rpm_norm);
    set_material(&p, RS_MAT_PROP_BLUR, (float[4]){1, 1, 1, rpm}, 0, rpm);
    draw_mesh(&p, &w->prop_blur_disc, 0, w->prop_blur_disc.index_count);
    if (cull) glEnable(GL_CULL_FACE);
    end_translucent(saved);
}

void rs_world_draw_terrain(const struct rs_world_gpu *w, unsigned int shader,
                           uint64_t *draws, uint64_t *tris)
{
    if (!w || !w->initialized) return;
    glUseProgram(shader);
    struct pass p = world_pass(shader, true, draws, tris);
    place(&p, identity());
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, w->terrain_tex);
    glUniform1i(glGetUniformLocation(shader, "uBaseTex"), 0);
    glUniform1i(glGetUniformLocation(shader, "uHasBaseTex"), 1);
    const struct appearance terrain = {&w->terrain, RS_MAT_TERRAIN, 1,1,1, 0,.95f};
    draw_range(&p, &terrain, 0, w->terrain.index_count);
    glUniform1i(glGetUniformLocation(shader, "uHasBaseTex"), 0);
    glBindTexture(GL_TEXTURE_2D, 0);
    glBindVertexArray(0);
}

void rs_world_draw_1940_props(const struct rs_world_gpu *w, unsigned int shader,
                              float time_sec, struct rs_basis viaduct,
                              uint64_t *draws, uint64_t *tris)
{
    if (!w || !w->initialized) return;
    glUseProgram(shader);
    struct pass p = world_pass(shader, true, draws, tris);
    draw_bridge(w, &p, viaduct);
    draw_train(w, &p, viaduct, time_sec);
    draw_valley(w, &p);
    glUniform1i(p.instanced, 0);
    glBindVertexArray(0);
}

void rs_world_draw_2087_city(const struct rs_world_gpu *w, unsigned int shader,
                             struct rs_basis anchor, uint64_t *draws, uint64_t *tris)
{
    if (!w || !w->initialized) return;
    glUseProgram(shader);
    struct pass p = world_pass(shader, true, draws, tris);
    draw_city(w, &p, anchor);
    glBindVertexArray(0);
}

void rs_world_draw_river(const struct rs_world_gpu *w, unsigned int water_shader,
                         uint64_t *draws, uint64_t *tris)
{
    if (!w || !w->initialized) return;
    glUseProgram(water_shader);
    struct pass p = world_pass(water_shader, false, draws, tris);
    place(&p, identity());
    const struct appearance river = { .mesh = &w->river };
    draw_range(&p, &river, 0, w->river.index_count);
    glBindVertexArray(0);
}

void rs_world_draw_shadow_casters(const struct rs_world_gpu *w, unsigned int shadow_shader,
                                  float time_sec, struct rs_basis viaduct, bool future_era,
                                  struct rs_basis city_anchor, uint64_t *draws, uint64_t *tris)
{
    if (!w || !w->initialized) return;
    glUseProgram(shadow_shader);
    struct pass p = world_pass(shadow_shader, false, draws, tris);
    if (future_era) draw_city(w, &p, city_anchor);
    else {
        place(&p, identity());
        const struct appearance terrain = {.mesh = &w->terrain};
        draw_range(&p, &terrain, 0, w->terrain.index_count);
        draw_bridge(w, &p, viaduct);
        draw_train(w, &p, viaduct, time_sec);
        draw_valley(w, &p);
    }
    glUniform1i(p.instanced, 0);
    glBindVertexArray(0);
}
