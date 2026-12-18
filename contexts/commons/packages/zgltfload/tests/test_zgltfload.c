/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgltfload/zgltfload.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(x)                                                   \
    do {                                                           \
        if (!(x)) {                                                \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
            return 1;                                              \
        }                                                          \
    } while (0)

typedef struct {
    uint8_t buf[8192];
    size_t len, json_len, bin_at;
} fixture;

static const float positions[12] = {0, 0, 0, 1, 0, 0, 1, 2, 0, 0, 2, 0};
static const float normals[12] = {0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1};
static const float uvs[8] = {0, 0, 1, 0, 1, 1, 0, 1};
static const float morph_a[12] = {0, 0, .5f, 0, 0, .25f, 0, 0, 0, 0, 0, -.5f};
static const float morph_b[12] = {.125f, 0, 0, 0, .125f, 0, -.125f, 0, 0};
static const uint32_t triangles[6] = {0, 1, 2, 0, 2, 3};
static const uint16_t bones[16] = {0, 1, 2, 3, 4, 5, 6, 7,
                                   51, 50, 49, 48, 3, 0, 0, 0};
static const float blend[16] = {1, 0, 0, 0, .5f, .5f, 0, 0,
                                .25f, .25f, .25f, .25f, 0, 0, 0, 1};
static const uint8_t blend8[16] = {255, 0, 0, 0, 51, 204, 0, 0,
                                   102, 51, 51, 51, 0, 0, 0, 255};

static void put(uint8_t *p, uint32_t v, size_t n)
{
    for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

static void put_floats(uint8_t *bin, size_t at, const float *v, size_t n,
                       size_t per, size_t stride)
{
    for (size_t i = 0; i < n; ++i) {
        uint32_t bits;
        memcpy(&bits, &v[i], 4);
        put(bin + at + i / per * stride + i % per * 4, bits, 4);
    }
}

/* wide: u32 indices, u16 joints, u8 weights, strided positions. */
static size_t build_bin(uint8_t *bin, int wide, size_t off[8])
{
    size_t ps = wide ? 16 : 12, jw = wide ? 2 : 1, ww = wide ? 1 : 4;
    size_t iw = wide ? 4 : 2;
    size_t size[8] = {4 * ps, 48, 32, 16 * jw, 16 * ww, 6 * iw, 48, 48};
    size_t at = 0;
    for (int i = 0; i < 8; ++i) {
        off[i] = at;
        at += (size[i] + 3) & ~(size_t)3;
    }
    put_floats(bin, off[0], positions, 12, 3, ps);
    put_floats(bin, off[1], normals, 12, 3, 12);
    put_floats(bin, off[2], uvs, 8, 2, 8);
    for (size_t i = 0; i < 16; ++i) put(bin + off[3] + i * jw, bones[i], jw);
    if (wide) memcpy(bin + off[4], blend8, 16);
    else put_floats(bin, off[4], blend, 16, 4, 16);
    for (size_t i = 0; i < 6; ++i) put(bin + off[5] + i * iw, triangles[i], iw);
    put_floats(bin, off[6], morph_a, 12, 3, 12);
    put_floats(bin, off[7], morph_b, 12, 3, 12);
    return at;
}

static const char *comma(unsigned i)
{
    return i ? "," : "";
}

static size_t build_json(char *j, size_t cap, int wide, unsigned targets,
                         const size_t off[8], size_t bin_len)
{
    static const char *const type[8] = {"VEC3", "VEC3", "VEC2", "VEC4",
                                        "VEC4", "SCALAR", "VEC3", "VEC3"};
    const unsigned comp[8] = {5126, 5126, 5126, wide ? 5123u : 5121u,
                              wide ? 5121u : 5126u, wide ? 5125u : 5123u,
                              5126, 5126};
    size_t n = 0;
#define EMIT(...) n += (size_t)snprintf(j + n, cap - n, __VA_ARGS__)
    EMIT("{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"byteLength\":%zu}],"
         "\"nodes\":[{\"name\":\"a\\\"b\",\"scale\":[1.5e0,-1,true,null]}],"
         "\"bufferViews\":[", bin_len);
    for (int i = 0; i < 8; ++i) {
        size_t end = i == 7 ? bin_len : off[i + 1];
        EMIT("%s{\"buffer\":0,\"byteOffset\":%zu,\"byteLength\":%zu%s}",
             comma((unsigned)i), off[i], end - off[i],
             wide && i == 0 ? ",\"byteStride\":16" : "");
    }
    EMIT("],\"accessors\":[");
    for (int i = 0; i < 8; ++i)
        EMIT("%s{\"bufferView\":%d,\"componentType\":%u,\"count\":%d,"
             "\"type\":\"%s\"%s}", comma((unsigned)i), i, comp[i], i == 5 ? 6 : 4,
             type[i], wide && i == 4 ? ",\"normalized\":true" : "");
    EMIT("],\"meshes\":[{\"primitives\":[{\"attributes\":{\"POSITION\":0,"
         "\"NORMAL\":1,\"TEXCOORD_0\":2,\"JOINTS_0\":3,\"WEIGHTS_0\":4},"
         "\"indices\":5,\"mode\":4,\"targets\":[");
    for (unsigned i = 0; i < targets; ++i)
        EMIT("%s{\"POSITION\":%u}", comma((unsigned)i), 6 + i % 2);
    EMIT("]}]}]}");
#undef EMIT
    return n;
}

static void build(fixture *f, int wide, unsigned targets)
{
    uint8_t bin[512] = {0};
    char json[4096];
    size_t off[8];
    size_t bin_len = build_bin(bin, wide, off);
    size_t n = build_json(json, sizeof(json), wide, targets, off, bin_len);
    memset(f, 0, sizeof(*f));
    f->json_len = (n + 3) & ~(size_t)3;
    f->bin_at = 20 + f->json_len + 8;
    f->len = f->bin_at + bin_len;
    put(f->buf, 0x46546C67u, 4);
    put(f->buf + 4, 2, 4);
    put(f->buf + 8, (uint32_t)f->len, 4);
    put(f->buf + 12, (uint32_t)f->json_len, 4);
    put(f->buf + 16, 0x4E4F534Au, 4);
    memset(f->buf + 20, ' ', f->json_len);
    memcpy(f->buf + 20, json, n);
    put(f->buf + 20 + f->json_len, (uint32_t)bin_len, 4);
    put(f->buf + 24 + f->json_len, 0x004E4942u, 4);
    memcpy(f->buf + f->bin_at, bin, bin_len);
}

typedef struct {
    float pos[12], nor[12], uv[8], w[16], morph[2][12];
    uint32_t idx[6];
    uint16_t joint[16];
} mesh;

/* 0 when every stream decodes; a set bit names each failed stream. */
static unsigned decode(const zglb_container *c, const zglb_layout *l, mesh *m)
{
    unsigned bad = 0;
    bad |= zglb_read_vec3(c, l, l->position, m->pos, 4) == 4 ? 0 : 1u;
    bad |= zglb_read_vec3(c, l, l->normal, m->nor, 4) == 4 ? 0 : 2u;
    bad |= zglb_read_vec2(c, l, l->texcoord, m->uv, 4) == 4 ? 0 : 4u;
    bad |= zglb_read_skin_weights(c, l, m->joint, m->w, 4) == 4 ? 0 : 8u;
    bad |= zglb_read_indices(c, l, m->idx, 6) == 6 ? 0 : 16u;
    for (int i = 0; i < 2; ++i)
        bad |= zglb_read_vec3(c, l, l->targets[i], m->morph[i], 4) == 4 ? 0
                                                                        : 32u;
    return bad;
}

static uint64_t fnv(uint64_t h, const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; ++i) h = (h ^ b[i]) * UINT64_C(1099511628211);
    return h;
}

static bool all_zero(const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; ++i)
        if (b[i]) return false;
    return true;
}

static int test_round_trip(int wide, uint64_t *digest)
{
    fixture f;
    zglb_container c;
    zglb_layout l;
    mesh m;
    build(&f, wide, 2);
    CHECK(zglb_parse_container(f.buf, f.len, &c));
    CHECK(c.json_len == f.json_len && c.bin == f.buf + f.bin_at);
    CHECK(zglb_parse_mesh_layout(&c, &l));
    CHECK(l.vertex_count == 4 && l.index_count == 6 && l.target_count == 2);
    CHECK(decode(&c, &l, &m) == 0);
    CHECK(memcmp(m.pos, positions, sizeof(positions)) == 0);
    CHECK(memcmp(m.nor, normals, sizeof(normals)) == 0);
    CHECK(memcmp(m.uv, uvs, sizeof(uvs)) == 0);
    CHECK(memcmp(m.joint, bones, sizeof(bones)) == 0);
    CHECK(memcmp(m.idx, triangles, sizeof(triangles)) == 0);
    CHECK(memcmp(m.morph[0], morph_a, sizeof(morph_a)) == 0);
    CHECK(memcmp(m.morph[1], morph_b, sizeof(morph_b)) == 0);
    for (int i = 0; i < 16; ++i)
        CHECK(fabsf(m.w[i] - (wide ? blend8[i] / 255.0f : blend[i])) < 1e-6f);
    *digest = fnv(*digest, m.pos, sizeof(m.pos));
    *digest = fnv(*digest, m.w, sizeof(m.w));
    *digest = fnv(*digest, m.idx, sizeof(m.idx));
    /* Short capacity fails and zeroes the whole destination. */
    CHECK(zglb_read_vec3(&c, &l, l.position, m.pos, 3) == 0);
    CHECK(all_zero(m.pos, 9 * sizeof(float)));
    CHECK(zglb_read_indices(&c, &l, m.idx, 5) == 0);
    CHECK(all_zero(m.idx, 5 * sizeof(uint32_t)));
    CHECK(zglb_read_skin_weights(&c, &l, m.joint, m.w, 3) == 0);
    CHECK(all_zero(m.joint, 24) && all_zero(m.w, 48));
    CHECK(zglb_read_vec3(&c, &l, 99, m.nor, 4) == 0);
    CHECK(zglb_read_vec3(&c, &l, l.indices, m.nor, 4) == 0);
    return 0;
}

static bool rejects_container(const uint8_t *buf, size_t len)
{
    zglb_container c;
    memset(&c, 0xA5, sizeof(c));
    return !zglb_parse_container(buf, len, &c) && all_zero(&c, sizeof(c));
}

static int test_container_rejects(void)
{
    static const size_t field[] = {0, 4, 8, 12, 16};
    fixture f, g;
    build(&f, 0, 2);
    for (size_t i = 0; i < sizeof(field) / sizeof(field[0]); ++i) {
        g = f;
        g.buf[field[i]] ^= 1; /* magic, version, length, chunk size, kind */
        CHECK(rejects_container(g.buf, g.len));
    }
    for (size_t n = 1; n < f.len; ++n) {
        uint8_t box[sizeof(f.buf)];
        uint8_t *cut = box + sizeof(box) - n; /* ends at the edge: over-reads show */
        memcpy(cut, f.buf, n);
        CHECK(rejects_container(cut, n));
        if (n >= 12) {
            put(cut + 8, (uint32_t)n, 4);
            zglb_container c;
            zglb_layout l;
            if (zglb_parse_container(cut, n, &c))
                CHECK(!zglb_parse_mesh_layout(&c, &l));
        }
    }
    put(f.buf + f.bin_at - 8, UINT32_MAX - 3, 4);
    CHECK(rejects_container(f.buf, f.len));
    put(f.buf + 12, UINT32_MAX - 3, 4);
    CHECK(rejects_container(f.buf, f.len));
    CHECK(rejects_container(NULL, 12));
    return 0;
}

static bool rejects_layout(const fixture *f)
{
    zglb_container c;
    zglb_layout l;
    memset(&l, 0xA5, sizeof(l));
    return zglb_parse_container(f->buf, f->len, &c) &&
           !zglb_parse_mesh_layout(&c, &l) && all_zero(&l, sizeof(l));
}

/* Replace the first `from` in the JSON with an equally long `to`. */
static bool patch(fixture *f, const char *from, const char *to)
{
    size_t n = strlen(from);
    if (strlen(to) != n) return false;
    for (size_t i = 20; i + n <= 20 + f->json_len; ++i)
        if (memcmp(f->buf + i, from, n) == 0) {
            memcpy(f->buf + i, to, n);
            return true;
        }
    return false;
}

static int test_json_rejects(void)
{
    static const char *const cases[][2] = {
        {"\"indices\":5", "\"ignored\":5"}, /* four unindexed vertices */
        {"\"count\":4", "\"count\":9"},      /* accessor past its view */
        {"\"count\":6", "\"count\":5"},      /* not whole triangles */
        {"\"POSITION\":0", "\"POSITION\":8"}, /* no such accessor */
        {"\"POSITION\":0", "\"PASITION\":0"}, /* required attribute */
        {"\"bufferView\":0", "\"bufferView\":9"},
        {"\"bufferView\":0", "\"sparse\":{  } "},
        {"\"byteOffset\":0", "\"byteOffset\":2"},
        {"\"buffer\":0", "\"buffer\":1"},
        {"\"version\":\"2.0\"", "\"version\":\"1.0\""},
        {"\"type\":\"VEC3\"", "\"type\":\"VEC2\""},
        {"\"mode\":4", "\"mode\":1"},
        {"\"NORMAL\":1", "\"NORMAL\"::"},     /* broken syntax */
        {"\"TEXCOORD_0\":2", "\"POSITION\":0  "}, /* duplicate key */
        {"\"JOINTS_0\":3", "\"JOINTS_x\":3"},     /* weights alone */
        {"\"nodes\"", "\"asset\""},
        {"true,null", "true,,   "},
        {"true,null", "truu,null"},
        {"1.5e0", "1.5e+"},
        {"1.5e0", "01.50"},
        {"a\\\"b", "a\\qb"},
        {"a\\\"b", "a\xc0\x80" "b"},
        {"\"a\\\"b\"", "\"\\u01\""},
    };
    fixture f;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        build(&f, 0, 2);
        CHECK(patch(&f, cases[i][0], cases[i][1]));
        if (!rejects_layout(&f)) {
            fprintf(stderr, "accepted case %zu\n", i);
            return 1;
        }
    }
    /* The last view is unused with only one target. */
    build(&f, 0, 1);
    CHECK(patch(&f, "\"byteLength\":316", "\"byteLength\":315"));
    CHECK(rejects_layout(&f));
    build(&f, 0, 2);
    memset(f.buf + 20, '[', f.json_len);
    CHECK(rejects_layout(&f));
    return 0;
}

static int test_depth(void)
{
    fixture f;
    zglb_container c;
    zglb_layout l;
    build(&f, 1, 2);
    CHECK(zglb_parse_container(f.buf, f.len, &c));
    CHECK(patch(&f, "\"byteStride\":16", "\"byteStride\": 0"));
    CHECK(rejects_layout(&f));
    build(&f, 1, 2);
    CHECK(patch(&f, "\"normalized\":true", "\"normalized\":null"));
    CHECK(rejects_layout(&f));
    build(&f, 1, 2);
    CHECK(zglb_parse_container(f.buf, f.len, &c));
    uint8_t json[4096];
    const char prefix[] = "{\"extra\":";
    memcpy(json, prefix, sizeof(prefix) - 1);
    for (size_t depth = ZGLB_MAX_DEPTH - 1; depth <= ZGLB_MAX_DEPTH; ++depth) {
        size_t at = sizeof(prefix) - 1;
        memset(json + at, '[', depth);
        at += depth;
        memset(json + at, ']', depth);
        at += depth;
        json[at++] = ',';
        memcpy(json + at, f.buf + 21, f.json_len - 1);
        c.json = json;
        c.json_len = at + f.json_len - 1;
        CHECK(zglb_parse_mesh_layout(&c, &l) == (depth < ZGLB_MAX_DEPTH));
    }
    CHECK(all_zero(&l, sizeof(l)));
    return 0;
}

static int test_bounds(void)
{
    fixture f;
    zglb_container c;
    zglb_layout l;
    mesh m;
    build(&f, 1, 2);
    CHECK(zglb_parse_container(f.buf, f.len, &c));
    CHECK(zglb_parse_mesh_layout(&c, &l));
    CHECK(zglb_read_skin_weights_bounded(&c, &l, 52, m.joint, m.w, 4) == 4);
    CHECK(zglb_read_skin_weights_bounded(&c, &l, 51, m.joint, m.w, 4) == 0);
    CHECK(all_zero(m.joint, sizeof(m.joint)) && all_zero(m.w, sizeof(m.w)));
    memset(&m, 0xa5, sizeof(m));
    CHECK(!zglb_read_skin_weights(&c, &l, NULL, m.w, 4));
    CHECK(all_zero(m.w, sizeof(m.w)));
    l.accessors[0].count = UINT32_MAX;
    l.accessors[0].offset = 32;
    CHECK(!zglb_read_vec3(&c, &l, 0, m.pos, 4));
    CHECK(all_zero(m.pos, sizeof(m.pos)));
    l.accessors[0].count = 2;
    l.accessors[0].offset = UINT32_MAX - 3;
    CHECK(!zglb_read_vec3(&c, &l, 0, m.pos, 4));
    CHECK(!zglb_read_vec3(&c, &l, 0, m.pos, SIZE_MAX));
    return 0;
}

static int test_bad_data(void)
{
    fixture f;
    zglb_container c;
    zglb_layout l;
    mesh m;
    size_t off[8];
    uint8_t scratch[512] = {0};
    (void)build_bin(scratch, 0, off);
    /* stream, value to plant, failure bit it must raise */
    const uint32_t plant[][3] = {{0, 0x7FC00000u, 1},  {0, 0x7F800000u, 1},
                                 {1, 0xFF800000u, 2},  {2, 0x7FC00000u, 4},
                                 {4, 0x7f800000u, 8},  {4, 0x7f800001u, 8},
                                 {4, 0x40000000u, 8},  {4, 0xBF800000u, 8},
                                 {5, 0x00040004u, 16}, {7, 0x7FC00000u, 32}};
    for (size_t i = 0; i < sizeof(plant) / sizeof(plant[0]); ++i) {
        build(&f, 0, 2);
        put(f.buf + f.bin_at + off[plant[i][0]] + 4, plant[i][1], 4);
        CHECK(zglb_parse_container(f.buf, f.len, &c));
        CHECK(zglb_parse_mesh_layout(&c, &l));
        CHECK(decode(&c, &l, &m) == plant[i][2]);
        if (plant[i][2] == 1) CHECK(all_zero(m.pos, sizeof(m.pos)));
        if (plant[i][2] == 8) {
            CHECK(all_zero(m.w, sizeof(m.w)));
            CHECK(all_zero(m.joint, sizeof(m.joint)));
        }
        if (plant[i][2] == 16) CHECK(all_zero(m.idx, sizeof(m.idx)));
    }
    return 0;
}

static int test_target_cap_and_mutation(uint64_t *digest)
{
    fixture f;
    zglb_container c;
    zglb_layout l;
    mesh m;
    build(&f, 0, ZGLB_MAX_TARGETS);
    CHECK(zglb_parse_container(f.buf, f.len, &c));
    CHECK(zglb_parse_mesh_layout(&c, &l) && l.target_count == 52);
    build(&f, 0, ZGLB_MAX_TARGETS + 1);
    CHECK(rejects_layout(&f));
    /* Any single damaged byte must stay inside the buffer. */
    build(&f, 1, 2);
    for (size_t i = 0; i < f.len; ++i) {
        static const uint8_t flip[] = {0x01, 0x08, 0x80, 0xFF};
        for (size_t k = 0; k < sizeof(flip); ++k) {
            uint8_t box[sizeof(f.buf)];
            uint8_t *exact = box + sizeof(box) - f.len;
            memcpy(exact, f.buf, f.len);
            exact[i] ^= flip[k];
            unsigned got = 64;
            if (zglb_parse_container(exact, f.len, &c) &&
                zglb_parse_mesh_layout(&c, &l) && l.vertex_count == 4)
                got = decode(&c, &l, &m);
            *digest = fnv(*digest, &got, sizeof(got));
        }
    }
    return 0;
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    if (test_round_trip(0, &digest) || test_round_trip(1, &digest) ||
        test_container_rejects() || test_json_rejects() || test_bad_data() ||
        test_bounds() || test_depth() || test_target_cap_and_mutation(&digest))
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
