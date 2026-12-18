/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Fixtures shared by the test_zanireg.c cases: checks, storage, digests,
 * registries and image edits. Every check folds its value into the digest. */
#ifndef ZANIREG_FIXTURE_H
#define ZANIREG_FIXTURE_H

#include "zanireg/zanireg.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

enum {
    SKELETONS = 3, BONES = 8, MORPHS = 4, MATERIALS = 4, CLIPS = 6,
    STORE = 4096, IMAGE = 1024,
    /* Image offsets of the fixture built by fill_single(). */
    SKEL = ZANIREG_HEADER_BYTES, MORPH = SKEL + 53, MATERIAL = MORPH + 61,
    CLIP = MATERIAL + 61, FREE = CLIP + 77, SINGLE_END = FREE, PAIR_END = FREE + 32,
    TRIPLE_END = FREE + 64,
    /* Image offset of the second morph-target set of populate(). */
    BROWS_RECORD = ZANIREG_HEADER_BYTES + (12 + 16 + 33) + (12 + 12 + 33) + 61,
    RIG, OTHER, JAW, BROWS, MOUTH, BODY, EYES, WALK, IDLE, RECORDS
};
#define P ZANIREG_PARENT_NONE

static _Alignas(16) uint8_t store_a[STORE], store_b[STORE], store_c[STORE];
static _Alignas(16) uint8_t image[IMAGE], spare[IMAGE];
static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t value) { digest = (digest ^ value) * UINT64_C(1099511628211); }

static void mix_bytes(const void *data, size_t len)
{
    const uint8_t *bytes = data;
    for (size_t i = 0; i < len; ++i)
        mix(bytes[i]);
}

/* ---- checks: one condition each ---- */

static void eq(uint64_t actual, uint64_t expected)
{
    mix(actual);
    assert(actual == expected);
}

static void is(bool condition) { assert(condition); }

static void yes(bool value) { assert(value); }

static void refuses(bool condition) { assert(!condition); }

static void ok(int status)
{
    mix((uint64_t)(unsigned)status);
    assert(status == ZANIREG_OK);
}

static void fails(int status, int expected)
{
    mix((uint64_t)(unsigned)status);
    assert(status == expected);
}

static void same_bytes(const void *actual, const void *expected, size_t len)
{
    assert(memcmp(actual, expected, len) == 0);
}

static bool same_hash(const struct zanireg_hash *a, const struct zanireg_hash *b)
{
    return a->kind == b->kind && memcmp(a->bytes, b->bytes, ZANIREG_HASH_BYTES) == 0;
}

/* ---- builders ---- */

static struct zanireg_limits limits(uint32_t skeletons, uint32_t bones, uint32_t morphs,
                                    uint32_t materials, uint32_t clips)
{
    struct zanireg_limits l = { skeletons, bones, morphs, materials, clips };
    return l;
}

static struct zanireg_limits rich_limits(void)
{
    return limits(SKELETONS, BONES, MORPHS, MATERIALS, CLIPS);
}

static struct zanireg_limits single_limits(uint32_t slots)
{
    return limits(slots, 2, slots, slots, slots);
}

static struct zanireg_hash sha(const char *text)
{
    struct zanireg_hash hash;
    assert(zanireg_hash_of(&hash, ZANIREG_HASH_SHA3_256, text, strlen(text)));
    return hash;
}

static struct zanireg_hash fnv(const char *text)
{
    struct zanireg_hash hash;
    assert(zanireg_hash_of(&hash, ZANIREG_HASH_FNV1A64, text, strlen(text)));
    return hash;
}

static zanireg_handle regen(zanireg_handle handle, uint32_t generation)
{
    return (handle & UINT32_MAX) | (uint64_t)generation << 32;
}

static void unhex(const char *hex, uint8_t out[ZANIREG_HASH_BYTES])
{
    for (unsigned i = 0; i < ZANIREG_HASH_BYTES; ++i)
        assert(sscanf(hex + 2 * i, "%2hhx", &out[i]) == 1);
}

static void open_registry(struct zanireg *reg, uint8_t *store, struct zanireg_limits l)
{
    assert(zanireg_bytes_needed(&l) <= STORE);
    assert(zanireg_init(reg, store, STORE, &l) == ZANIREG_OK);
}

static int try_skeleton(struct zanireg *reg, const uint32_t *parents, uint32_t bones,
                        struct zanireg_hash pose, zanireg_handle *out)
{
    struct zanireg_skeleton desc = { .bones = bones, .bind_pose = pose };
    return zanireg_skeleton_add(reg, &desc, parents, out);
}

/* Two skeletons, three morph-target sets, two material-binding slots (one
 * unbound) and two clips in a registry with rich_limits(). */
static void populate(struct zanireg *reg, zanireg_handle h[RECORDS])
{
    static const uint32_t chain[] = { P, 0, 1, 2 }, scrambled[] = { 2, P, 1 };
    struct zanireg_skeleton s = { .bind_pose = sha("bind-rig") };
    struct zanireg_morph m = { .name = 0x6a6177, .targets = 3, .content = sha("morph-jaw") };
    struct zanireg_material p = { .name = 0x626f6479, .layer = 0, .content = sha("material-body") };
    struct zanireg_clip c = { .frames = 24, .fps_milli = 30000, .flags = ZANIREG_CLIP_ROOT_MOTION,
                              .content = sha("clip-walk") };
    assert(try_skeleton(reg, chain, 4, s.bind_pose, &h[RIG]) == ZANIREG_OK);
    assert(try_skeleton(reg, scrambled, 3, fnv("bind-other"), &h[OTHER]) == ZANIREG_OK);
    m.skeleton = h[RIG];
    assert(zanireg_morph_add(reg, &m, &h[JAW]) == ZANIREG_OK);
    m.skeleton = h[OTHER], m.name = 0x62726f7773, m.targets = 1;
    assert(zanireg_morph_add(reg, &m, &h[BROWS]) == ZANIREG_OK);
    m.skeleton = h[RIG], m.name = 0x6d6f757468, m.targets = 2;
    assert(zanireg_morph_add(reg, &m, &h[MOUTH]) == ZANIREG_OK);
    p.skeleton = h[RIG];
    assert(zanireg_material_add(reg, &p, &h[BODY]) == ZANIREG_OK);
    p.name = 0x65796573, p.layer = 2;
    memset(&p.content, 0, sizeof p.content); /* the none hash leaves the slot unbound */
    assert(zanireg_material_add(reg, &p, &h[EYES]) == ZANIREG_OK);
    c.skeleton = h[RIG], c.morph_count = 2, c.material_count = 2;
    c.morph[0] = h[MOUTH], c.morph[1] = h[JAW], c.material[0] = h[EYES], c.material[1] = h[BODY];
    assert(zanireg_clip_add(reg, &c, &h[WALK]) == ZANIREG_OK);
    c.skeleton = h[OTHER], c.morph_count = 0, c.material_count = 0, c.flags = 0;
    c.frames = 1, c.fps_milli = 60000, c.content = fnv("clip-idle");
    assert(zanireg_clip_add(reg, &c, &h[IDLE]) == ZANIREG_OK);
}

/* One record of every kind in a registry with single_limits(); the clip
 * links the morph-target set and the material-binding slot. */
static void fill_single(struct zanireg *reg, zanireg_handle h[4])
{
    static const uint32_t pair[] = { P, 0 };
    struct zanireg_skeleton s = { .bones = 2, .bind_pose = sha("pose-single") };
    struct zanireg_morph m = { .name = 0x1111, .targets = 2, .content = sha("morph-single") };
    struct zanireg_material p = { .name = 0x2222, .layer = 3, .content = fnv("material-single") };
    struct zanireg_clip c = { .frames = 12, .fps_milli = 24000, .flags = ZANIREG_CLIP_ROOT_MOTION,
                              .content = fnv("clip-single"), .morph_count = 1, .material_count = 1 };
    assert(zanireg_skeleton_add(reg, &s, pair, &h[0]) == ZANIREG_OK);
    m.skeleton = p.skeleton = c.skeleton = h[0];
    assert(zanireg_morph_add(reg, &m, &h[1]) == ZANIREG_OK);
    assert(zanireg_material_add(reg, &p, &h[2]) == ZANIREG_OK);
    c.morph[0] = h[1], c.material[0] = h[2];
    assert(zanireg_clip_add(reg, &c, &h[3]) == ZANIREG_OK);
}

/* ---- image edits ---- */

struct edit {
    size_t at;
    uint32_t value;
    uint8_t bytes; /* 1, 2 or 4 */
};

static void putn(uint8_t *buf, struct edit e)
{
    for (unsigned i = 0; i < e.bytes; ++i)
        buf[e.at + i] = (uint8_t)(e.value >> (8 * i));
}

/* SHA3-256 over the image without its checksum field, stored back at byte 72. */
static void reseal(uint8_t *buf, size_t len)
{
    static _Alignas(16) uint8_t span[IMAGE];
    uint8_t sum[ZANIREG_CHECKSUM_BYTES];
    assert(len <= IMAGE);
    memcpy(span, buf, 72);
    memcpy(span + 72, buf + ZANIREG_HEADER_BYTES, len - ZANIREG_HEADER_BYTES);
    assert(zanireg_sha3_256(span, len - ZANIREG_CHECKSUM_BYTES, sum));
    memcpy(buf + 72, sum, ZANIREG_CHECKSUM_BYTES);
}

static void all_empty(const struct zanireg *reg)
{
    for (enum zanireg_kind kind = ZANIREG_KIND_SKELETON; kind <= ZANIREG_KIND_CLIP; ++kind) {
        assert(zanireg_count(reg, kind) == 0);
        assert(zanireg_first(reg, kind) == ZANIREG_HANDLE_NONE);
    }
}

#endif
