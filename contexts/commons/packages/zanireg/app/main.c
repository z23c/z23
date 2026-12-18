/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zanireg/zanireg.h"
#include <stdio.h>
#include <string.h>

enum { RIG, JAW, BROWS, MOUTH, BODY, EYES, WALK, RECORDS };

static _Alignas(16) uint8_t registry_store[4096], restored_store[4096];
static _Alignas(16) uint8_t image[1024], again[1024];

/* Names the failure and turns a status into an exit code. */
static int report(const char *what, int status)
{
    if (status != ZANIREG_OK)
        fprintf(stderr, "zanireg: %s: %s\n", what, zanireg_strerror(status));
    return status != ZANIREG_OK;
}

static const char *kind_name(zanireg_handle handle)
{
    static const char *const names[5] = {
        "none", "skeleton", "morph-target set", "material slot", "clip"
    };
    unsigned kind = (unsigned)zanireg_handle_kind(handle);
    return kind < 5 ? names[kind] : names[0];
}

/* Digests the text of a resource into a content hash. */
static int digest_of(const char *what, struct zanireg_hash *out, enum zanireg_hash_kind kind,
                     const char *text)
{
    if (zanireg_hash_of(out, kind, text, strlen(text)))
        return 0;
    return report(what, ZANIREG_ERR_ARG);
}

static int add_rig(struct zanireg *reg, zanireg_handle h[RECORDS])
{
    static const uint32_t parents[] = { ZANIREG_PARENT_NONE, 0, 1, 2, 0, 4 };
    struct zanireg_limits limits = { 2, 8, 4, 4, 4 };
    struct zanireg_skeleton rig = { .bones = 6 };
    if (report("init", zanireg_init(reg, registry_store, sizeof registry_store, &limits)))
        return 1;
    if (digest_of("bind pose", &rig.bind_pose, ZANIREG_HASH_SHA3_256, "rig-bind-pose"))
        return 1;
    return report("skeleton", zanireg_skeleton_add(reg, &rig, parents, &h[RIG]));
}

static int add_morph_sets(struct zanireg *reg, zanireg_handle h[RECORDS])
{
    static const char *const names[] = { "jaw", "brows", "mouth" };
    static const uint32_t targets[] = { 3, 2, 4 };
    struct zanireg_morph set;
    for (unsigned i = 0; i < 3; ++i) {
        memset(&set, 0, sizeof set);
        set.skeleton = h[RIG];
        set.name = zanireg_fnv1a64(names[i], strlen(names[i]));
        set.targets = targets[i];
        if (digest_of("morph content", &set.content, ZANIREG_HASH_FNV1A64, names[i]))
            return 1;
        if (report("morph-target set", zanireg_morph_add(reg, &set, &h[JAW + i])))
            return 1;
    }
    return 0;
}

static int add_material_slots(struct zanireg *reg, zanireg_handle h[RECORDS])
{
    static const char *const names[] = { "body", "eyes" };
    struct zanireg_material slot;
    for (unsigned i = 0; i < 2; ++i) {
        memset(&slot, 0, sizeof slot);
        slot.skeleton = h[RIG];
        slot.name = zanireg_fnv1a64(names[i], strlen(names[i]));
        slot.layer = i;
        if (digest_of("material", &slot.content, ZANIREG_HASH_SHA3_256, names[i]))
            return 1;
        if (report("material slot", zanireg_material_add(reg, &slot, &h[BODY + i])))
            return 1;
    }
    return 0;
}

static int add_clip(struct zanireg *reg, zanireg_handle h[RECORDS])
{
    struct zanireg_clip walk = { .skeleton = h[RIG], .frames = 24, .fps_milli = 30000,
                                 .flags = ZANIREG_CLIP_ROOT_MOTION };
    walk.morph_count = 2;
    walk.morph[0] = h[MOUTH];
    walk.morph[1] = h[JAW];
    walk.material_count = 2;
    walk.material[0] = h[EYES];
    walk.material[1] = h[BODY];
    if (digest_of("clip content", &walk.content, ZANIREG_HASH_SHA3_256, "walk"))
        return 1;
    return report("clip", zanireg_clip_add(reg, &walk, &h[WALK]));
}

static void show(const struct zanireg *reg, zanireg_handle h[RECORDS])
{
    zanireg_handle deps[ZANIREG_CLIP_MORPH_MAX + ZANIREG_CLIP_MATERIAL_MAX + 1];
    struct zanireg_clip clip;
    uint8_t digest[ZANIREG_CHECKSUM_BYTES];
    size_t count = 0, len = 0;
    unsigned live = 0;
    for (enum zanireg_kind kind = ZANIREG_KIND_SKELETON; kind <= ZANIREG_KIND_CLIP; ++kind)
        live += zanireg_count(reg, kind);
    printf("registry: %u records\n", live);
    printf("clip walk needs");
    if (zanireg_deps(reg, h[WALK], deps, sizeof deps / sizeof deps[0], &count) == ZANIREG_OK)
        for (size_t i = 0; i < count; ++i)
            printf(" %s", kind_name(deps[i]));
    printf("\n");
    if (zanireg_clip_get(reg, h[WALK], &clip) == ZANIREG_OK)
        printf("span: %llu us over %u frames\n",
               (unsigned long long)zanireg_clip_span_us(clip.frames, clip.fps_milli), clip.frames);
    if (zanireg_encode(reg, image, sizeof image, &len) != ZANIREG_OK
        || zanireg_sha3_256(image, len, digest) != true)
        return;
    printf("image: %zu bytes, sha3-256 ", len);
    for (unsigned i = 0; i < ZANIREG_CHECKSUM_BYTES; ++i)
        printf("%02x", digest[i]);
    printf("\n");
}

int main(void)
{
    struct zanireg reg, restored;
    zanireg_handle h[RECORDS] = { 0 };
    size_t len = 0, again_len = 0;
    if (add_rig(&reg, h) || add_morph_sets(&reg, h) || add_material_slots(&reg, h)
        || add_clip(&reg, h))
        return 1;
    show(&reg, h);
    if (zanireg_encode(&reg, image, sizeof image, &len) != ZANIREG_OK)
        return report("encode", ZANIREG_ERR_NOSPACE);
    if (report("restored init", zanireg_init(&restored, restored_store, sizeof restored_store,
                                             &reg.limits)))
        return 1;
    if (report("decode", zanireg_decode(&restored, image, len)))
        return 1;
    if (report("re-encode", zanireg_encode(&restored, again, sizeof again, &again_len)))
        return 1;
    printf("restored: %s image\n", again_len == len && memcmp(again, image, len) == 0
                                       ? "identical" : "different");
    return 0;
}
