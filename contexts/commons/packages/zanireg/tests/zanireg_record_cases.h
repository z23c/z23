/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Record validation cases: skeleton shape and the descriptor fields of
 * morph-target sets, material-binding slots and clips. Included by
 * test_zanireg.c after zanireg_fixture.h. */
#ifndef ZANIREG_RECORD_CASES_H
#define ZANIREG_RECORD_CASES_H

static void test_skeleton(void)
{
    static const uint32_t chain[] = { P, 0, 1, 2 }, scrambled[] = { 2, P, 1 };
    static const uint32_t self[] = { 0 }, pair[] = { 1, 0 }, ring[] = { 1, 2, 0 };
    static const uint32_t lasso[] = { 1, 2, 3, 4, 5, 6, 7, 0 }, deep[] = { P, 0, 1, 2, 3, 4, 6, 6 };
    static const uint32_t stray[] = { P, 0, 3 }, edge[] = { P, 2 }, huge[] = { P, UINT32_MAX - 1 };
    /* rejected shapes: counts and parent indices out of range, then cycles */
    static const struct { const uint32_t *parents; uint32_t bones; int status; } bad[] = {
        { chain, 0, ZANIREG_ERR_RANGE }, { chain, BONES + 1, ZANIREG_ERR_RANGE },
        { stray, 3, ZANIREG_ERR_RANGE }, { edge, 2, ZANIREG_ERR_RANGE },
        { huge, 2, ZANIREG_ERR_RANGE }, { self, 1, ZANIREG_ERR_CYCLE },
        { pair, 2, ZANIREG_ERR_CYCLE }, { ring, 3, ZANIREG_ERR_CYCLE },
        { lasso, 8, ZANIREG_ERR_CYCLE }, { deep, 8, ZANIREG_ERR_CYCLE },
    };
    struct zanireg reg, copy;
    struct zanireg_skeleton desc = { .bones = 1 };
    zanireg_handle rig = 0, other = 0, fresh = 0, out = 1;
    uint32_t parents[BONES], depths[BONES];
    struct zanireg_hash pose = sha("bind-rig"), none = { 0 }, unknown = { .kind = 7 };
    open_registry(&reg, store_a, rich_limits());
    eq(try_skeleton(&reg, chain, 4, pose, &rig), ZANIREG_OK);
    eq(zanireg_handle_kind(rig), ZANIREG_KIND_SKELETON);
    eq(zanireg_handle_index(rig), 0);
    eq(zanireg_handle_generation(rig), 1);
    yes(zanireg_valid(&reg, rig));
    desc.depth = 99;
    eq(zanireg_skeleton_get(&reg, rig, &desc), ZANIREG_OK);
    eq(desc.bones, 4);
    eq(desc.depth, 3);
    is(same_hash(&desc.bind_pose, &pose));
    eq(zanireg_skeleton_bones(&reg, rig, parents, depths, BONES), ZANIREG_OK);
    same_bytes(parents, chain, sizeof chain);
    eq(depths[0], 0);
    eq(depths[1], 1);
    eq(depths[2], 2);
    eq(depths[3], 3);
    eq(zanireg_skeleton_bones(&reg, rig, parents, NULL, 4), ZANIREG_OK);
    eq(zanireg_skeleton_bones(&reg, rig, NULL, depths, 4), ZANIREG_OK);
    eq(zanireg_skeleton_bones(&reg, rig, NULL, NULL, 4), ZANIREG_ERR_ARG);
    eq(zanireg_skeleton_bones(&reg, rig, parents, depths, 3), ZANIREG_ERR_NOSPACE);
    eq(zanireg_skeleton_bones(&reg, rig, parents, depths, SIZE_MAX), ZANIREG_ERR_ARG);
    eq(zanireg_skeleton_bones(&reg, ZANIREG_HANDLE_NONE, parents, depths, 4), ZANIREG_ERR_HANDLE);
    eq(zanireg_skeleton_bones(&reg, rig, (uint32_t *)(void *)store_a, NULL, 4), ZANIREG_ERR_ARG); /* aliases storage */
    eq(zanireg_skeleton_bones(&reg, rig, parents, parents, 4), ZANIREG_ERR_ARG); /* outputs overlap */
    /* bone order need not follow the hierarchy */
    eq(try_skeleton(&reg, scrambled, 3, fnv("bind-other"), &other), ZANIREG_OK);
    eq(zanireg_skeleton_get(&reg, other, &desc), ZANIREG_OK);
    eq(desc.bones, 3);
    eq(desc.depth, 2);
    eq(zanireg_skeleton_bones(&reg, other, parents, depths, BONES), ZANIREG_OK);
    eq(depths[0], 2);
    eq(depths[1], 0);
    eq(depths[2], 1);
    mix_bytes(depths, 3 * sizeof depths[0]);
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        eq(try_skeleton(&reg, bad[i].parents, bad[i].bones, pose, &out), bad[i].status);
        eq(out, 1); /* untouched on failure */
        eq(zanireg_count(&reg, ZANIREG_KIND_SKELETON), 2);
    }
    eq(try_skeleton(&reg, chain, 4, none, &out), ZANIREG_ERR_RANGE);
    eq(try_skeleton(&reg, chain, 4, unknown, &out), ZANIREG_ERR_RANGE);
    eq(try_skeleton(&reg, NULL, 1, pose, &out), ZANIREG_ERR_ARG);
    eq(try_skeleton(NULL, chain, 1, pose, &out), ZANIREG_ERR_ARG);
    eq(try_skeleton(&reg, chain, 1, pose, NULL), ZANIREG_ERR_ARG);
    desc = (struct zanireg_skeleton){ .bones = 1, .bind_pose = pose };
    eq(zanireg_skeleton_add(&reg, NULL, chain, &out), ZANIREG_ERR_ARG);
    eq(zanireg_skeleton_add(&reg, (struct zanireg_skeleton *)(void *)store_a, chain, &out), ZANIREG_ERR_ARG);
    eq(zanireg_skeleton_add(&reg, &desc, (const uint32_t *)(void *)store_a, &out), ZANIREG_ERR_ARG);
    eq(zanireg_skeleton_add(&reg, &desc, chain, (zanireg_handle *)(void *)store_a), ZANIREG_ERR_ARG);
    memset(&copy, 0, sizeof copy);
    eq(zanireg_skeleton_add(&copy, &desc, chain, &out), ZANIREG_ERR_STATE);
    eq(zanireg_skeleton_get(NULL, rig, &desc), ZANIREG_ERR_ARG);
    eq(zanireg_skeleton_get(&reg, rig, NULL), ZANIREG_ERR_ARG);
    eq(zanireg_skeleton_get(&reg, rig, (struct zanireg_skeleton *)(void *)store_a), ZANIREG_ERR_ARG);
    eq(zanireg_skeleton_get(&reg, ZANIREG_HANDLE_NONE, &desc), ZANIREG_ERR_HANDLE);
    /* a 64-bit digest with dirt in its unused bytes is stored in canonical form */
    pose = fnv("bind-dirty");
    pose.bytes[20] = 0xAA;
    eq(try_skeleton(&reg, chain, 4, pose, &fresh), ZANIREG_OK);
    eq(zanireg_handle_index(fresh), 2); /* the slot after the rejected attempts */
    eq(zanireg_handle_generation(fresh), 1);
    eq(zanireg_skeleton_get(&reg, fresh, &desc), ZANIREG_OK);
    eq(desc.bind_pose.bytes[20], 0);
    mix(rig);
    mix(other);
    mix(fresh);
}

static void test_records(void)
{
    static const uint32_t chain[] = { P, 0 };
    struct zanireg reg;
    struct zanireg_skeleton s = { .bones = 2, .bind_pose = sha("bind-small") };
    struct zanireg_morph m = { .name = 1, .targets = 1, .content = sha("morph-x") };
    struct zanireg_material p = { .name = 2, .layer = 1, .content = fnv("material-x") };
    struct zanireg_clip c = { .frames = 10, .fps_milli = 25000, .content = sha("clip-x") };
    struct zanireg_morph mgot;
    struct zanireg_material pgot;
    struct zanireg_clip cgot;
    struct zanireg_hash none = { 0 }, unknown = { .kind = 9 };
    zanireg_handle rig = 0, gone = 0, body = 0, walk = 0;
    open_registry(&reg, store_a, limits(1, 4, 3, 2, 2));
    eq(zanireg_skeleton_add(&reg, &s, chain, &rig), ZANIREG_OK);
    /* morph-target sets */
    m.skeleton = ZANIREG_HANDLE_NONE;
    eq(zanireg_morph_add(&reg, &m, &gone), ZANIREG_ERR_HANDLE);
    m.skeleton = rig;
    m.targets = 0;
    eq(zanireg_morph_add(&reg, &m, &gone), ZANIREG_ERR_RANGE);
    m.targets = 1;
    m.content = none;
    eq(zanireg_morph_add(&reg, &m, &gone), ZANIREG_ERR_RANGE);
    m.content = unknown;
    eq(zanireg_morph_add(&reg, &m, &gone), ZANIREG_ERR_RANGE);
    m.content = sha("morph-gone");
    eq(zanireg_morph_add(&reg, NULL, &gone), ZANIREG_ERR_ARG);
    eq(zanireg_morph_add(&reg, &m, NULL), ZANIREG_ERR_ARG);
    eq(zanireg_morph_add(NULL, &m, &gone), ZANIREG_ERR_ARG);
    eq(zanireg_morph_add(&reg, (struct zanireg_morph *)(void *)store_a, &gone), ZANIREG_ERR_ARG);
    eq(zanireg_morph_add(&reg, &m, (zanireg_handle *)(void *)store_a), ZANIREG_ERR_ARG);
    eq(zanireg_count(&reg, ZANIREG_KIND_MORPH), 0);
    eq(zanireg_morph_add(&reg, &m, &gone), ZANIREG_OK);
    eq(zanireg_remove(&reg, gone), ZANIREG_OK);
    /* material-binding slots: an unbound slot carries the none hash */
    p.skeleton = ZANIREG_HANDLE_NONE;
    eq(zanireg_material_add(&reg, &p, &body), ZANIREG_ERR_HANDLE);
    p.skeleton = rig;
    p.content = unknown;
    eq(zanireg_material_add(&reg, &p, &body), ZANIREG_ERR_RANGE);
    p.content = none;
    eq(zanireg_material_add(&reg, &p, &body), ZANIREG_OK);
    eq(zanireg_material_get(&reg, body, &pgot), ZANIREG_OK);
    eq(pgot.content.kind, ZANIREG_HASH_NONE);
    eq(pgot.layer, 1);
    eq(pgot.skeleton, rig);
    eq(zanireg_material_get(NULL, body, &pgot), ZANIREG_ERR_ARG);
    eq(zanireg_material_get(&reg, body, NULL), ZANIREG_ERR_ARG);
    /* clips */
    c.skeleton = ZANIREG_HANDLE_NONE;
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_HANDLE);
    c.skeleton = gone; /* a morph-target set is not a skeleton */
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_HANDLE);
    c.skeleton = rig;
    c.frames = 0;
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_RANGE);
    c.frames = 10;
    c.fps_milli = 0;
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_RANGE);
    c.fps_milli = 25000;
    c.flags = 2;
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_RANGE);
    c.flags = 0;
    c.content = none;
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_RANGE);
    c.content = sha("clip-x");
    c.morph_count = 1;
    c.morph[0] = gone; /* stale */
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_HANDLE);
    c.morph[0] = body; /* wrong kind */
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_HANDLE);
    c.morph[0] = ZANIREG_HANDLE_NONE;
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_HANDLE);
    c.morph_count = 0;
    c.material_count = 5;
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_RANGE);
    c.material_count = 0;
    c.morph_count = 5;
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_ERR_RANGE);
    c.morph_count = 0;
    eq(zanireg_count(&reg, ZANIREG_KIND_CLIP), 0);
    eq(zanireg_clip_add(NULL, &c, &walk), ZANIREG_ERR_ARG);
    eq(zanireg_clip_add(&reg, NULL, &walk), ZANIREG_ERR_ARG);
    eq(zanireg_clip_add(&reg, &c, (zanireg_handle *)(void *)store_a), ZANIREG_ERR_ARG);
    eq(zanireg_clip_add(&reg, &c, &walk), ZANIREG_OK);
    eq(zanireg_clip_get(&reg, walk, &cgot), ZANIREG_OK);
    eq(cgot.skeleton, rig);
    eq(cgot.frames, 10);
    eq(cgot.fps_milli, 25000);
    eq(cgot.flags, 0);
    eq(cgot.morph_count, 0);
    eq(cgot.material_count, 0);
    eq(cgot.morph[3], ZANIREG_HANDLE_NONE);
    eq(zanireg_clip_get(&reg, rig, &cgot), ZANIREG_ERR_HANDLE); /* wrong kind */
    eq(zanireg_morph_get(&reg, gone, &mgot), ZANIREG_ERR_HANDLE); /* stale */
    /* clip span in microseconds */
    eq(zanireg_clip_span_us(1, 30000), 0);
    eq(zanireg_clip_span_us(2, 1000), UINT64_C(1000000));
    eq(zanireg_clip_span_us(301, 30000), UINT64_C(10000000));
    eq(zanireg_clip_span_us(0, 1), 0);
    eq(zanireg_clip_span_us(5, 0), 0);
    /* one text per status */
    for (int status = -1; status <= ZANIREG_ERR_CAPACITY + 1; ++status)
        mix_bytes((const uint8_t *)zanireg_strerror(status), strlen(zanireg_strerror(status)));
    is(strcmp(zanireg_strerror(ZANIREG_OK), "ok") == 0);
    is(strcmp(zanireg_strerror(ZANIREG_ERR_CAPACITY + 1), "unknown status") == 0);
    mix(walk);
}

#endif
