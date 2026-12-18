/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Canonical image cases: round trip, digest, malformed input, slot
 * retirement. Included by test_zanireg.c after zanireg_fixture.h. */
#ifndef ZANIREG_IMAGE_CASES_H
#define ZANIREG_IMAGE_CASES_H

/* ---- comparing two registries record by record ---- */

static void same_skeleton(const struct zanireg *a, zanireg_handle x, const struct zanireg *b,
                          zanireg_handle y)
{
    struct zanireg_skeleton s, t;
    uint32_t pa[BONES], pb[BONES], da[BONES], db[BONES];
    ok(zanireg_skeleton_get(a, x, &s));
    ok(zanireg_skeleton_get(b, y, &t));
    eq(s.bones, t.bones);
    eq(s.depth, t.depth);
    is(same_hash(&s.bind_pose, &t.bind_pose));
    ok(zanireg_skeleton_bones(a, x, pa, da, BONES));
    ok(zanireg_skeleton_bones(b, y, pb, db, BONES));
    same_bytes(pa, pb, s.bones * sizeof pa[0]);
    same_bytes(da, db, s.bones * sizeof da[0]);
    mix_bytes(pa, s.bones * sizeof pa[0]);
    mix_bytes(da, s.bones * sizeof da[0]);
    mix(s.depth);
}

static void same_morph(const struct zanireg *a, zanireg_handle x, const struct zanireg *b,
                       zanireg_handle y)
{
    struct zanireg_morph m, n;
    ok(zanireg_morph_get(a, x, &m));
    ok(zanireg_morph_get(b, y, &n));
    eq(m.skeleton, n.skeleton);
    eq(m.name, n.name);
    eq(m.targets, n.targets);
    is(same_hash(&m.content, &n.content));
    mix(m.name);
    mix(m.targets);
}

static void same_material(const struct zanireg *a, zanireg_handle x, const struct zanireg *b,
                          zanireg_handle y)
{
    struct zanireg_material p, q;
    ok(zanireg_material_get(a, x, &p));
    ok(zanireg_material_get(b, y, &q));
    eq(p.skeleton, q.skeleton);
    eq(p.name, q.name);
    eq(p.layer, q.layer);
    is(same_hash(&p.content, &q.content));
    mix(p.name);
    mix(p.layer);
    mix(p.content.kind);
}

static void same_clip(const struct zanireg *a, zanireg_handle x, const struct zanireg *b,
                      zanireg_handle y)
{
    struct zanireg_clip c, d;
    ok(zanireg_clip_get(a, x, &c));
    ok(zanireg_clip_get(b, y, &d));
    eq(c.skeleton, d.skeleton);
    eq(c.frames, d.frames);
    eq(c.fps_milli, d.fps_milli);
    eq(c.flags, d.flags);
    is(same_hash(&c.content, &d.content));
    same_bytes(c.morph, d.morph, sizeof c.morph);
    same_bytes(c.material, d.material, sizeof c.material);
    mix(c.frames);
    mix(c.fps_milli);
    mix(c.flags);
    mix_bytes(c.morph, sizeof c.morph);
}

static void expect_same(const struct zanireg *a, const struct zanireg *b)
{
    for (enum zanireg_kind kind = ZANIREG_KIND_SKELETON; kind <= ZANIREG_KIND_CLIP; ++kind) {
        zanireg_handle x = zanireg_first(a, kind), y = zanireg_first(b, kind);
        eq(zanireg_count(a, kind), zanireg_count(b, kind));
        for (; x != ZANIREG_HANDLE_NONE; x = zanireg_next(a, x), y = zanireg_next(b, y)) {
            eq(x, y);
            switch (kind) {
            case ZANIREG_KIND_SKELETON: same_skeleton(a, x, b, y); break;
            case ZANIREG_KIND_MORPH: same_morph(a, x, b, y); break;
            case ZANIREG_KIND_MATERIAL: same_material(a, x, b, y); break;
            default: same_clip(a, x, b, y);
            }
        }
        eq(y, ZANIREG_HANDLE_NONE);
    }
}

static void test_image(void)
{
    struct zanireg a, b, c;
    struct zanireg_image info;
    struct zanireg_clip extra = { .frames = 1, .fps_milli = 1000, .content = fnv("clip-extra") };
    zanireg_handle h[RECORDS], p = 0, q = 0, ha = 0, hb = 0;
    uint8_t sum[ZANIREG_CHECKSUM_BYTES];
    size_t len = 0, need = 0, n = 0;
    open_registry(&a, store_a, rich_limits());
    open_registry(&b, store_b, rich_limits());
    populate(&a, h);
    populate(&b, h);
    /* churn the free lists so they no longer run in slot order: the clip
     * list ends up 1 -> 3 -> 2 -> 4 */
    for (unsigned i = 0; i < 2; ++i) {
        struct zanireg *r = i ? &b : &a;
        extra.skeleton = h[OTHER];
        ok(zanireg_clip_add(r, &extra, &p));
        ok(zanireg_clip_add(r, &extra, &q));
        ok(zanireg_remove(r, p));
        ok(zanireg_remove(r, q));
        ok(zanireg_remove(r, h[IDLE]));
        ok(zanireg_remove(r, h[BROWS]));
    }
    len = zanireg_encoded_bytes(&a);
    is(len > ZANIREG_HEADER_BYTES);
    eq(zanireg_encoded_bytes(&b), len);
    fails(zanireg_encode(&a, image, len - 1, &need), ZANIREG_ERR_NOSPACE);
    eq(need, len);
    fails(zanireg_encode(&a, NULL, len, &n), ZANIREG_ERR_ARG);
    fails(zanireg_encode(&a, image, len, NULL), ZANIREG_ERR_ARG);
    fails(zanireg_encode(&a, store_a, len, &n), ZANIREG_ERR_ARG); /* output inside the registry */
    fails(zanireg_encode(NULL, image, len, &n), ZANIREG_ERR_ARG);
    ok(zanireg_encode(&a, image, sizeof image, &len));
    eq(len, zanireg_encoded_bytes(&a));
    ok(zanireg_encode(&b, spare, sizeof spare, &n)); /* one state, one image */
    same_bytes(spare, image, len);
    same_bytes(image, "ZANIREG\n", 8);
    fails(zanireg_encode(&a, spare, len, (size_t *)(void *)(spare + 8)), ZANIREG_ERR_ARG);
    ok(zanireg_peek(image, len, &info));
    eq(info.version, ZANIREG_FORMAT_VERSION);
    eq(info.header_bytes, ZANIREG_HEADER_BYTES);
    eq(info.bones, BONES);
    eq(info.cap[0], SKELETONS);
    eq(info.live[0], 2);
    eq(info.free[0], 1);
    eq(info.payload_bytes, len - ZANIREG_HEADER_BYTES);
    same_bytes(info.checksum, image + 72, 32);
    fails(zanireg_peek(NULL, len, &info), ZANIREG_ERR_ARG);
    ok(zanireg_peek(image, len, NULL));
    /* the digest is the stored checksum: SHA3-256 of the image without it */
    ok(zanireg_digest(&a, sum));
    same_bytes(sum, image + 72, 32);
    memcpy(spare, image, 72);
    memcpy(spare + 72, image + ZANIREG_HEADER_BYTES, len - ZANIREG_HEADER_BYTES);
    yes(zanireg_sha3_256(spare, len - ZANIREG_CHECKSUM_BYTES, sum));
    same_bytes(sum, image + 72, 32);
    fails(zanireg_digest(&a, NULL), ZANIREG_ERR_ARG);
    fails(zanireg_digest(&a, store_a), ZANIREG_ERR_ARG);
    fails(zanireg_digest(NULL, sum), ZANIREG_ERR_ARG);
    /* restore into an empty registry and over live records */
    open_registry(&c, store_c, rich_limits());
    ok(zanireg_decode(&c, image, len));
    expect_same(&a, &c);
    eq(zanireg_encoded_bytes(&c), len);
    ok(zanireg_encode(&c, spare, sizeof spare, &n));
    same_bytes(spare, image, len); /* re-encoding reproduces the bytes */
    ok(zanireg_decode(&b, image, len));
    expect_same(&a, &b);
    /* the free-list order survives: both registries hand out the same slots
     * in the same order, and the second one is not the lowest free slot */
    ok(zanireg_clip_add(&a, &extra, &ha));
    ok(zanireg_clip_add(&b, &extra, &hb));
    eq(ha, hb);
    eq(zanireg_handle_index(ha), 1);
    ok(zanireg_clip_add(&a, &extra, &ha));
    ok(zanireg_clip_add(&b, &extra, &hb));
    eq(ha, hb);
    eq(zanireg_handle_index(ha), 3);
    expect_same(&a, &b);
    /* a different state has a different digest */
    ok(zanireg_digest(&a, sum));
    ok(zanireg_digest(&c, spare));
    is(memcmp(sum, spare, 32) != 0);
    fails(zanireg_decode(&c, NULL, len), ZANIREG_ERR_ARG);
    fails(zanireg_decode(NULL, image, len), ZANIREG_ERR_ARG);
    fails(zanireg_decode(&c, store_c, 16), ZANIREG_ERR_ARG); /* image inside the registry */
    open_registry(&c, store_c, limits(SKELETONS + 1, BONES, MORPHS, MATERIALS, CLIPS));
    fails(zanireg_decode(&c, image, len), ZANIREG_ERR_CAPACITY);
    all_empty(&c);
    mix_bytes(sum, 32);
    mix(ha);
}

/* ---- malformed images ---- */

static struct zanireg *loaded; /* destination of the cases below */

/* Check the digest, every record and the complete backing store on failure. */
static void reject_untouched(const uint8_t *buf, size_t len, int status)
{
    static uint8_t before[STORE], object[sizeof *loaded];
    uint8_t sum[32], after[32];
    memcpy(object, loaded, sizeof object);
    memcpy(before, loaded->storage, loaded->storage_bytes);
    ok(zanireg_digest(loaded, sum));
    fails(zanireg_decode(loaded, buf, len), status);
    same_bytes(object, loaded, sizeof object);
    same_bytes(before, loaded->storage, loaded->storage_bytes);
    ok(zanireg_digest(loaded, after));
    same_bytes(sum, after, sizeof sum);
}

/* Copies the valid image into spare, applies the edits and reseals it, so
 * the content is wrong but the checksum is right. */
static const uint8_t *edited(const struct edit *edits, size_t count, size_t len)
{
    memcpy(spare, image, len);
    for (size_t i = 0; i < count; ++i)
        putn(spare, edits[i]);
    reseal(spare, len);
    return spare;
}

#define U32_AT(at, value) ((struct edit){ (at), (value), 4 })
#define U8_AT(at, value) ((struct edit){ (at), (value), 1 })

static void test_malformed_header(void)
{
    struct zanireg reg;
    struct zanireg_image info;
    zanireg_handle h[4];
    size_t len = 0;
    open_registry(&reg, store_a, single_limits(2));
    fill_single(&reg, h);
    len = zanireg_encoded_bytes(&reg);
    eq(len, PAIR_END); /* header, 53 + 61 + 61 + 77 record bytes, four free entries */
    ok(zanireg_encode(&reg, image, sizeof image, &len));
    open_registry(&reg, store_b, single_limits(2));
    fill_single(&reg, h); /* the destination already holds records */
    loaded = &reg;
    /* length: shorter than a header, header only, truncated, one byte too many */
    reject_untouched(image, 0, ZANIREG_ERR_FORMAT);
    reject_untouched(image, 8, ZANIREG_ERR_FORMAT);
    reject_untouched(image, 103, ZANIREG_ERR_FORMAT);
    reject_untouched(image, ZANIREG_HEADER_BYTES, ZANIREG_ERR_FORMAT);
    reject_untouched(image, PAIR_END - 1, ZANIREG_ERR_FORMAT);
    memcpy(spare, image, PAIR_END);
    spare[PAIR_END] = 0;
    reject_untouched(spare, PAIR_END + 1, ZANIREG_ERR_FORMAT);
    fails(zanireg_decode(&reg, NULL, PAIR_END), ZANIREG_ERR_ARG);
    /* damage to the magic, a count, a record byte or the checksum itself */
    memcpy(spare, image, PAIR_END);
    spare[0] ^= 1;
    reject_untouched(spare, PAIR_END, ZANIREG_ERR_FORMAT);
    memcpy(spare, image, PAIR_END);
    spare[40] ^= 0x80;
    reject_untouched(spare, PAIR_END, ZANIREG_ERR_CHECKSUM);
    memcpy(spare, image, PAIR_END);
    spare[CLIP + 30] ^= 0x80;
    reject_untouched(spare, PAIR_END, ZANIREG_ERR_CHECKSUM);
    fails(zanireg_peek(spare, PAIR_END, &info), ZANIREG_ERR_CHECKSUM);
    memcpy(spare, image, PAIR_END);
    spare[80] ^= 0x80;
    reject_untouched(spare, PAIR_END, ZANIREG_ERR_CHECKSUM);
    /* resealed: the bytes are intact, the header is not */
    reject_untouched(edited(&(struct edit){ 8, 2, 2 }, 1, PAIR_END), PAIR_END, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&(struct edit){ 10, 103, 2 }, 1, PAIR_END), PAIR_END, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(16, 3), 1, PAIR_END), PAIR_END, ZANIREG_ERR_CAPACITY);
    reject_untouched(edited(&U32_AT(12, 3), 1, PAIR_END), PAIR_END, ZANIREG_ERR_CAPACITY);
    reject_untouched(edited(&U32_AT(32, 3), 1, PAIR_END), PAIR_END, ZANIREG_ERR_CAPACITY);
    reject_untouched(edited(&U32_AT(48, 2), 1, PAIR_END), PAIR_END, ZANIREG_ERR_CAPACITY);
    eq(zanireg_count(&reg, ZANIREG_KIND_CLIP), 1);
}

static void test_malformed_records(void)
{
    static const struct edit link_none[] = { { CLIP + 61, 0, 4 }, { CLIP + 65, 0, 4 } };
    static const struct edit link_skeleton[] = { { CLIP + 61, 0x10000000, 4 }, { CLIP + 65, 1, 4 } };
    static const struct edit two_skeletons[] = { { 32, 2, 4 }, { 48, 0, 4 } };
    struct zanireg reg;
    zanireg_handle h[RECORDS];
    size_t len;
    open_registry(&reg, store_a, single_limits(2));
    fill_single(&reg, h);
    len = zanireg_encoded_bytes(&reg);
    ok(zanireg_encode(&reg, image, sizeof image, &len));
    open_registry(&reg, store_b, single_limits(2));
    loaded = &reg;
    /* skeleton: slot, generation, bone count, parents, bind pose */
    reject_untouched(edited(&U32_AT(SKEL, 9), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(SKEL + 4, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(SKEL + 8, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(SKEL + 8, 9), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(SKEL + 12, 5), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(SKEL + 12, 1), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(SKEL + 16, 1), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U8_AT(SKEL + 20, 5), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U8_AT(SKEL + 20, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    /* morph-target set and material-binding slot: skeleton link and digests */
    reject_untouched(edited(&U32_AT(MORPH + 8, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(MORPH + 12, 2), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(MORPH + 8, 0x20000000), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(MORPH + 24, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U8_AT(MORPH + 28, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U8_AT(MATERIAL + 28, 3), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U8_AT(MATERIAL + 49, 0xff), 1, len), len, ZANIREG_ERR_FORMAT);
    /* clip: skeleton link, timing, flags, link counts, reserved byte, digest */
    reject_untouched(edited(&U32_AT(CLIP + 8, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(CLIP + 16, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(CLIP + 20, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U8_AT(CLIP + 24, 2), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U8_AT(CLIP + 25, 5), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U8_AT(CLIP + 26, 5), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U8_AT(CLIP + 27, 1), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U8_AT(CLIP + 28, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    /* clip links: none, stale, wrong kind, wrong table */
    reject_untouched(edited(link_none, 2, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(CLIP + 65, 2), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(link_skeleton, 2, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(CLIP + 61, 0x30000000), 1, len), len, ZANIREG_ERR_FORMAT);
    /* counts: the records named must exist and account for every byte */
    reject_untouched(edited(two_skeletons, 2, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(40, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(44, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    /* free entries with two free slots per table, listed 1 -> 2 */
    open_registry(&reg, store_c, single_limits(3));
    fill_single(&reg, h);
    len = zanireg_encoded_bytes(&reg);
    eq(len, TRIPLE_END);
    ok(zanireg_encode(&reg, image, sizeof image, &len));
    open_registry(&reg, store_b, single_limits(3));
    reject_untouched(edited(&U32_AT(FREE, 3), 1, len), len, ZANIREG_ERR_FORMAT); /* beyond capacity */
    reject_untouched(edited(&U32_AT(FREE, 0), 1, len), len, ZANIREG_ERR_FORMAT); /* a live slot */
    reject_untouched(edited(&U32_AT(FREE + 8, 1), 1, len), len, ZANIREG_ERR_FORMAT); /* listed twice */
    reject_untouched(edited(&U32_AT(FREE + 4, UINT32_MAX), 1, len), len, ZANIREG_ERR_FORMAT); /* retired */
    reject_untouched(edited(&U32_AT(FREE + 16, 0), 1, len), len, ZANIREG_ERR_FORMAT); /* morph names a live slot */
    reject_untouched(edited(&U32_AT(48, 1), 1, len), len, ZANIREG_ERR_FORMAT); /* an entry left over */
    reject_untouched(edited(&U32_AT(48, 3), 1, len), len, ZANIREG_ERR_CAPACITY); /* more free than free slots */
    /* records of one table arrive in ascending slot order */
    open_registry(&reg, store_c, rich_limits());
    populate(&reg, h);
    len = zanireg_encoded_bytes(&reg);
    ok(zanireg_encode(&reg, image, sizeof image, &len));
    open_registry(&reg, store_b, rich_limits());
    reject_untouched(edited(&U32_AT(BROWS_RECORD, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(BROWS_RECORD, 3), 1, len), len, ZANIREG_ERR_FORMAT);
    reject_untouched(edited(&U32_AT(BROWS_RECORD + 4, 0), 1, len), len, ZANIREG_ERR_FORMAT);
}

/* ---- slot retirement ---- */

static void test_retire(void)
{
    static const uint32_t pair[] = { P, 0 };
    struct zanireg reg;
    struct zanireg_skeleton s = { .bones = 2, .bind_pose = sha("pose-single") };
    zanireg_handle h[4], again = 0;
    size_t len = 0;
    open_registry(&reg, store_a, single_limits(1));
    fill_single(&reg, h);
    len = zanireg_encoded_bytes(&reg);
    eq(len, SINGLE_END); /* no free entries: every slot is live */
    ok(zanireg_encode(&reg, image, sizeof image, &len));
    /* two records live in their last generation; every handle naming them
     * carries that generation too */
    static const struct edit last[] = {
        { SKEL + 4, UINT32_MAX, 4 }, { MORPH + 4, UINT32_MAX, 4 },
        { MORPH + 12, UINT32_MAX, 4 }, { MATERIAL + 12, UINT32_MAX, 4 },
        { CLIP + 12, UINT32_MAX, 4 }, { CLIP + 65, UINT32_MAX, 4 },
    };
    for (unsigned i = 0; i < sizeof last / sizeof last[0]; ++i)
        putn(image, last[i]);
    reseal(image, len);
    open_registry(&reg, store_b, single_limits(1));
    ok(zanireg_decode(&reg, image, len));
    is(zanireg_valid(&reg, regen(h[0], UINT32_MAX)));
    is(zanireg_valid(&reg, regen(h[1], UINT32_MAX)));
    fails(zanireg_remove(&reg, h[0]), ZANIREG_ERR_HANDLE); /* generation 1 is long gone */
    ok(zanireg_remove(&reg, h[3]));
    ok(zanireg_remove(&reg, regen(h[1], UINT32_MAX)));
    ok(zanireg_remove(&reg, h[2]));
    ok(zanireg_remove(&reg, regen(h[0], UINT32_MAX)));
    all_empty(&reg);
    fails(zanireg_skeleton_add(&reg, &s, pair, &again), ZANIREG_ERR_FULL);
    ok(zanireg_clear(&reg));
    fails(zanireg_skeleton_add(&reg, &s, pair, &again), ZANIREG_ERR_FULL);
    ok(zanireg_encode(&reg, image, sizeof image, &len));
    eq(len, ZANIREG_HEADER_BYTES + 2 * 8 + 2 * 4);
    open_registry(&reg, store_c, single_limits(1));
    ok(zanireg_decode(&reg, image, len));
    fails(zanireg_skeleton_add(&reg, &s, pair, &again), ZANIREG_ERR_FULL);
}

#endif
