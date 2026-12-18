/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zanireg_fixture.h"
#include "zanireg_record_cases.h"
#include "zanireg_image_cases.h"
#include "zanireg_fuzz_cases.h"
#include <inttypes.h>

static void test_canonical_decode(void)
{
    struct zanireg reg;
    zanireg_handle h[RECORDS];
    size_t len;
    open_registry(&reg, store_a, rich_limits());
    populate(&reg, h);
    ok(zanireg_encode(&reg, image, sizeof image, &len));
    loaded = &reg;
    reject_untouched(edited(&U32_AT(BROWS_RECORD + 24, 0), 1, len), len, ZANIREG_ERR_FORMAT);
    /* Two morph records and two materials precede the first clip. */
    for (size_t at = BROWS_RECORD + 5 * 61; at < BROWS_RECORD + 5 * 61 + 32; at += 16) {
        memcpy(spare, image, len);
        memcpy(spare + at, image + at + 8, 8);
        memcpy(spare + at + 8, image + at, 8);
        reseal(spare, len);
        reject_untouched(spare, len, ZANIREG_ERR_FORMAT);
    }
    len -= 8;
    struct edit omit[] = { U32_AT(60, CLIPS - 3), U32_AT(64, len - ZANIREG_HEADER_BYTES) };
    reject_untouched(edited(omit, 2, len), len, ZANIREG_ERR_FORMAT);
}

static void test_digests(void)
{
    /* SHA3-256 of the pattern byte i * 7 + 3 at lengths on both sides of the
     * 136-byte block and at exactly two blocks. */
    static const char *const sha3[] = {
        "743bd32e775ac7387a57d4d574c89ddef5ebcb08bb5cc6b88c55a27b5035cc45",
        "01d47e8d6dce6e3dcbf1baa6f845b6ace4ef74bd17da8176ecc49bc35dbe5d21",
        "064af3405aacb53d5d77ee858fec1e6e225480de3f14f06444e2b33d92d61879",
    };
    static const size_t lengths[] = { 136, 137, 300 };
    _Alignas(16) uint8_t pattern[300], out[ZANIREG_HASH_BYTES], want[ZANIREG_HASH_BYTES];
    struct zanireg_hash a, b;
    for (unsigned i = 0; i < 300; ++i)
        pattern[i] = (uint8_t)(i * 7 + 3);
    eq(zanireg_fnv1a64("", 0), UINT64_C(0xcbf29ce484222325));
    eq(zanireg_fnv1a64("a", 1), UINT64_C(0xaf63dc4c8601ec8c));
    eq(zanireg_fnv1a64("foobar", 6), UINT64_C(0x85944171f73967e8));
    eq(zanireg_fnv1a64(NULL, 3), 0);
    unhex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", want);
    yes(zanireg_sha3_256("", 0, out));
    same_bytes(out, want, sizeof out);
    unhex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", want);
    yes(zanireg_sha3_256("abc", 3, out));
    same_bytes(out, want, sizeof out);
    for (unsigned i = 0; i < 3; ++i) {
        yes(zanireg_sha3_256(pattern, lengths[i], out));
        unhex(sha3[i], want);
        same_bytes(out, want, sizeof out);
    }
    refuses(zanireg_sha3_256(NULL, 1, out));
    refuses(zanireg_sha3_256("abc", 3, NULL));
    refuses(zanireg_sha3_256(pattern, 300, pattern + 100)); /* output inside the input */
    /* digest constructors */
    zanireg_hash_fnv(&a, UINT64_C(0x0123456789abcdef));
    eq(a.kind, ZANIREG_HASH_FNV1A64);
    eq(a.bytes[0], 0x01);
    eq(a.bytes[7], 0xef);
    for (unsigned i = 8; i < ZANIREG_HASH_BYTES; ++i)
        eq(a.bytes[i], 0);
    yes(zanireg_hash_of(&b, ZANIREG_HASH_FNV1A64, "abc", 3));
    is(memcmp(&a, &b, sizeof a) != 0);
    refuses(zanireg_hash_of(&b, ZANIREG_HASH_NONE, "abc", 3));
    refuses(zanireg_hash_of(&b, ZANIREG_HASH_FNV1A64, NULL, 3));
    refuses(zanireg_hash_of(NULL, ZANIREG_HASH_SHA3_256, "a", 1));
    yes(zanireg_hash_of(&b, ZANIREG_HASH_SHA3_256, "abc", 3));
    unhex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", want);
    same_bytes(b.bytes, want, sizeof want);
    eq(b.kind, ZANIREG_HASH_SHA3_256);
    zanireg_hash_sha3(&a, want);
    same_bytes(&a, &b, sizeof a);
    yes(zanireg_hash_of((struct zanireg_hash *)(void *)pattern, ZANIREG_HASH_SHA3_256, pattern, 64)); /* the output may overlap the input */
    mix_bytes(&a, sizeof a);
}

static void test_storage(void)
{
    static _Alignas(16) uint8_t pool[STORE];
    struct zanireg_limits rich = rich_limits();
    struct zanireg reg;
    size_t need = zanireg_bytes_needed(&rich);
    is(need > 0);
    is(need <= STORE);
    eq(zanireg_bytes_needed(NULL), 0);
    eq(zanireg_bytes_needed(&(struct zanireg_limits){ 0, 0, 0, 0, 0 }), 0); /* bones start at 1 */
    eq(zanireg_bytes_needed(&(struct zanireg_limits){ 0, 1, 0, 0, 0 }), 0); /* no table has capacity */
    eq(zanireg_bytes_needed(&(struct zanireg_limits){ ZANIREG_CAP_MAX + 1, 1, 0, 0, 0 }), 0);
    eq(zanireg_bytes_needed(&(struct zanireg_limits){ 1, ZANIREG_BONES_MAX + 1, 0, 0, 0 }), 0);
    is(zanireg_bytes_needed(&(struct zanireg_limits){ 0, 1, 1, 0, 0 }) > 0); /* a morph-only registry */
    /* the largest layout multiplies out without wrapping */
    is(zanireg_bytes_needed(&(struct zanireg_limits){ ZANIREG_CAP_MAX, ZANIREG_BONES_MAX,
                                                      ZANIREG_CAP_MAX, ZANIREG_CAP_MAX,
                                                      ZANIREG_CAP_MAX }) > 0);
    eq(zanireg_init(NULL, pool, sizeof pool, &rich), ZANIREG_ERR_ARG);
    eq(zanireg_init(&reg, NULL, sizeof pool, &rich), ZANIREG_ERR_ARG);
    eq(zanireg_init(&reg, pool, need - 1, &rich), ZANIREG_ERR_ARG);
    eq(zanireg_init(&reg, pool + 1, sizeof pool - 1, &rich), ZANIREG_ERR_ARG); /* misaligned */
    eq(zanireg_init(&reg, pool, sizeof pool, NULL), ZANIREG_ERR_ARG);
    eq(zanireg_init(&reg, pool, sizeof pool, &(struct zanireg_limits){ 0, 0, 0, 0, 0 }), ZANIREG_ERR_ARG);
    eq(zanireg_init((struct zanireg *)(void *)pool, pool, sizeof pool, &rich), ZANIREG_ERR_ARG);
    /* an uninitialized object refuses every call */
    memset(&reg, 0, sizeof reg);
    eq(zanireg_clear(&reg), ZANIREG_ERR_STATE);
    eq(zanireg_clear(NULL), ZANIREG_ERR_ARG);
    eq(zanireg_count(&reg, ZANIREG_KIND_CLIP), 0);
    eq(zanireg_capacity(NULL, ZANIREG_KIND_CLIP), 0);
    eq(zanireg_bones_max(NULL), 0);
    eq(zanireg_encoded_bytes(&reg), 0);
    eq(zanireg_decode(&reg, image, 1), ZANIREG_ERR_STATE);
    eq(zanireg_init(&reg, pool, sizeof pool, &rich), ZANIREG_OK);
    eq(zanireg_init(&reg, pool, sizeof pool, &reg.limits), ZANIREG_OK); /* limits inside reg */
    eq(zanireg_bones_max(&reg), BONES);
    mix(need);
}

static void test_empty(void)
{
    struct zanireg reg, copy;
    struct zanireg_clip clip;
    zanireg_handle deps[4];
    size_t len = 0, count = 0;
    open_registry(&reg, store_a, rich_limits());
    for (enum zanireg_kind kind = ZANIREG_KIND_SKELETON; kind <= ZANIREG_KIND_CLIP; ++kind) {
        eq(zanireg_count(&reg, kind), 0);
        eq(zanireg_first(&reg, kind), ZANIREG_HANDLE_NONE);
        mix(zanireg_capacity(&reg, kind));
    }
    eq(zanireg_count(&reg, ZANIREG_KIND_NONE), 0);
    eq(zanireg_count(&reg, (enum zanireg_kind)9), 0);
    eq(zanireg_first(&reg, ZANIREG_KIND_NONE), ZANIREG_HANDLE_NONE);
    eq(zanireg_first(NULL, ZANIREG_KIND_CLIP), ZANIREG_HANDLE_NONE);
    eq(zanireg_next(&reg, ZANIREG_HANDLE_NONE), ZANIREG_HANDLE_NONE);
    eq(zanireg_next(NULL, 1), ZANIREG_HANDLE_NONE);
    refuses(zanireg_valid(&reg, ZANIREG_HANDLE_NONE));
    refuses(zanireg_valid(NULL, 1));
    eq(zanireg_clip_get(&reg, ZANIREG_HANDLE_NONE, &clip), ZANIREG_ERR_HANDLE);
    eq(zanireg_clip_get(&reg, ZANIREG_HANDLE_NONE, NULL), ZANIREG_ERR_ARG);
    eq(zanireg_deps(&reg, ZANIREG_HANDLE_NONE, deps, 4, &count), ZANIREG_ERR_HANDLE);
    eq(zanireg_encode(&reg, image, sizeof image, &len), ZANIREG_OK);
    eq(len, ZANIREG_HEADER_BYTES + (size_t)(SKELETONS + MORPHS + MATERIALS + CLIPS) * 8);
    open_registry(&copy, store_b, rich_limits());
    eq(zanireg_decode(&copy, image, len), ZANIREG_OK);
    eq(zanireg_encoded_bytes(&copy), len);
    mix(len);
}

static void test_dependencies(void)
{
    struct zanireg reg;
    struct zanireg_material p = { .name = 5, .layer = 9, .content = sha("material-cap") };
    struct zanireg_clip c = { .frames = 2, .fps_milli = 1000, .content = sha("clip-probe") };
    zanireg_handle h[RECORDS], deps[16], refs[16], cap = 0, probe = 0;
    size_t n = 0;
    open_registry(&reg, store_a, rich_limits());
    populate(&reg, h);
    p.skeleton = h[OTHER];
    eq(zanireg_material_add(&reg, &p, &cap), ZANIREG_OK);
    /* a clip links only records of its own skeleton, each at most once */
    c.skeleton = h[OTHER];
    c.morph_count = 1;
    c.morph[0] = h[BROWS];
    c.material_count = 1;
    c.material[0] = h[BODY];
    eq(zanireg_clip_add(&reg, &c, &probe), ZANIREG_ERR_RANGE); /* slot rests on another skeleton */
    c.material[0] = cap;
    c.morph[0] = h[JAW];
    eq(zanireg_clip_add(&reg, &c, &probe), ZANIREG_ERR_RANGE);
    c.morph[0] = h[BROWS];
    c.morph_count = 2;
    c.morph[1] = h[BROWS];
    eq(zanireg_clip_add(&reg, &c, &probe), ZANIREG_ERR_RANGE); /* linked twice */
    c.morph_count = 1;
    c.material_count = 2;
    c.material[1] = cap;
    eq(zanireg_clip_add(&reg, &c, &probe), ZANIREG_ERR_RANGE);
    eq(zanireg_count(&reg, ZANIREG_KIND_CLIP), 2);
    /* clip, then its skeleton, its morph-target sets, its material-binding slots */
    eq(zanireg_deps(&reg, h[WALK], deps, 16, &n), ZANIREG_OK);
    eq(n, 5);
    eq(deps[0], h[RIG]);
    eq(deps[1], h[JAW]);
    eq(deps[2], h[MOUTH]);
    eq(deps[3], h[BODY]);
    eq(deps[4], h[EYES]);
    mix_bytes(deps, 5 * sizeof deps[0]);
    eq(zanireg_deps(&reg, h[WALK], deps, 4, &n), ZANIREG_ERR_NOSPACE);
    eq(n, 5);
    eq(deps[3], h[BODY]); /* the first four were still written */
    eq(zanireg_deps(&reg, h[IDLE], deps, 16, &n), ZANIREG_OK);
    eq(n, 1);
    eq(deps[0], h[OTHER]);
    eq(zanireg_deps(&reg, h[RIG], deps, 16, &n), ZANIREG_OK);
    eq(n, 4);
    eq(deps[0], h[JAW]);
    eq(deps[1], h[MOUTH]);
    eq(deps[2], h[BODY]);
    eq(deps[3], h[EYES]);
    eq(zanireg_deps(&reg, h[OTHER], deps, 16, &n), ZANIREG_OK);
    eq(n, 2);
    eq(deps[0], h[BROWS]);
    eq(deps[1], cap);
    eq(zanireg_deps(&reg, h[JAW], deps, 16, &n), ZANIREG_OK);
    eq(n, 1);
    eq(deps[0], h[RIG]);
    ok(zanireg_deps(&reg, h[EYES], deps, 16, &n));
    eq(n, 1);
    eq(deps[0], h[RIG]);
    eq(zanireg_deps(&reg, ZANIREG_HANDLE_NONE, deps, 16, &n), ZANIREG_ERR_HANDLE);
    eq(zanireg_deps(&reg, h[WALK], NULL, 1, &n), ZANIREG_ERR_ARG);
    eq(zanireg_deps(&reg, h[WALK], deps, 16, NULL), ZANIREG_ERR_ARG);
    eq(zanireg_deps(&reg, h[WALK], deps, SIZE_MAX, &n), ZANIREG_ERR_ARG);
    eq(zanireg_deps(&reg, h[WALK], (zanireg_handle *)(void *)store_a, 16, &n), ZANIREG_ERR_ARG); /* output inside the registry */
    eq(zanireg_deps(NULL, h[WALK], deps, 16, &n), ZANIREG_ERR_ARG);
    /* the reverse direction */
    eq(zanireg_dependents(&reg, h[RIG], refs, 16, &n), ZANIREG_OK);
    eq(n, 5);
    eq(refs[0], h[JAW]);
    eq(refs[1], h[MOUTH]);
    eq(refs[2], h[BODY]);
    eq(refs[3], h[EYES]);
    eq(refs[4], h[WALK]);
    eq(zanireg_dependents(&reg, h[JAW], refs, 16, &n), ZANIREG_OK);
    eq(n, 1);
    eq(refs[0], h[WALK]);
    eq(zanireg_dependents(&reg, h[EYES], refs, 16, &n), ZANIREG_OK);
    eq(n, 1);
    eq(refs[0], h[WALK]);
    eq(zanireg_dependents(&reg, h[WALK], refs, 16, &n), ZANIREG_OK);
    eq(n, 0);
    eq(zanireg_dependents(&reg, h[BROWS], refs, 16, &n), ZANIREG_OK);
    eq(n, 0);
    eq(zanireg_dependents(&reg, h[OTHER], refs, 0, &n), ZANIREG_ERR_NOSPACE);
    eq(n, 3);
    eq(zanireg_dependents(&reg, ZANIREG_HANDLE_NONE, refs, 16, &n), ZANIREG_ERR_HANDLE);
    eq(zanireg_dependents(NULL, h[RIG], refs, 16, &n), ZANIREG_ERR_ARG);
}

static void test_remove(void)
{
    static const uint32_t chain[] = { P, 0 };
    struct zanireg reg;
    struct zanireg_skeleton s = { .bones = 2, .bind_pose = sha("bind-again") };
    zanireg_handle h[RECORDS], again = 0, it, refs[16];
    size_t n = 0;
    open_registry(&reg, store_a, rich_limits());
    populate(&reg, h);
    eq(zanireg_remove(&reg, h[RIG]), ZANIREG_ERR_REFERENCED);
    eq(zanireg_remove(&reg, h[JAW]), ZANIREG_ERR_REFERENCED);
    eq(zanireg_remove(&reg, h[BODY]), ZANIREG_ERR_REFERENCED);
    eq(zanireg_remove(&reg, h[WALK]), ZANIREG_OK);
    eq(zanireg_remove(&reg, h[WALK]), ZANIREG_ERR_HANDLE); /* twice */
    refuses(zanireg_valid(&reg, h[WALK]));
    eq(zanireg_dependents(&reg, h[JAW], refs, 16, &n), ZANIREG_OK);
    eq(n, 0);
    eq(zanireg_remove(&reg, h[JAW]), ZANIREG_OK);
    eq(zanireg_remove(&reg, h[MOUTH]), ZANIREG_OK);
    eq(zanireg_remove(&reg, h[RIG]), ZANIREG_ERR_REFERENCED); /* a slot still rests on it */
    eq(zanireg_remove(&reg, h[EYES]), ZANIREG_OK);
    eq(zanireg_remove(&reg, h[BODY]), ZANIREG_OK);
    eq(zanireg_remove(&reg, h[RIG]), ZANIREG_OK);
    eq(zanireg_count(&reg, ZANIREG_KIND_SKELETON), 1);
    eq(zanireg_count(&reg, ZANIREG_KIND_MORPH), 1);
    eq(zanireg_count(&reg, ZANIREG_KIND_MATERIAL), 0);
    eq(zanireg_count(&reg, ZANIREG_KIND_CLIP), 1);
    /* the freed slot returns with the next generation */
    eq(zanireg_skeleton_add(&reg, &s, chain, &again), ZANIREG_OK);
    eq(zanireg_handle_index(again), zanireg_handle_index(h[RIG]));
    eq(zanireg_handle_generation(again), 3);
    refuses(zanireg_valid(&reg, h[RIG]));
    yes(zanireg_valid(&reg, again));
    refuses(zanireg_valid(&reg, again + 1)); /* a generation not yet issued */
    eq(zanireg_remove(&reg, ZANIREG_HANDLE_NONE), ZANIREG_ERR_HANDLE);
    eq(zanireg_remove(&reg, UINT64_C(0xF) << 28), ZANIREG_ERR_HANDLE); /* no such kind */
    eq(zanireg_remove(&reg, again + 1), ZANIREG_ERR_HANDLE);
    eq(zanireg_remove(NULL, again), ZANIREG_ERR_ARG);
    /* iteration follows slot order */
    it = zanireg_first(&reg, ZANIREG_KIND_MORPH);
    eq(it, h[BROWS]);
    eq(zanireg_next(&reg, it), ZANIREG_HANDLE_NONE);
    it = zanireg_first(&reg, ZANIREG_KIND_SKELETON);
    eq(it, again); /* the refilled slot 0 comes first */
    eq(zanireg_next(&reg, it), h[OTHER]);
    eq(zanireg_next(&reg, h[OTHER]), ZANIREG_HANDLE_NONE);
    /* clear frees everything and generations keep counting */
    eq(zanireg_clear(&reg), ZANIREG_OK);
    all_empty(&reg);
    refuses(zanireg_valid(&reg, h[IDLE]));
    refuses(zanireg_valid(&reg, again));
    eq(zanireg_skeleton_add(&reg, &s, chain, &again), ZANIREG_OK);
    eq(zanireg_handle_index(again), 0); /* the lowest free slot comes first again */
    eq(zanireg_handle_generation(again), 5);
    mix(again);
}

static void test_full(void)
{
    static const uint32_t pair[] = { P, 0 };
    struct zanireg reg;
    struct zanireg_skeleton s = { .bones = 2, .bind_pose = sha("pose-single") };
    struct zanireg_morph m = { .name = 1, .targets = 1, .content = sha("morph-single") };
    struct zanireg_material p = { .name = 2, .layer = 1, .content = fnv("material-single") };
    struct zanireg_clip c = { .frames = 12, .fps_milli = 24000, .content = fnv("clip-single") };
    zanireg_handle h[4], again = 0;
    open_registry(&reg, store_a, single_limits(1));
    fill_single(&reg, h);
    m.skeleton = p.skeleton = c.skeleton = h[0];
    eq(zanireg_skeleton_add(&reg, &s, pair, &again), ZANIREG_ERR_FULL);
    eq(zanireg_morph_add(&reg, &m, &again), ZANIREG_ERR_FULL);
    eq(zanireg_material_add(&reg, &p, &again), ZANIREG_ERR_FULL);
    eq(zanireg_clip_add(&reg, &c, &again), ZANIREG_ERR_FULL);
    for (enum zanireg_kind kind = ZANIREG_KIND_SKELETON; kind <= ZANIREG_KIND_CLIP; ++kind) {
        eq(zanireg_count(&reg, kind), 1);
        eq(zanireg_capacity(&reg, kind), 1);
        eq(zanireg_first(&reg, kind), h[(unsigned)kind - 1]);
        eq(zanireg_next(&reg, zanireg_first(&reg, kind)), ZANIREG_HANDLE_NONE);
    }
    eq(zanireg_remove(&reg, h[3]), ZANIREG_OK);
    eq(zanireg_clip_add(&reg, &c, &again), ZANIREG_OK);
    eq(zanireg_handle_index(again), 0);
    eq(zanireg_handle_generation(again), 3);
    /* a table without capacity is full from the start */
    open_registry(&reg, store_a, limits(1, 2, 0, 0, 1));
    eq(zanireg_skeleton_add(&reg, &s, pair, &h[0]), ZANIREG_OK);
    m.skeleton = h[0];
    eq(zanireg_morph_add(&reg, &m, &again), ZANIREG_ERR_FULL);
    eq(zanireg_capacity(&reg, ZANIREG_KIND_MORPH), 0);
    eq(zanireg_count(&reg, ZANIREG_KIND_MORPH), 0);
    mix(again);
}

int main(void)
{
    test_digests();
    test_storage();
    test_empty();
    test_skeleton();
    test_records();
    test_dependencies();
    test_remove();
    test_full();
    test_image();
    test_malformed_header();
    test_malformed_records();
    test_retire();
    test_canonical_decode();
    test_fuzz();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
