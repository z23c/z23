/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Portable profile (zavt_) cases, included by test_zavatar.c. */

#define ZAVT_GOLDEN_DIGEST UINT64_C(0xf8940c23ffe7b7cd)

static bool near(double a, double b, double tolerance)
{
    return a - b <= tolerance && b - a <= tolerance;
}

/* 50 profiles: heights 1.05..2.40 m, ratios spread over their whole range. */
static struct zavt_morph sample_morph(unsigned i)
{
    struct zavt_morph m;
    m.height_m = 1.05 + (2.40 - 1.05) * (double)i / 49.0;
    m.shoulder_ratio = 0.5 + 1.5 * (double)((i * 7u) % 50u) / 49.0;
    m.torso_ratio = 0.5 + 1.5 * (double)((i * 11u) % 50u) / 49.0;
    m.arm_ratio = 0.5 + 1.5 * (double)((i * 13u) % 50u) / 49.0;
    m.leg_ratio = 0.5 + 1.5 * (double)((i * 17u) % 50u) / 49.0;
    m.head_ratio = 0.5 + 1.5 * (double)((i * 19u) % 50u) / 49.0;
    return m;
}

static void check_head_segment(const struct zavt_morph *m);

static void check_ground_and_crown(const struct zavt_morph *m)
{
    struct zavt_rig rig;
    assert(zavt_solve_rig(m, &rig));
    assert(rig.joint[ZAVT_L_FOOT].y == 0.0 && rig.joint[ZAVT_R_FOOT].y == 0.0);
    assert(near(rig.crown_y, m->height_m, 1e-6));
    /* The top joint sits below the crown by the solved skull length. */
    double skull = 0.14 * m->head_ratio
                   / (0.50 * m->leg_ratio + 0.36 * m->torso_ratio
                      + 0.14 * m->head_ratio);
    assert(near(rig.joint[ZAVT_HEAD].y + skull * m->height_m, m->height_m,
                1e-6));
    check_head_segment(m);
    for (uint32_t j = 0; j < ZAVT_JOINT_COUNT; ++j) {
        assert(rig.joint[j].y >= 0.0 && rig.joint[j].y < rig.crown_y);
        assert(rig.bone_scale[j] > 0.0);
    }
    assert(rig.joint[ZAVT_L_HAND].x == -rig.joint[ZAVT_R_HAND].x);
    assert(rig.joint[ZAVT_L_KNEE].y < rig.joint[ZAVT_L_HIP].y);
    assert(rig.joint[ZAVT_PELVIS].y < rig.joint[ZAVT_CHEST].y);
    assert(rig.joint[ZAVT_CHEST].y < rig.joint[ZAVT_HEAD].y);
}

static void test_ground_and_crown(void)
{
    for (unsigned i = 0; i < 50; ++i) {
        struct zavt_morph m = sample_morph(i);
        check_ground_and_crown(&m);
    }
    struct zavt_morph edge = {0.5, 0.5, 2.0, 2.0, 0.5, 2.0};
    check_ground_and_crown(&edge);
    edge.height_m = 3.0;
    check_ground_and_crown(&edge);
}

/* bone_scale[HEAD] is the chest-to-head segment against all ratios 1. */
static void check_head_segment(const struct zavt_morph *m)
{
    struct zavt_morph unit = {m->height_m, 1.0, 1.0, 1.0, 1.0, 1.0};
    struct zavt_rig rig, ref;
    assert(zavt_solve_rig(m, &rig) && zavt_solve_rig(&unit, &ref));
    double seg = rig.joint[ZAVT_HEAD].y - rig.joint[ZAVT_CHEST].y;
    double base = ref.joint[ZAVT_HEAD].y - ref.joint[ZAVT_CHEST].y;
    assert(near(rig.bone_scale[ZAVT_HEAD], seg / base, 1e-12));
}

static void test_head_segment_scale(void)
{
    struct zavt_morph big = {2.0, 1.0, 1.0, 1.0, 1.0, 2.0};
    struct zavt_rig rig;
    check_head_segment(&big);
    assert(zavt_solve_rig(&big, &rig));
    assert(near(rig.bone_scale[ZAVT_HEAD], 1.0 / 1.14, 1e-12));
}

static struct zavt_attachment sample_attachment(uint32_t socket)
{
    struct zavt_attachment a;
    memset(&a, 0, sizeof a);
    a.socket = socket;
    fill_root(a.item_hash, (uint8_t)(10u + socket));
    a.local.pos.x = 0.1;
    a.local.pos.z = 0.05;
    a.local.rot.x = 0.5;
    a.local.rot.y = 0.5;
    a.local.rot.z = 0.5;
    a.local.rot.w = 0.5;
    a.local.scale = 2.0;
    return a;
}

static struct zavt_layer sample_layer(uint32_t slot, uint32_t flags)
{
    struct zavt_layer layer;
    memset(&layer, 0, sizeof layer);
    layer.slot = slot;
    layer.flags = flags;
    fill_root(layer.layer_hash, (uint8_t)(40u + slot));
    return layer;
}

static void make_profile(struct zavt_profile *p)
{
    uint8_t id[ZAVT_HASH_BYTES];
    uint8_t mesh[ZAVT_HASH_BYTES];
    uint8_t skin[ZAVT_HASH_BYTES];
    struct zavt_morph m = sample_morph(23);
    fill_root(id, 1);
    fill_root(mesh, 2);
    fill_root(skin, 3);
    assert(zavt_profile_init(p, id, &m, mesh, skin));
    p->voice_id = 7;
    p->persona_id = 9;
    /* Inserted out of order; stored sorted. */
    for (uint32_t i = 0; i < ZAVT_SOCKET_COUNT; ++i) {
        struct zavt_attachment a = sample_attachment((i * 5u + 3u) % 6u);
        assert(zavt_profile_attach(p, &a));
    }
    struct zavt_layer hair = sample_layer(ZAVT_HAIR, 0);
    struct zavt_layer legs = sample_layer(ZAVT_LEGS, 0);
    assert(zavt_profile_wear(p, &legs) && zavt_profile_wear(p, &hair));
}

static void test_socket_composition(void)
{
    struct zavt_profile p;
    struct zavt_rig rig;
    make_profile(&p);
    assert(zavt_solve_rig(&p.morph, &rig));
    /* Root: translate, turn 90 degrees about +Y, scale by 3. */
    const double h = 0.70710678118654752440;
    struct zavt_transform root = {{10.0, 1.0, -4.0}, {0.0, h, 0.0, h}, 3.0};
    for (uint32_t s = 0; s < ZAVT_SOCKET_COUNT; ++s) {
        const struct zavt_attachment *a = &p.attachments[s];
        struct zavt_transform world, bone, again;
        assert(a->socket == s);
        assert(zavt_resolve_socket(&rig, &root, a, &world));
        assert(zavt_joint_world(&rig, &root, zavt_socket_joint(s), &bone));
        assert(zavt_transform_compose(&bone, &a->local, &again));
        assert(memcmp(&world, &again, sizeof world) == 0);
        double n = world.rot.x * world.rot.x + world.rot.y * world.rot.y
                   + world.rot.z * world.rot.z + world.rot.w * world.rot.w;
        assert(near(n, 1.0, 1e-6) && world.scale == 6.0);
        /* +90 degrees about Y maps (x, y, z) to (z, y, -x). */
        struct zavt_vec3 j = rig.joint[zavt_socket_joint(s)];
        double lx = j.x + a->local.pos.x, lz = j.z + a->local.pos.z;
        assert(near(world.pos.x, 10.0 + 3.0 * lz, 1e-9));
        assert(near(world.pos.y, 1.0 + 3.0 * (j.y + a->local.pos.y), 1e-9));
        assert(near(world.pos.z, -4.0 - 3.0 * lx, 1e-9));
        /* Root (0,h,0,h) times local (.5,.5,.5,.5). */
        assert(near(world.rot.x, h, 1e-9) && near(world.rot.y, h, 1e-9));
        assert(near(world.rot.z, 0.0, 1e-9) && near(world.rot.w, 0.0, 1e-9));
    }
    assert(zavt_socket_joint(ZAVT_RIGHT_HAND_WEAPON) == ZAVT_R_HAND);
    assert(zavt_socket_joint(ZAVT_SEAT_ROOT) == ZAVT_PELVIS);
}

static void check_composes_unit(struct zavt_quat q)
{
    struct zavt_transform a = {{0, 0, 0}, q, 1.0};
    struct zavt_transform out;
    assert(zavt_transform_compose(&a, &a, &out));
    double n = out.rot.x * out.rot.x + out.rot.y * out.rot.y
               + out.rot.z * out.rot.z + out.rot.w * out.rot.w;
    assert(near(n, 1.0, 1e-12));
    /* The result must remain a valid input to further composition. */
    struct zavt_transform next;
    assert(zavt_transform_compose(&out, &a, &next));
}

/* Each input passes the unit check; the raw product would not. */
static void test_compose_accumulated_rounding(void)
{
    const double w = 1.0000000004, h = 0.5 * w;
    check_composes_unit((struct zavt_quat){0.0, 0.0, 0.0, w});
    check_composes_unit((struct zavt_quat){h, h, h, h});
    check_composes_unit((struct zavt_quat){0.0, 0.0, 0.0, 2.0 - w});
    struct zavt_transform bad = {{0, 0, 0}, {0, 0, 0, 1.01}, 1.0};
    struct zavt_transform out;
    assert(!zavt_transform_compose(&bad, &bad, &out));
    assert(all_zero(&out, sizeof out));
}

static uint32_t mask_of(const struct zavt_profile *p)
{
    uint32_t mask = 0xa5;
    assert(zavt_occlusion_mask(p, &mask));
    return mask;
}

static void test_clothing_occlusion(void)
{
    struct zavt_profile p;
    make_profile(&p);
    assert(mask_of(&p) == 0 && p.layer_count == 2);
    struct zavt_layer open = sample_layer(ZAVT_HELMET, 0);
    assert(zavt_profile_wear(&p, &open) && mask_of(&p) == 0);
    struct zavt_layer full = sample_layer(ZAVT_HELMET, ZAVT_FULL_COVERAGE);
    assert(zavt_profile_wear(&p, &full) && p.layer_count == 3);
    assert(mask_of(&p) == ((1u << ZAVT_HAIR) | (1u << ZAVT_FACE)));
    struct zavt_layer coat = sample_layer(ZAVT_TORSO_OUTER, 1);
    assert(zavt_profile_wear(&p, &coat));
    assert(mask_of(&p) & (1u << ZAVT_TORSO_BASE));
}

static void expect_rejected_wire(const uint8_t *bytes, size_t len)
{
    struct zavt_profile out;
    memset(&out, 0xa5, sizeof out);
    assert(!zavt_decode(&out, bytes, len));
    assert(all_zero(&out, sizeof out));
}

static void test_wire_roundtrip_and_fuzz(void)
{
    struct zavt_profile p, q;
    uint8_t wire[ZAVT_WIRE_BYTES + 1] = {0};
    uint8_t again[ZAVT_WIRE_BYTES];
    make_profile(&p);
    assert(zavt_encode(&p, wire, ZAVT_WIRE_BYTES) == ZAVT_WIRE_BYTES);
    assert(memcmp(wire, "ZAV1", 4) == 0);
    assert(zavt_decode(&q, wire, ZAVT_WIRE_BYTES));
    assert(zavt_encode(&q, again, sizeof again) == sizeof again);
    assert(memcmp(wire, again, sizeof again) == 0);
    assert(zavt_digest(&p) == zavt_digest(&q));
    for (size_t len = 0; len < ZAVT_WIRE_BYTES; ++len)
        expect_rejected_wire(wire, len);
    expect_rejected_wire(wire, ZAVT_WIRE_BYTES + 1);
    expect_rejected_wire(NULL, ZAVT_WIRE_BYTES);
    for (size_t bit = 0; bit < (size_t)ZAVT_WIRE_BYTES * 8u; ++bit) {
        wire[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        expect_rejected_wire(wire, ZAVT_WIRE_BYTES);
        wire[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
    }
}

/* A correctly resealed envelope still has to pass semantic validation. */
static void expect_resealed_rejected(size_t offset, uint64_t value,
                                     size_t width)
{
    struct zavt_profile p;
    uint8_t wire[ZAVT_WIRE_BYTES];
    make_profile(&p);
    assert(zavt_encode(&p, wire, sizeof wire) == sizeof wire);
    for (size_t i = 0; i < width; ++i)
        wire[offset + i] = (uint8_t)(value >> (8 * i));
    put_u64(wire + 1088, test_fnv(wire, 1088));
    expect_rejected_wire(wire, sizeof wire);
}

static void test_resealed_rejection(void)
{
    expect_resealed_rejected(0, 0x32, 1);                  /* magic */
    expect_resealed_rejected(4, 2, 4);                     /* version */
    expect_resealed_rejected(40, bits_of(NAN), 8);         /* height */
    expect_resealed_rejected(40, bits_of(3.5), 8);
    expect_resealed_rejected(40, bits_of(0.25), 8);
    expect_resealed_rejected(48, bits_of(INFINITY), 8);    /* shoulder */
    expect_resealed_rejected(80, bits_of(2.5), 8);         /* head */
    expect_resealed_rejected(160, 7, 4);                   /* too many */
    expect_resealed_rejected(160, 5, 4);                   /* stale entry */
    expect_resealed_rejected(164, 9, 4);                   /* bad socket */
    expect_resealed_rejected(264, 0, 4);                   /* duplicate */
    expect_resealed_rejected(764, 9, 4);
    expect_resealed_rejected(768, 8, 4);                   /* bad slot */
    expect_resealed_rejected(772, 2, 4);                   /* bad flags */
}

static void test_morph_rejection(void)
{
    const double bad[] = {NAN, INFINITY, -INFINITY, 0.0, -0.0, 0.49, 3.01};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        for (size_t field = 0; field < 6; ++field) {
            struct zavt_morph m = sample_morph(10);
            double *v[6] = {&m.height_m, &m.shoulder_ratio, &m.torso_ratio,
                            &m.arm_ratio, &m.leg_ratio, &m.head_ratio};
            struct zavt_rig rig;
            *v[field] = bad[i];
            memset(&rig, 0xa5, sizeof rig);
            assert(!zavt_solve_rig(&m, &rig));
            assert(all_zero(&rig, sizeof rig));
        }
    }
}

static void test_index_and_value_rejection(void)
{
    struct zavt_profile p, before;
    struct zavt_rig rig;
    struct zavt_transform root = {{0, 0, 0}, {0, 0, 0, 1}, 1.0};
    struct zavt_transform out;
    make_profile(&p);
    before = p;
    assert(zavt_solve_rig(&p.morph, &rig));
    assert(zavt_joint_parent(ZAVT_PELVIS) == -1);
    assert(zavt_joint_parent(ZAVT_JOINT_COUNT) == -2);
    assert(zavt_socket_joint(ZAVT_SOCKET_COUNT) == ZAVT_JOINT_COUNT);
    assert(!zavt_joint_world(&rig, &root, ZAVT_JOINT_COUNT, &out));
    assert(all_zero(&out, sizeof out));
    struct zavt_attachment a = sample_attachment(ZAVT_SOCKET_COUNT);
    assert(!zavt_resolve_socket(&rig, &root, &a, &out));
    assert(!zavt_profile_attach(&p, &a));
    a = sample_attachment(0);
    a.local.rot.w = 0.6;
    assert(!zavt_profile_attach(&p, &a));
    a = sample_attachment(0);
    a.local.pos.y = NAN;
    assert(!zavt_profile_attach(&p, &a));
    a = sample_attachment(0);
    a.local.scale = 0.0;
    assert(!zavt_profile_attach(&p, &a));
    struct zavt_layer layer = sample_layer(ZAVT_LAYER_LIMIT, 0);
    assert(!zavt_profile_wear(&p, &layer));
    assert(memcmp(&p, &before, sizeof p) == 0);
    root.rot.w = 2.0;
    assert(!zavt_joint_world(&rig, &root, ZAVT_HEAD, &out));
}

static void test_aliasing_rejection(void)
{
    struct zavt_profile p;
    union {
        struct zavt_morph m;
        struct zavt_rig rig;
    } u;
    struct zavt_transform t = {{1, 2, 3}, {0, 0, 0, 1}, 1.0};
    u.m = sample_morph(1);
    assert(!zavt_solve_rig(&u.m, &u.rig));
    assert(u.m.height_m == sample_morph(1).height_m);
    assert(!zavt_transform_compose(&t, &t, &t) && t.pos.y == 2.0);
    make_profile(&p);
    uint64_t digest = zavt_digest(&p);
    assert(zavt_encode(&p, (uint8_t *)&p, sizeof p) == 0);
    assert(!zavt_decode(&p, (const uint8_t *)&p, ZAVT_WIRE_BYTES));
    assert(!zavt_profile_attach(&p, &p.attachments[0]));
    assert(!zavt_profile_wear(&p, &p.layers[0]));
    assert(!zavt_profile_init(&p, p.identity, &p.morph, p.mesh_hash,
                              p.skin_hash));
    assert(!zavt_occlusion_mask(&p, &p.voice_id));
    assert(zavt_digest(&p) == digest);
}

static void test_determinism(void)
{
    struct zavt_profile p;
    make_profile(&p);
    uint64_t digest = zavt_digest(&p);
    printf("zavt_digest 0x%016llx\n", (unsigned long long)digest);
    assert(digest == ZAVT_GOLDEN_DIGEST);
    assert(zavt_digest(&p) == digest);
    p.morph.leg_ratio += 0.01;
    assert(zavt_digest(&p) != digest);
    p.identity[0] = 0;
    p.identity[31] = 0;
    assert(zavt_digest(&p) == 0 && zavt_digest(NULL) == 0);
}

static void test_zavt_all(void)
{
    test_ground_and_crown();
    test_socket_composition();
    test_compose_accumulated_rounding();
    test_head_segment_scale();
    test_clothing_occlusion();
    test_wire_roundtrip_and_fuzz();
    test_resealed_rejection();
    test_morph_rejection();
    test_index_and_value_rejection();
    test_aliasing_rejection();
    test_determinism();
}
