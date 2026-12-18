/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Legacy zav_ test cases, included by test_zavatar.c. */
static void test_custom_inventory(void)
{
    struct zav_avatar avatar;
    double mass = 99.0;
    make_custom(&avatar);
    assert(avatar.item_count == 3);
    assert(avatar.items[0].quantity == 5);
    assert(avatar.items[0].equipped_mask == 5u);
    assert(zav_total_mass_kg(&avatar, &mass) && mass == 20.0);
    assert(!avatar.authority_verified);
    assert(avatar.sx == -3 && avatar.sy == 2 && avatar.sz == 9);
    assert(avatar.posture == ZAV_RUN);
    assert(zav_inv_equip(&avatar, 0, 0));
    assert(avatar.revision == 9 && avatar.items[0].equipped_mask == 0);
    assert(!zav_inv_remove(&avatar, 3, 1));
    assert(!zav_inv_remove(&avatar, 0, 0));
    assert(!zav_inv_equip(&avatar, 3, 1));
}

static void test_roundtrip(void)
{
    struct zav_avatar avatar;
    struct zav_avatar decoded;
    uint8_t bytes[ZAV_SNAPSHOT_BYTES];
    uint8_t again[ZAV_SNAPSHOT_BYTES];
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, sizeof bytes) == sizeof bytes);
    assert(memcmp(bytes, "ZAVR", 4) == 0);
    assert(bytes[4] == ZAV_SNAPSHOT_VERSION && bytes[5] == 0);
    assert(zav_state_hash(&avatar) == test_fnv(bytes, TEST_CHECKSUM_OFF));
    assert(zav_state_hash(&avatar) == UINT64_C(0xbe2e5bad6770b25e));
    assert(zav_decode_snapshot(&decoded, bytes, sizeof bytes));
    assert_avatars_equal(&avatar, &decoded);
    assert(!decoded.authority_verified);
    assert(zav_state_hash(&avatar) == zav_state_hash(&decoded));
    assert(zav_encode_snapshot(&decoded, again, sizeof again) == sizeof again);
    assert(memcmp(bytes, again, sizeof bytes) == 0);
}

static void test_corrupt_and_truncated(void)
{
    struct zav_avatar avatar;
    uint8_t bytes[ZAV_SNAPSHOT_BYTES + 1];
    uint8_t bad[ZAV_SNAPSHOT_BYTES];
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, ZAV_SNAPSHOT_BYTES)
           == ZAV_SNAPSHOT_BYTES);
    memcpy(bad, bytes, ZAV_SNAPSHOT_BYTES);
    bad[8] ^= 1u;
    expect_decode_failure(bad, sizeof bad);
    expect_decode_failure(bytes, ZAV_SNAPSHOT_BYTES - 1);
    expect_decode_failure(bytes, 0);
    expect_decode_failure(NULL, ZAV_SNAPSHOT_BYTES);
    expect_decode_failure(bytes, ZAV_SNAPSHOT_BYTES + 1);
    memcpy(bad, bytes, ZAV_SNAPSHOT_BYTES);
    bad[4] = 2;
    expect_decode_failure(bad, sizeof bad);
    memcpy(bad, bytes, ZAV_SNAPSHOT_BYTES);
    bad[6] = 1;
    reseal(bad);
    expect_decode_failure(bad, sizeof bad);
    memcpy(bad, bytes, ZAV_SNAPSHOT_BYTES);
    bad[TEST_CHECKSUM_OFF] ^= 1u;
    expect_decode_failure(bad, sizeof bad);
}

static void test_height_and_name_rejection(void)
{
    struct zav_avatar avatar;
    uint8_t bytes[ZAV_SNAPSHOT_BYTES];
    const double bad_heights[] = {0.0, 10.0};
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, sizeof bytes) == sizeof bytes);
    for (size_t i = 0; i < sizeof bad_heights / sizeof *bad_heights; ++i) {
        struct zav_avatar invalid = avatar;
        invalid.height_m = bad_heights[i];
        expect_encode_failure(&invalid);
        put_double(bytes + TEST_HEIGHT_OFF, bad_heights[i]);
        reseal(bytes);
        expect_decode_failure(bytes, sizeof bytes);
    }
    avatar.name[2] = '\n';
    expect_encode_failure(&avatar);
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, sizeof bytes) == sizeof bytes);
    bytes[42] = 1;
    reseal(bytes);
    expect_decode_failure(bytes, sizeof bytes);
}

static void test_numeric_rejection(void)
{
    struct zav_avatar avatar;
    struct zav_avatar invalid;
    uint8_t bytes[ZAV_SNAPSHOT_BYTES];
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, sizeof bytes) == sizeof bytes);
    invalid = avatar;
    invalid.x = NAN;
    expect_encode_failure(&invalid);
    put_u64(bytes + TEST_POSITION_OFF, UINT64_C(0x7ff8000000000001));
    reseal(bytes);
    expect_decode_failure(bytes, sizeof bytes);
    invalid = avatar;
    invalid.y = INFINITY;
    expect_encode_failure(&invalid);
    invalid = avatar;
    invalid.z = -0.0;
    expect_encode_failure(&invalid);
    invalid = avatar;
    invalid.head_ratio = 2.5;
    expect_encode_failure(&invalid);
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, sizeof bytes) == sizeof bytes);
    put_double(bytes + TEST_HEAD_OFF, 0.25);
    reseal(bytes);
    expect_decode_failure(bytes, sizeof bytes);
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, sizeof bytes) == sizeof bytes);
    put_double(bytes + TEST_PALETTE_OFF, 1.5);
    reseal(bytes);
    expect_decode_failure(bytes, sizeof bytes);
}

static void test_structural_rejection(void)
{
    struct zav_avatar avatar;
    uint8_t bytes[ZAV_SNAPSHOT_BYTES];
    make_custom(&avatar);
    avatar.authority_verified = true;
    expect_encode_failure(&avatar);
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, sizeof bytes) == sizeof bytes);
    bytes[5] = 1;
    reseal(bytes);
    expect_decode_failure(bytes, sizeof bytes);
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, sizeof bytes) == sizeof bytes);
    put_double(bytes + TEST_YAW_OFF, 4.0);
    reseal(bytes);
    expect_decode_failure(bytes, sizeof bytes);
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, sizeof bytes) == sizeof bytes);
    bytes[TEST_POSTURE_OFF] = 255;
    reseal(bytes);
    expect_decode_failure(bytes, sizeof bytes);
    make_custom(&avatar);
    assert(zav_encode_snapshot(&avatar, bytes, sizeof bytes) == sizeof bytes);
    put_u32(bytes + TEST_ITEM_COUNT_OFF, ZAV_SLOT_LIMIT + 1);
    reseal(bytes);
    expect_decode_failure(bytes, sizeof bytes);
}

static void test_quantity_overflow(void)
{
    struct zav_avatar avatar;
    uint8_t id[ZAV_ROOT_BYTES];
    uint8_t root[ZAV_ROOT_BYTES];
    uint64_t before;
    fill_root(id, 50);
    fill_root(root, 1);
    assert(zav_init(&avatar, id, "Quantity", 1.8, 0, DBL_MAX));
    assert(zav_inv_add(&avatar, root, UINT32_MAX, 1.0));
    before = zav_state_hash(&avatar);
    assert(!zav_inv_add(&avatar, root, 1, 1.0));
    assert(avatar.items[0].quantity == UINT32_MAX);
    assert(zav_state_hash(&avatar) == before);
    assert(zav_inv_remove(&avatar, 0, UINT32_MAX));
    assert(avatar.item_count == 0);
    assert(!zav_inv_remove(&avatar, 0, 1));
}

static void test_slot_and_mass_limits(void)
{
    struct zav_avatar avatar;
    uint8_t id[ZAV_ROOT_BYTES];
    uint8_t root[ZAV_ROOT_BYTES];
    double mass = 1.0;
    fill_root(id, 60);
    assert(zav_init(&avatar, id, "Slots", 1.8, 0, DBL_MAX));
    for (size_t i = 0; i < ZAV_SLOT_LIMIT; ++i) {
        fill_root(root, (uint8_t)(i + 1));
        assert(zav_inv_add(&avatar, root, 1, 1.0));
    }
    fill_root(root, 33);
    assert(!zav_inv_add(&avatar, root, 1, 1.0));
    assert(avatar.item_count == ZAV_SLOT_LIMIT);
    assert(zav_total_mass_kg(&avatar, &mass) && mass == 32.0);
    assert(zav_init(&avatar, id, "Mass", 1.8, 0, DBL_MAX));
    fill_root(root, 1);
    assert(zav_inv_add(&avatar, root, 1, DBL_MAX));
    fill_root(root, 2);
    assert(!zav_inv_add(&avatar, root, 1, DBL_MAX));
    assert(!zav_inv_add(&avatar, root, 2, DBL_MAX));
    assert(!zav_total_mass_kg(NULL, &mass) && mass == 0.0);
    assert(!zav_total_mass_kg(&avatar, NULL));
}

static void test_initialization_and_output_zeroing(void)
{
    struct zav_avatar avatar;
    uint8_t id[ZAV_ROOT_BYTES] = {0};
    uint8_t tiny[31];
    memset(&avatar, 0xa5, sizeof avatar);
    assert(!zav_init(&avatar, id, "Nobody", 1.8, 0, 10.0));
    assert(all_zero(&avatar, sizeof avatar));
    fill_root(id, 70);
    assert(!zav_init(&avatar, id, "Control\n", 1.8, 0, 10.0));
    assert(all_zero(&avatar, sizeof avatar));
    assert(!zav_init(&avatar, id, "Short", 0.0, 0, 10.0));
    assert(all_zero(&avatar, sizeof avatar));
    assert(!zav_init(&avatar, id, "Tall", 10.0, 0, 10.0));
    assert(all_zero(&avatar, sizeof avatar));
    assert(zav_init(&avatar, id, "Buffer", 1.8, 0, 10.0));
    memset(tiny, 0xa5, sizeof tiny);
    assert(zav_encode_snapshot(&avatar, tiny, sizeof tiny) == 0);
    assert(all_zero(tiny, sizeof tiny));
    assert(zav_encode_snapshot(&avatar, NULL, 0) == 0);
    assert(!zav_decode_snapshot(NULL, tiny, sizeof tiny));
}

static void test_revision_overflow_is_atomic(void)
{
    struct zav_avatar avatar;
    uint64_t before;
    make_custom(&avatar);
    avatar.revision = UINT64_MAX;
    before = zav_state_hash(&avatar);
    assert(!zav_set_name(&avatar, "Still Rin"));
    assert(avatar.revision == UINT64_MAX);
    assert(zav_state_hash(&avatar) == before);
}
