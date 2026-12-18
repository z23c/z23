/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Legacy zav_ test helpers, included by test_zavatar.c. */
enum {
    TEST_HEIGHT_OFF = 88,
    TEST_HEAD_OFF = 100,
    TEST_PALETTE_OFF = 124,
    TEST_POSITION_OFF = 208,
    TEST_YAW_OFF = 232,
    TEST_POSTURE_OFF = 240,
    TEST_ITEM_COUNT_OFF = 260,
    TEST_CHECKSUM_OFF = 1800
};

static uint64_t bits_of(double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    return bits;
}

static void put_u32(uint8_t *out, uint32_t value)
{
    for (size_t i = 0; i < 4; ++i)
        out[i] = (uint8_t)(value >> (8 * i));
}

static void put_u64(uint8_t *out, uint64_t value)
{
    for (size_t i = 0; i < 8; ++i)
        out[i] = (uint8_t)(value >> (8 * i));
}

static void put_double(uint8_t *out, double value)
{
    put_u64(out, bits_of(value));
}

static uint64_t test_fnv(const uint8_t *bytes, size_t len)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; ++i) {
        hash ^= bytes[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static void reseal(uint8_t bytes[ZAV_SNAPSHOT_BYTES])
{
    put_u64(bytes + TEST_CHECKSUM_OFF, test_fnv(bytes, TEST_CHECKSUM_OFF));
}

static void fill_root(uint8_t root[ZAV_ROOT_BYTES], uint8_t marker)
{
    memset(root, 0, ZAV_ROOT_BYTES);
    root[0] = marker;
    root[31] = (uint8_t)(0xffu - marker);
}

static bool all_zero(const void *object, size_t len)
{
    const uint8_t *bytes = object;
    for (size_t i = 0; i < len; ++i) {
        if (bytes[i] != 0)
            return false;
    }
    return true;
}

static void make_custom(struct zav_avatar *avatar)
{
    uint8_t id[ZAV_ROOT_BYTES];
    uint8_t root[ZAV_ROOT_BYTES];
    uint64_t before;
    const double palette[ZAV_PALETTE_COLORS][ZAV_RGB_COMPONENTS] = {
        {0.82, 0.11, 0.05}, {0.07, 0.33, 0.91}, {0.15, 0.72, 0.26}
    };
    fill_root(id, 42);
    assert(zav_init(avatar, id, "Rin Nova", 1.72, 7, 20.0));
    assert(zav_set_appearance(avatar, 1.1, 0.95, 1.05, palette));
    assert(zav_move(avatar, -3, 2, 9, 12.5, 64.0, -8.25, 1.25, ZAV_RUN));
    fill_root(root, 1);
    assert(zav_inv_add(avatar, root, 4, 2.5));
    fill_root(root, 2);
    assert(zav_inv_add(avatar, root, 3, 1.25));
    assert(zav_inv_equip(avatar, 0, 5u));
    fill_root(root, 1);
    assert(zav_inv_add(avatar, root, 2, 2.5));
    assert(zav_inv_remove(avatar, 0, 1));
    fill_root(root, 3);
    assert(zav_inv_add(avatar, root, 1, 3.75));
    before = zav_state_hash(avatar);
    fill_root(root, 4);
    assert(!zav_inv_add(avatar, root, 1, 0.25));
    assert(zav_state_hash(avatar) == before && avatar->revision == 8);
}

static void assert_descriptor_equal(const struct zav_avatar *a,
                                    const struct zav_avatar *b)
{
    assert(memcmp(a->avatar_id, b->avatar_id, ZAV_ROOT_BYTES) == 0);
    assert(memcmp(a->name, b->name, ZAV_NAME_CAP) == 0);
    assert(bits_of(a->height_m) == bits_of(b->height_m));
    assert(a->skeleton_preset_id == b->skeleton_preset_id);
    assert(bits_of(a->head_ratio) == bits_of(b->head_ratio));
    assert(bits_of(a->torso_ratio) == bits_of(b->torso_ratio));
    assert(bits_of(a->limb_ratio) == bits_of(b->limb_ratio));
    for (size_t i = 0; i < ZAV_PALETTE_COLORS; ++i) {
        for (size_t j = 0; j < ZAV_RGB_COMPONENTS; ++j)
            assert(bits_of(a->palette_rgb[i][j])
                   == bits_of(b->palette_rgb[i][j]));
    }
}

static void assert_transform_equal(const struct zav_avatar *a,
                                   const struct zav_avatar *b)
{
    assert(a->sx == b->sx && a->sy == b->sy && a->sz == b->sz);
    assert(bits_of(a->x) == bits_of(b->x));
    assert(bits_of(a->y) == bits_of(b->y));
    assert(bits_of(a->z) == bits_of(b->z));
    assert(bits_of(a->yaw_rad) == bits_of(b->yaw_rad));
    assert(a->posture == b->posture && a->revision == b->revision);
    assert(bits_of(a->max_carry_mass_kg) == bits_of(b->max_carry_mass_kg));
    assert(a->authority_verified == b->authority_verified);
}

static void assert_items_equal(const struct zav_avatar *a,
                               const struct zav_avatar *b)
{
    assert(a->item_count == b->item_count);
    for (size_t i = 0; i < ZAV_SLOT_LIMIT; ++i) {
        assert(memcmp(a->items[i].design_root, b->items[i].design_root,
                      ZAV_ROOT_BYTES) == 0);
        assert(a->items[i].quantity == b->items[i].quantity);
        assert(bits_of(a->items[i].mass_kg) == bits_of(b->items[i].mass_kg));
        assert(a->items[i].equipped_mask == b->items[i].equipped_mask);
    }
}

static void assert_avatars_equal(const struct zav_avatar *a,
                                 const struct zav_avatar *b)
{
    assert_descriptor_equal(a, b);
    assert_transform_equal(a, b);
    assert_items_equal(a, b);
}

static void expect_decode_failure(const uint8_t *bytes, size_t len)
{
    struct zav_avatar out;
    memset(&out, 0xa5, sizeof out);
    assert(!zav_decode_snapshot(&out, bytes, len));
    assert(all_zero(&out, sizeof out));
}

static void expect_encode_failure(const struct zav_avatar *avatar)
{
    uint8_t out[ZAV_SNAPSHOT_BYTES];
    memset(out, 0xa5, sizeof out);
    assert(zav_encode_snapshot(avatar, out, sizeof out) == 0);
    assert(all_zero(out, sizeof out));
    assert(zav_state_hash(avatar) == 0);
}
