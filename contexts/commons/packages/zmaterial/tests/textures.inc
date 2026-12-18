/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
static void test_checker(void)
{
    const uint8_t a[4] = {10u, 20u, 30u, 40u};
    const uint8_t b[4] = {200u, 210u, 220u, 230u};
    uint8_t rgba[4u * 4u * 4u];
    assert(zmat_tex_checker(4, 4, 2, 0, a, b, rgba));
    for (uint32_t y = 0; y < 4; ++y)
        for (uint32_t x = 0; x < 4; ++x) {
            const uint8_t *expected = ((x / 2u + y / 2u) & 1u) ? b : a;
            assert(memcmp(rgba + 4u * (y * 4u + x), expected, 4) == 0);
        }
    assert(zmat_tex_checker(1, 1, 1, 1, a, b, rgba));
    assert(memcmp(rgba, b, 4) == 0);
}

static void test_value_noise(void)
{
    uint8_t a[8u * 8u * 4u];
    uint8_t b[8u * 8u * 4u];
    assert(zmat_tex_value_noise(8, 8, 3, 42u, a));
    assert(zmat_tex_value_noise(8, 8, 3, 42u, b));
    assert(memcmp(a, b, sizeof a) == 0);
    assert(zmat_tex_value_noise(8, 8, 3, 43u, b));
    assert(memcmp(a, b, sizeof a) != 0);
    for (size_t i = 3; i < sizeof a; i += 4)
        assert(a[i] == 255u);
    assert(zmat_tex_value_noise(1, 1, 1, 42u, a));
    assert(a[0] == a[1] && a[1] == a[2]);
}

static void test_brick(void)
{
    const uint8_t brick[4] = {100u, 50u, 20u, 200u};
    const uint8_t mortar[4] = {10u, 10u, 10u, 255u};
    uint8_t a[8u * 8u * 4u];
    uint8_t b[8u * 8u * 4u];
    assert(zmat_tex_brick(8, 8, 4, 4, 1, 7u, brick, mortar, a));
    assert(zmat_tex_brick(8, 8, 4, 4, 1, 7u, brick, mortar, b));
    assert(memcmp(a, b, sizeof a) == 0);
    assert(memcmp(a, mortar, 4) == 0);
    assert(a[4u * (8u + 1u) + 3u] == 200u);
    assert(zmat_tex_brick(8, 8, 4, 4, 1, 8u, brick, mortar, b));
    assert(memcmp(a, b, sizeof a) != 0);
    assert(memcmp(b, mortar, 4) == 0);
}

static void test_wood_grain(void)
{
    uint8_t a[16u * 16u * 4u];
    uint8_t b[16u * 16u * 4u];
    assert(zmat_tex_wood_grain(16, 16, 6, 123u, a));
    assert(zmat_tex_wood_grain(16, 16, 6, 123u, b));
    assert(memcmp(a, b, sizeof a) == 0);
    assert(zmat_tex_wood_grain(16, 16, 6, 124u, b));
    assert(memcmp(a, b, sizeof a) != 0);
    for (size_t i = 3; i < sizeof a; i += 4)
        assert(a[i] == 255u);
}

static void test_texture_bounds(void)
{
    const uint8_t a[4] = {1u, 2u, 3u, 4u};
    const uint8_t b[4] = {5u, 6u, 7u, 8u};
    uint8_t guarded[4u * 4u * 4u + 2u];
    memset(guarded, 0xa5, sizeof guarded);
    assert(zmat_tex_checker(4, 4, 1, 0, a, b, guarded + 1));
    assert(guarded[0] == 0xa5u);
    assert(guarded[sizeof guarded - 1u] == 0xa5u);
    uint8_t pixel[4] = {9u, 9u, 9u, 9u};
    assert(!zmat_tex_checker(1, 1, 0, 0, a, b, pixel));
    assert(!zmat_tex_value_noise(1, 1, 0, 0, pixel));
    assert(!zmat_tex_brick(1, 1, 1, 1, 1, 0, a, b, pixel));
    assert(!zmat_tex_wood_grain(1, 1, 0, 0, pixel));
    assert(!zmat_tex_value_noise(UINT32_MAX, UINT32_MAX, 1, 0, pixel));
    assert(!zmat_tex_checker(1, 1, 1, 0, NULL, b, pixel));
    assert(pixel[0] == 9u && pixel[3] == 9u);
}

static void test_flat_normals(void)
{
    const uint8_t heights[9] = {128u, 128u, 128u, 128u, 128u, 128u,
                                128u, 128u, 128u};
    const uint8_t expected[4] = {128u, 128u, 255u, 255u};
    uint8_t rgba[9u * 4u];
    assert(zmat_height_to_normal(heights, 3, 3, 2.0f, rgba));
    for (size_t i = 0; i < 9; ++i)
        assert(memcmp(rgba + 4u * i, expected, 4) == 0);
}

static void test_slope_normals(void)
{
    const uint8_t x_ramp[9] = {0u, 128u, 255u, 0u, 128u, 255u, 0u, 128u, 255u};
    const uint8_t y_ramp[9] = {0u, 0u, 0u, 128u, 128u, 128u, 255u, 255u, 255u};
    const uint8_t x_reverse[9] = {255u, 128u, 0u, 255u, 128u, 0u, 255u, 128u, 0u};
    const uint8_t y_reverse[9] = {255u, 255u, 255u, 128u, 128u, 128u, 0u, 0u, 0u};
    const uint8_t x_expected[4] = {37u, 128u, 218u, 255u};
    const uint8_t y_expected[4] = {128u, 37u, 218u, 255u};
    const uint8_t x_reverse_expected[4] = {218u, 128u, 218u, 255u};
    const uint8_t y_reverse_expected[4] = {128u, 218u, 218u, 255u};
    const uint8_t flat[4] = {128u, 128u, 255u, 255u};
    uint8_t rgba[9u * 4u];
    assert(zmat_height_to_normal(x_ramp, 3, 3, 1.0f, rgba));
    assert(memcmp(rgba + 4u * 4u, x_expected, 4) == 0);
    assert(zmat_height_to_normal(y_ramp, 3, 3, 1.0f, rgba));
    assert(memcmp(rgba + 4u * 4u, y_expected, 4) == 0);
    assert(zmat_height_to_normal(x_reverse, 3, 3, 1.0f, rgba));
    assert(memcmp(rgba + 4u * 4u, x_reverse_expected, 4) == 0);
    assert(zmat_height_to_normal(y_reverse, 3, 3, 1.0f, rgba));
    assert(memcmp(rgba + 4u * 4u, y_reverse_expected, 4) == 0);
    assert(zmat_height_to_normal(x_ramp, 3, 3, 0.0f, rgba));
    assert(memcmp(rgba + 4u * 4u, flat, 4) == 0);
}

static void test_normal_rejection(void)
{
    const uint8_t height[1] = {100u};
    uint8_t rgba[4] = {9u, 9u, 9u, 9u};
    assert(!zmat_height_to_normal(NULL, 1, 1, 1.0f, rgba));
    assert(!zmat_height_to_normal(height, 0, 1, 1.0f, rgba));
    assert(!zmat_height_to_normal(height, 1, 1, NAN, rgba));
    assert(!zmat_height_to_normal(height, 1, 1, -0.1f, rgba));
    assert(!zmat_height_to_normal(height, 1, 1, 1.0f, NULL));
    assert(rgba[0] == 9u && rgba[3] == 9u);
}
