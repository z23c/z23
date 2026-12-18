/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
static void test_encode_bounded(void)
{
    const uint8_t bin[] = {0x00, 0xab, 0xff};
    char out[7] = {'?', '?', '?', '?', '?', '?', '?'};
    CHECK(zhex_encode_bounded(bin, 3, out, 5) == ZHEX_ERR_SMALL);
    CHECK(memcmp(out, "???????", 7) == 0);
    CHECK(zhex_encode_bounded(bin, 3, out, 6) == ZHEX_OK);
    CHECK(memcmp(out, "00abff?", 7) == 0);
    CHECK(zhex_encode_bounded(bin, SIZE_MAX, out, SIZE_MAX) == ZHEX_ERR_SMALL);
    CHECK(zhex_encode_bounded(bin, SIZE_MAX / 2 + 1, out, SIZE_MAX) == ZHEX_ERR_SMALL);
    CHECK(memcmp(out, "00abff?", 7) == 0);
    CHECK(zhex_encode_bounded(NULL, 1, out, 0) == ZHEX_ERR_NULL);
    CHECK(zhex_encode_bounded(bin, 1, NULL, 0) == ZHEX_ERR_NULL);
    CHECK(zhex_encode_bounded(NULL, 0, NULL, 0) == ZHEX_ERR_NULL);
    CHECK(zhex_encode_bounded(bin, 0, NULL, 0) == ZHEX_ERR_NULL);
    CHECK(zhex_encode_bounded(NULL, 0, out, 0) == ZHEX_OK);
    CHECK(zhex_encode_bounded(bin, 0, out, 0) == ZHEX_OK);
    CHECK(memcmp(out, "00abff?", 7) == 0);
}
