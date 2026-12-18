/* SPDX-License-Identifier: Apache-2.0 */
static void test_frame_ceiling(void) {
    uint8_t buf[128];
    struct zreplay_recorder rec;
    struct zreplay_input in;
    uint32_t n = 0;
    int rc;
    in.buttons = 1;
    in.axis_x = 2;
    in.axis_y = 3;
    rc = zreplay_recorder_init(&rec, buf, 128, 60, 1, 0);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rec.frames = UINT32_MAX;
    rc = zreplay_recorder_tick(&rec, &in, 9);
    expect_line(rc == ZREPLAY_ERR_NOSPACE, __LINE__);
    rc = zreplay_recorder_tick(&rec, &in, 9);
    expect_line(rc == ZREPLAY_ERR_NOSPACE, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_ERR_NOSPACE, __LINE__);
    expect_line(n == 0, __LINE__);
}

static void test_key_integrity(void) {
    uint8_t buf[512];
    struct zreplay_recorder rec;
    struct zreplay_info info;
    uint32_t n = 0;
    uint32_t key_at = 0;
    int rc;
    rec.buf = buf;
    rec.cap = 512;
    rc = record_span(&rec, 8, 0, 4);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    key_at = (uint32_t)ZREPLAY_HEADER_BYTES + 17u + 33u;
    expect_line(key_at + 13u < n, __LINE__);
    expect_line(buf[key_at] == 4u, __LINE__);
    buf[key_at + 12] ^= 0x5Au;
    reseal(buf, n);
    rc = zreplay_validate_stream(buf, n, &info);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
    buf[key_at + 12] ^= 0x5Au;
    poke_u32_at(buf + 20, 2u);
    reseal(buf, n);
    rc = zreplay_validate_stream(buf, n, &info);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
    poke_u32_at(buf + 20, 0u);
    reseal(buf, n);
    rc = zreplay_validate_stream(buf, n, &info);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
    poke_u32_at(buf + 20, 4u);
    reseal(buf, n);
    rc = zreplay_validate_stream(buf, n, &info);
    expect_line(rc == ZREPLAY_OK, __LINE__);
}

static void test_atomic_nospace(void) {
    uint8_t buf[128];
    struct zreplay_recorder rec;
    struct zreplay_input in;
    uint32_t n = 7;
    uint32_t cap = (uint32_t)ZREPLAY_HEADER_BYTES + 17u + 12u;
    int rc;
    in.buttons = 1;
    in.axis_x = 1;
    in.axis_y = 1;
    rc = zreplay_recorder_init(&rec, buf, cap, 60, 3, 1);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_tick(&rec, &in, 11);
    expect_line(rc == ZREPLAY_ERR_NOSPACE, __LINE__);
    rec.cap = 128;
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_ERR_NOSPACE, __LINE__);
    expect_line(n == 7, __LINE__);
    rc = zreplay_recorder_init(&rec, buf, (uint32_t)ZREPLAY_HEADER_BYTES, 60, 3, 0);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_marker(&rec, 4);
    expect_line(rc == ZREPLAY_ERR_NOSPACE, __LINE__);
    rec.cap = 128;
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_ERR_NOSPACE, __LINE__);
}

static void test_run_boundary(void) {
    uint8_t buf[256];
    struct zreplay_recorder rec;
    struct zreplay_player player;
    struct zreplay_frame fr;
    struct zreplay_info info;
    uint32_t n = 0;
    uint32_t i = 0;
    int rc;
    rec.buf = buf;
    rec.cap = 256;
    rc = record_span(&rec, 255, 1, 0);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(n == (uint32_t)ZREPLAY_HEADER_BYTES + 18u, __LINE__);
    expect_line(buf[ZREPLAY_HEADER_BYTES] == 2u, __LINE__);
    expect_line(buf[ZREPLAY_HEADER_BYTES + 1] == 255u, __LINE__);
    rc = zreplay_validate_stream(buf, n, &info);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(info.frame_count == 255u, __LINE__);
    rc = zreplay_player_open(&player, buf, n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    while (i < 255u) {
        rc = zreplay_player_step(&player, &fr);
        expect_line(rc == ZREPLAY_OK, __LINE__);
        expect_line(fr.tick == i, __LINE__);
        expect_line(fr.axis_x == 4, __LINE__);
        i++;
    }
    rc = zreplay_player_step(&player, &fr);
    expect_line(rc == ZREPLAY_END, __LINE__);
    rec.buf = buf;
    rec.cap = 256;
    rc = record_span(&rec, 256, 1, 0);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(n == (uint32_t)ZREPLAY_HEADER_BYTES + 18u + 11u, __LINE__);
    expect_line(buf[ZREPLAY_HEADER_BYTES] == 2u, __LINE__);
    expect_line(buf[ZREPLAY_HEADER_BYTES + 1] == 255u, __LINE__);
    expect_line(buf[ZREPLAY_HEADER_BYTES + 18] == 3u, __LINE__);
    rc = zreplay_validate_stream(buf, n, &info);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(info.frame_count == 256u, __LINE__);
}

static void shift_right(uint8_t *buf, uint32_t n, uint32_t at, uint32_t add) {
    uint32_t i = n;
    while (i > at) {
        i--;
        buf[i + add] = buf[i];
    }
}

static void test_dup_key_hides_missing(void) {
    uint8_t buf[512];
    uint8_t key[13];
    struct zreplay_recorder rec;
    struct zreplay_info info;
    uint32_t n = 0;
    uint32_t i = 0;
    int rc;
    rec.buf = buf;
    rec.cap = 512;
    rc = record_span(&rec, 8, 0, 4);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(buf[n - 13u] == 4u, __LINE__);
    i = (uint32_t)ZREPLAY_HEADER_BYTES;
    while (i + 13u < n && buf[i] != 4u) {
        i++;
    }
    expect_line(buf[i] == 4u, __LINE__);
    {
        uint32_t k = 0;
        while (k < 13u) {
            key[k] = buf[i + k];
            k++;
        }
    }
    shift_right(buf, n, i + 13u, 13u);
    {
        uint32_t k = 0;
        while (k < 13u) {
            buf[i + 13u + k] = key[k];
            k++;
        }
    }
    reseal(buf, n);
    rc = zreplay_validate_stream(buf, n, &info);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
}

static void test_seek_rejects_trailing_key(void) {
    uint8_t buf[512];
    struct zreplay_recorder rec;
    struct zreplay_player player;
    struct zreplay_frame fr;
    uint32_t n = 0;
    int rc;
    rec.buf = buf;
    rec.cap = 512;
    rc = record_span(&rec, 8, 0, 4);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_player_open(&player, buf, n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(buf[n - 13u] == 4u, __LINE__);
    buf[n - 1u] ^= 0x5Au;
    rc = zreplay_player_seek_keyframe(&player, 0, &fr);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
}

static void test_decoder_tick_ceiling(void) {
    uint8_t buf[256];
    struct zreplay_recorder rec;
    struct zreplay_player player;
    struct zreplay_frame fr;
    uint32_t n = 0;
    int rc;
    rec.buf = buf;
    rec.cap = 256;
    rc = record_span(&rec, 1, 1, 0);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_player_open(&player, buf, n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    player.tick = UINT32_MAX;
    player.frame_count = UINT32_MAX;
    rc = zreplay_player_step(&player, &fr);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
}

static void test_trunc_key(void) {
    uint8_t buf[512];
    struct zreplay_recorder rec;
    struct zreplay_info info;
    uint32_t n = 0;
    int rc;
    rec.buf = buf;
    rec.cap = 512;
    rc = record_span(&rec, 4, 0, 4);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(n > (uint32_t)ZREPLAY_HEADER_BYTES + 13u, __LINE__);
    expect_line(buf[n - 13u] == 4u, __LINE__);
    n -= 13u;
    poke_u32_at(buf + 24, n - (uint32_t)ZREPLAY_HEADER_BYTES);
    reseal(buf, n);
    rc = zreplay_validate_stream(buf, n, &info);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
}
