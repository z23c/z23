/* SPDX-License-Identifier: Apache-2.0 */
static int g_fail;

static uint64_t test_fnv(const uint8_t *p, uint32_t n, uint64_t h) {
    uint32_t i = 0;
    while (i < n) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ull;
        i++;
    }
    return h;
}

static void reseal(uint8_t *buf, uint32_t len) {
    uint64_t h = test_fnv(buf, 28, 14695981039346656037ull);
    uint32_t i = 0;
    if (len > (uint32_t)ZREPLAY_HEADER_BYTES) {
        h = test_fnv(buf + ZREPLAY_HEADER_BYTES, len - (uint32_t)ZREPLAY_HEADER_BYTES, h);
    }
    while (i < 8) {
        buf[28 + i] = (uint8_t)(h >> (8 * i));
        i++;
    }
}

static void poke_u32_at(uint8_t *b, uint32_t v) {
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16);
    b[3] = (uint8_t)(v >> 24);
}

static void memset_rec(struct zreplay_recorder *rec, uint8_t *buf) {
    rec->buf = buf;
    rec->cap = 1024;
}

static void expect_line(int cond, int line) {
    if (cond) {
        return;
    }
    fprintf(stderr, "FAIL line %d\n", line);
    g_fail = 1;
}

static int record_span(struct zreplay_recorder *rec, uint32_t n, int same,
                       uint32_t every) {
    uint8_t *storage = rec->buf;
    uint32_t cap = rec->cap;
    uint32_t i = 0;
    int rc = zreplay_recorder_init(rec, storage, cap, 60, 0x51EDu, every);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    while (i < n) {
        struct zreplay_input in;
        in.buttons = 0x11u;
        in.axis_y = 2;
        if (same) {
            in.axis_x = 4;
        } else {
            in.axis_x = (int16_t)i;
        }
        rc = zreplay_recorder_tick(rec, &in, 1000ull + (same ? 0ull : i));
        if (rc != ZREPLAY_OK) {
            return rc;
        }
        i++;
    }
    return ZREPLAY_OK;
}

static int observe_match(void *ctx, uint32_t tick, const struct zreplay_input *in,
                         uint64_t *state_hash) {
    const uint64_t *bad = ctx;
    (void)in;
    if (bad != NULL && tick == (uint32_t)*bad) {
        *state_hash = 1;
        return 0;
    }
    *state_hash = 1000ull + tick;
    return 0;
}

static int observe_same(void *ctx, uint32_t tick, const struct zreplay_input *in,
                        uint64_t *state_hash) {
    (void)ctx;
    (void)tick;
    (void)in;
    *state_hash = 1000ull;
    return 0;
}

static void test_roundtrip(void) {
    uint8_t buf[1024];
    struct zreplay_recorder rec;
    struct zreplay_player player;
    struct zreplay_frame fr;
    struct zreplay_info info;
    uint32_t n = 0;
    uint32_t i = 0;
    int rc;
    memset_rec(&rec, buf);
    rc = record_span(&rec, 8, 0, 4);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_validate_stream(buf, n, &info);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(info.frame_count == 8, __LINE__);
    expect_line(info.tick_rate == 60, __LINE__);
    expect_line(info.seed == 0x51EDu, __LINE__);
    expect_line(info.keyframe_every == 4, __LINE__);
    rc = zreplay_player_open(&player, buf, n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    while (i < 8) {
        rc = zreplay_player_step(&player, &fr);
        expect_line(rc == ZREPLAY_OK, __LINE__);
        expect_line(fr.tick == i, __LINE__);
        expect_line(fr.axis_x == (int16_t)i, __LINE__);
        expect_line(fr.buttons == 0x11u, __LINE__);
        expect_line(fr.state_hash == 1000ull + i, __LINE__);
        i++;
    }
    rc = zreplay_player_step(&player, &fr);
    expect_line(rc == ZREPLAY_END, __LINE__);
    rc = zreplay_player_seek_keyframe(&player, 0, &fr);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(fr.tick == 3, __LINE__);
    expect_line(fr.at_keyframe == 1, __LINE__);
    expect_line(fr.key_hash == fr.state_hash, __LINE__);
    rc = zreplay_player_seek_keyframe(&player, 1, &fr);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(fr.tick == 7, __LINE__);
    rc = zreplay_player_scrub(&player, 2, &fr);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(fr.tick == 2, __LINE__);
    expect_line(fr.axis_x == 2, __LINE__);
    rc = zreplay_player_set_speed(&player, 4);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_player_scrub(&player, 0, &fr);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_player_step(&player, &fr);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(fr.tick == 4, __LINE__);
}

static void test_compress(void) {
    uint8_t buf[1024];
    struct zreplay_recorder rec;
    uint32_t n = 0;
    int rc;
    rec.buf = buf;
    rec.cap = 1024;
    rc = record_span(&rec, 16, 1, 0);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(n < 80, __LINE__);
    rec.buf = buf;
    rec.cap = 1024;
    rc = record_span(&rec, 8, 0, 0);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(n < (uint32_t)ZREPLAY_HEADER_BYTES + 8u * 17u, __LINE__);
}

static void test_marker_and_desync(void) {
    uint8_t buf[1024];
    struct zreplay_recorder rec;
    struct zreplay_player player;
    struct zreplay_frame fr;
    struct zreplay_input in;
    uint32_t n = 0;
    uint32_t diverge = 99;
    uint64_t bad = 5;
    uint32_t i = 0;
    int rc;
    rc = zreplay_recorder_init(&rec, buf, 1024, 30, 7, 4);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    while (i < 8) {
        in.buttons = 3;
        in.axis_x = 0;
        in.axis_y = (int16_t)i;
        rc = zreplay_recorder_tick(&rec, &in, 1000ull + i);
        expect_line(rc == ZREPLAY_OK, __LINE__);
        if (i == 2) {
            rc = zreplay_recorder_marker(&rec, 9);
            expect_line(rc == ZREPLAY_OK, __LINE__);
        }
        i++;
    }
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_player_open(&player, buf, n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_player_scrub(&player, 2, &fr);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(fr.marker == 9, __LINE__);
    rc = zreplay_player_scrub(&player, 1, &fr);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(fr.marker == 0, __LINE__);
    rc = zreplay_verify_checksum(buf, n, observe_match, NULL, &diverge);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    diverge = 99;
    rc = zreplay_verify_checksum(buf, n, observe_match, &bad, &diverge);
    expect_line(rc == ZREPLAY_ERR_DESYNC, __LINE__);
    expect_line(diverge == 5, __LINE__);
}

static void test_errors(void) {
    uint8_t buf[64];
    uint8_t big[256];
    struct zreplay_recorder rec;
    struct zreplay_player player;
    struct zreplay_frame fr;
    struct zreplay_info info;
    uint32_t n = 0;
    int rc;
    expect_line(zreplay_fnv1a64(NULL, 0) == 14695981039346656037ull, __LINE__);
    expect_line(zreplay_fnv1a64("a", 1) != zreplay_fnv1a64(NULL, 0), __LINE__);
    rc = zreplay_recorder_init(NULL, buf, 64, 60, 1, 1);
    expect_line(rc == ZREPLAY_ERR_ARG, __LINE__);
    rc = zreplay_recorder_init(&rec, buf, 8, 60, 1, 1);
    expect_line(rc == ZREPLAY_ERR_NOSPACE, __LINE__);
    rc = zreplay_recorder_init(&rec, buf, 64, 0, 1, 1);
    expect_line(rc == ZREPLAY_ERR_ARG, __LINE__);
    rc = zreplay_recorder_init(&rec, big, 256, 60, 1, 0);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_validate_stream(big, n, &info);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    expect_line(info.frame_count == 0, __LINE__);
    big[0] ^= 0xFFu;
    rc = zreplay_validate_stream(big, n, &info);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
    big[0] ^= 0xFFu;
    rc = zreplay_recorder_init(&rec, big, 256, 60, 1, 0);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    {
        struct zreplay_input in;
        in.buttons = 1;
        in.axis_x = 1;
        in.axis_y = 1;
        rc = zreplay_recorder_tick(&rec, &in, 5);
        expect_line(rc == ZREPLAY_OK, __LINE__);
    }
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    big[ZREPLAY_HEADER_BYTES + 4] ^= 0x1u;
    rc = zreplay_validate_stream(big, n, NULL);
    expect_line(rc == ZREPLAY_ERR_DIGEST, __LINE__);
    big[ZREPLAY_HEADER_BYTES + 4] ^= 0x1u;
    big[ZREPLAY_HEADER_BYTES] = 0x7Fu;
    reseal(big, n);
    rc = zreplay_validate_stream(big, n, NULL);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
    rc = zreplay_validate_stream(big, 4, &info);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
    rc = zreplay_player_open(&player, big, n);
    expect_line(rc == ZREPLAY_ERR_FORMAT, __LINE__);
    big[ZREPLAY_HEADER_BYTES] = (uint8_t)1;
    reseal(big, n);
    rc = zreplay_player_open(&player, big, n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_player_set_speed(&player, 0);
    expect_line(rc == ZREPLAY_ERR_ARG, __LINE__);
    rc = zreplay_player_set_speed(&player, 17);
    expect_line(rc == ZREPLAY_ERR_ARG, __LINE__);
    rc = zreplay_player_set_speed(&player, 16);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_player_scrub(NULL, 0, &fr);
    expect_line(rc == ZREPLAY_ERR_ARG, __LINE__);
    (void)observe_same;
}

static void test_same_verify(void) {
    uint8_t buf[512];
    struct zreplay_recorder rec;
    uint32_t n = 0;
    uint32_t diverge = 0;
    int rc;
    rec.buf = buf;
    rec.cap = 512;
    rc = record_span(&rec, 6, 1, 3);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_recorder_finish(&rec, &n);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_verify_checksum(buf, n, observe_same, NULL, &diverge);
    expect_line(rc == ZREPLAY_OK, __LINE__);
    rc = zreplay_player_seek_keyframe(&(struct zreplay_player){0}, 3, NULL);
    expect_line(rc == ZREPLAY_ERR_ARG, __LINE__);
}
