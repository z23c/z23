/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zasset/zasset.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static int g_fails;

static void expect(int cond, const char *msg)
{
    if (cond) return;
    fprintf(stderr, "FAIL %s\n", msg);
    g_fails++;
}

static void fill_solid(uint8_t *p, uint32_t n, uint8_t r, uint8_t g, uint8_t b,
                       uint8_t a)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        p[i * 4] = r;
        p[i * 4 + 1] = g;
        p[i * 4 + 2] = b;
        p[i * 4 + 3] = a;
    }
}

static void fill_checker(uint8_t *p, uint32_t w, uint32_t h)
{
    uint32_t y, x;
    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            uint8_t v = ((x ^ y) & 1u) ? 255 : 0;
            uint8_t *px = p + ((size_t)y * w + x) * 4;
            px[0] = v;
            px[1] = v;
            px[2] = v;
            px[3] = 255;
        }
    }
}

static void fill_gradient(uint8_t *p, uint32_t w, uint32_t h)
{
    uint32_t y, x;
    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            uint8_t *px = p + ((size_t)y * w + x) * 4;
            px[0] = (uint8_t)x;
            px[1] = (uint8_t)y;
            px[2] = 32;
            px[3] = 255;
        }
    }
}

static void fill_alpha(uint8_t *p, uint32_t w, uint32_t h)
{
    uint32_t y, x;
    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            uint8_t *px = p + ((size_t)y * w + x) * 4;
            px[0] = 20;
            px[1] = 40;
            px[2] = 60;
            px[3] = (x == 0) ? 128 : 255;
        }
    }
}

static int roundtrip(const uint8_t *px, uint32_t w, uint32_t h, uint8_t *enc,
                     size_t enc_cap, uint8_t *dec, const char *name, int ratio)
{
    size_t elen = 0, raw = (size_t)w * h * 4u;
    struct zasset_qoi_info info;
    memset(&info, 0x5a, sizeof info);
    expect(zasset_qoi_encode(px, w, h, 4, 0, enc, enc_cap, &elen) == ZASSET_OK,
           name);
    expect(elen > 0, "encoded length");
    if (ratio) expect(elen * 2 < raw, name);
    expect(zasset_qoi_decode(enc, elen, dec, raw, &info) == ZASSET_OK, name);
    expect(info.width == w && info.height == h && info.channels == 4, name);
    expect(memcmp(px, dec, raw) == 0, name);
    return (int)elen;
}

static void test_qoi_roundtrip(void)
{
    static uint8_t solid[32 * 32 * 4];
    static uint8_t checker[32 * 32 * 4];
    static uint8_t grad[64 * 64 * 4];
    static uint8_t alpha[32 * 32 * 4];
    static uint8_t enc[64 * 64 * 5 + 64];
    static uint8_t dec[64 * 64 * 4];
    fill_solid(solid, 32 * 32, 10, 20, 30, 255);
    fill_checker(checker, 32, 32);
    fill_gradient(grad, 64, 64);
    fill_alpha(alpha, 32, 32);
    roundtrip(solid, 32, 32, enc, sizeof enc, dec, "solid", 1);
    roundtrip(checker, 32, 32, enc, sizeof enc, dec, "checker", 1);
    roundtrip(grad, 64, 64, enc, sizeof enc, dec, "gradient", 1);
    roundtrip(alpha, 32, 32, enc, sizeof enc, dec, "alpha", 1);
}

static void test_qoi_fail_closed(void)
{
    struct zasset_qoi_info info;
    uint8_t raw[16 * 4];
    uint8_t enc[256];
    uint8_t dec[64];
    size_t elen = 99;
    uint8_t bad[32];
    memset(&info, 0x5a, sizeof info);
    fill_solid(raw, 4, 1, 2, 3, 4);
    expect(zasset_qoi_encode(raw, 0, 4, 4, 0, enc, sizeof enc, &elen) ==
               ZASSET_ERR_ARG,
           "zero dim");
    expect(elen == 99, "out_len unchanged");
    expect(zasset_qoi_encode(raw, 0xffffffffu, 0xffffffffu, 4, 0, enc,
                             sizeof enc, &elen) == ZASSET_ERR_OVERFLOW,
           "encode overflow");
    expect(elen == 99, "overflow len");
    expect(zasset_qoi_encode(raw, 2, 2, 4, 0, enc, sizeof enc, &elen) ==
               ZASSET_OK,
           "tiny encode");
    memset(&info, 0x5a, sizeof info);
    expect(zasset_qoi_decode(enc, 10, dec, sizeof dec, &info) == ZASSET_ERR_ARG,
           "truncated");
    expect(((unsigned char *)&info)[0] == 0x5a, "info intact trunc");
    memset(bad, 0, sizeof bad);
    memcpy(bad, enc, elen < sizeof bad ? elen : sizeof bad);
    bad[0] = 'x';
    if (elen < sizeof bad) memset(bad + elen, 0, sizeof bad - elen);
    memset(&info, 0x5a, sizeof info);
    expect(zasset_qoi_decode(bad, sizeof bad, dec, sizeof dec, &info) ==
               ZASSET_ERR_ARG,
           "bad magic");
    expect(((unsigned char *)&info)[0] == 0x5a, "info intact magic");
    bad[0] = 'q';
    bad[4] = 0xff;
    bad[5] = 0xff;
    bad[6] = 0xff;
    bad[7] = 0xff;
    bad[8] = 0xff;
    bad[9] = 0xff;
    bad[10] = 0xff;
    bad[11] = 0xff;
    memset(&info, 0x5a, sizeof info);
    expect(zasset_qoi_decode(bad, sizeof bad, dec, sizeof dec, &info) ==
               ZASSET_ERR_OVERFLOW,
           "huge dim");
    expect(((unsigned char *)&info)[0] == 0x5a, "info intact huge");
    enc[elen - 1] ^= 0xff;
    memset(&info, 0x5a, sizeof info);
    expect(zasset_qoi_decode(enc, elen, dec, sizeof dec, &info) == ZASSET_ERR_ARG,
           "bad end");
    expect(((unsigned char *)&info)[0] == 0x5a, "info intact end");
}

static void test_store(void)
{
    struct zasset_slot slots[4];
    uint8_t arena[4 * 16];
    struct zasset_store store;
    uint32_t a, b, c, id, n = 0;
    const uint8_t *p;
    char ba[10], bb[10], bc[10];
    memset(ba, 'a', sizeof ba);
    memset(bb, 'b', sizeof bb);
    memset(bc, 'c', sizeof bc);
    expect(zasset_store_init(&store, slots, 4, arena, 16, sizeof arena, 20) ==
               ZASSET_OK,
           "init");
    expect(zasset_put(&store, ba, 10, &a) == ZASSET_OK, "put a");
    expect(zasset_release(&store, a) == ZASSET_OK, "rel a");
    expect(zasset_put(&store, bb, 10, &b) == ZASSET_OK, "put b");
    expect(zasset_release(&store, b) == ZASSET_OK, "rel b");
    expect(zasset_pin(&store, a) == ZASSET_OK, "pin a");
    expect(zasset_put(&store, bc, 10, &c) == ZASSET_OK, "put c evicts b");
    expect(zasset_find(&store, ba, 10, &id) == ZASSET_OK && id == a, "a stays");
    expect(zasset_find(&store, bb, 10, &id) == ZASSET_ERR_STATE, "b evicted");
    expect(zasset_unload(&store, a) == ZASSET_ERR_PINNED, "pinned unload");
    expect(zasset_unpin(&store, a) == ZASSET_OK, "unpin");
    expect(zasset_acquire(&store, a) == ZASSET_OK, "acq");
    expect(zasset_unload(&store, a) == ZASSET_ERR_PINNED, "ref unload");
    expect(zasset_release(&store, a) == ZASSET_OK, "rel ref");
    expect(zasset_depend(&store, c, a) == ZASSET_OK, "c depends a");
    expect(zasset_unload(&store, a) == ZASSET_ERR_PINNED, "dep unload");
    expect(zasset_unload(&store, c) == ZASSET_ERR_PINNED, "c still ref");
    expect(zasset_release(&store, c) == ZASSET_OK, "rel c");
    expect(zasset_unload(&store, c) == ZASSET_OK, "unload dependent");
    expect(zasset_unload(&store, a) == ZASSET_OK, "unload base");
    expect(zasset_put(&store, ba, 10, &a) == ZASSET_OK, "reput");
    p = zasset_get(&store, a, &n);
    expect(p && n == 10 && memcmp(p, ba, 10) == 0, "get bytes");
    expect(slots[a].hash == zasset_fnv1a64(ba, 10), "fnv");
    expect(slots[a].tag == zasset_tag64(ba, 10), "tag");
    expect(zasset_put(&store, ba, 10, &id) == ZASSET_OK && id == a, "dedupe");
    expect(slots[a].refs == 2, "refcount");
}

static void test_store_budget_fail(void)
{
    struct zasset_slot slots[2];
    uint8_t arena[2 * 8];
    struct zasset_store store;
    uint32_t a, b;
    char ba[8], bb[8];
    memset(ba, 1, sizeof ba);
    memset(bb, 2, sizeof bb);
    expect(zasset_store_init(&store, slots, 2, arena, 8, sizeof arena, 8) ==
               ZASSET_OK,
           "budget init");
    expect(zasset_put(&store, ba, 8, &a) == ZASSET_OK, "fit");
    expect(zasset_put(&store, bb, 8, &b) == ZASSET_ERR_FULL, "pinned by ref");
    expect(zasset_find(&store, ba, 8, &a) == ZASSET_OK, "unchanged");
}

static void test_quest(void)
{
    struct zquest_log log;
    uint32_t kill, boss, wide;
    expect(zquest_init(&log) == ZASSET_OK, "qinit");
    expect(zquest_add(&log, 5, 0, 10, &kill) == ZASSET_OK, "add kill");
    expect(zquest_add(&log, 1, 1ull << kill, 25, &boss) == ZASSET_OK, "add boss");
    expect(zquest_advance(&log, boss, 1) == ZASSET_ERR_PREREQ, "gated");
    expect(log.obj[boss].current_count == 0 && log.xp == 0, "no mutate");
    expect(zquest_advance(&log, kill, 3) == ZASSET_OK, "partial");
    expect(log.obj[kill].current_count == 3 && !log.obj[kill].complete, "3");
    expect(zquest_advance(&log, kill, 2) == ZASSET_OK, "done");
    expect(log.obj[kill].complete && log.xp == 10, "xp 10");
    expect(zquest_advance(&log, kill, 1) == ZASSET_ERR_STATE, "no double");
    expect(log.xp == 10, "xp stable");
    expect(zquest_advance(&log, boss, 1) == ZASSET_OK, "boss");
    expect(log.xp == 35 && log.obj[boss].complete, "xp 35");
    expect(zquest_add(&log, UINT32_MAX, 0, 1, &wide) == ZASSET_OK, "wide");
    expect(zquest_advance(&log, wide, 1) == ZASSET_OK, "one");
    expect(zquest_advance(&log, wide, UINT32_MAX) == ZASSET_ERR_OVERFLOW,
           "overflow");
    expect(log.obj[wide].current_count == 1 && !log.obj[wide].complete,
           "overflow intact");
    expect(log.xp == 35, "xp not granted");
}

static void test_build(void)
{
    uint8_t cells[64];
    uint8_t seen[64];
    uint32_t queue[64];
    struct zbuild_grid g;
    uint32_t floating = 99;
    uint64_t c0, c1;
    expect(zbuild_init(&g, cells, 64, 4, 4, 4) == ZASSET_OK, "grid");
    c0 = zbuild_checksum(&g);
    expect(zbuild_place(&g, 0, 2, 0, 1) == ZASSET_ERR_SUPPORT, "float place");
    expect(zbuild_place(&g, 0, 0, 0, 1) == ZASSET_OK, "base");
    expect(zbuild_place(&g, 0, 1, 0, 2) == ZASSET_OK, "mid");
    expect(zbuild_place(&g, 0, 2, 0, 3) == ZASSET_OK, "top");
    expect(zbuild_place(&g, 0, 1, 0, 9) == ZASSET_ERR_OCCUPIED, "overlap");
    expect(zbuild_place(&g, 4, 0, 0, 1) == ZASSET_ERR_BOUNDS, "oob");
    expect(zbuild_count_unsupported(&g, queue, 64, seen, 64, &floating) ==
                   ZASSET_OK &&
               floating == 0,
           "supported");
    c1 = zbuild_checksum(&g);
    expect(c1 != c0 && zbuild_checksum(&g) == c1, "checksum");
    expect(zbuild_remove(&g, 0, 0, 0) == ZASSET_OK, "remove base");
    expect(zbuild_count_unsupported(&g, queue, 64, seen, 64, &floating) ==
                   ZASSET_OK &&
               floating == 2,
           "two floating");
    expect(zbuild_place(&g, 1, 0, 0, 4) == ZASSET_OK, "other base");
    expect(zbuild_count_unsupported(&g, queue, 64, seen, 64, &floating) ==
                   ZASSET_OK &&
               floating == 2,
           "side base stays");
}

static long elapsed_ms(clock_t a, clock_t b)
{
    return (long)((1000ull * (unsigned long long)(b - a)) / (unsigned long long)CLOCKS_PER_SEC);
}

static void bench_qoi(void)
{
    enum { W = 256, H = 256, N = 8 };
    static uint8_t px[W * H * 4];
    static uint8_t enc[W * H * 5 + 64];
    static uint8_t dec[W * H * 4];
    struct zasset_qoi_info info;
    size_t elen = 0, raw = (size_t)W * H * 4u;
    clock_t t0, t1;
    long enc_ms, dec_ms;
    unsigned ratio;
    int i;
    uint32_t y, x;
    for (y = 0; y < H; y++) {
        for (x = 0; x < W; x++) {
            uint8_t *p = px + ((size_t)y * W + x) * 4u;
            uint8_t band = (uint8_t)((x / 16u) * 20u);
            p[0] = band;
            p[1] = (uint8_t)(band + (uint8_t)(y & 1u));
            p[2] = 40;
            p[3] = 255;
        }
    }
    t0 = clock();
    for (i = 0; i < N; i++)
        expect(zasset_qoi_encode(px, W, H, 4, 0, enc, sizeof enc, &elen) ==
                   ZASSET_OK,
               "bench enc");
    t1 = clock();
    enc_ms = elapsed_ms(t0, t1);
    t0 = clock();
    for (i = 0; i < N; i++)
        expect(zasset_qoi_decode(enc, elen, dec, sizeof dec, &info) == ZASSET_OK,
               "bench dec");
    t1 = clock();
    dec_ms = elapsed_ms(t0, t1);
    expect(memcmp(px, dec, raw) == 0, "bench roundtrip");
    ratio = (unsigned)((elen * 100u) / raw);
    expect(ratio < 50u, "bench ratio");
    printf("qoi 256x256 reps=%d encode_ms=%ld decode_ms=%ld ratio_pct=%u bytes=%u\n",
           N, enc_ms, dec_ms, ratio, (unsigned)elen);
}

static int info_frozen(const struct zasset_qoi_info *info)
{
    struct zasset_qoi_info fill;
    memset(&fill, 0x5a, sizeof fill);
    return memcmp(info, &fill, sizeof fill) == 0;
}

static void stamp_hdr(uint8_t *e, uint8_t ch)
{
    memset(e, 0, 32);
    e[0] = 'q';
    e[1] = 'o';
    e[2] = 'i';
    e[3] = 'f';
    e[7] = 1;
    e[11] = 1;
    e[12] = ch;
    e[13] = 0;
}

static void test_qoi_rgb(void)
{
    enum { W = 16, H = 16 };
    uint8_t px[W * H * 3];
    uint8_t enc[W * H * 4 + 64];
    uint8_t dec[W * H * 3];
    struct zasset_qoi_info info;
    size_t elen = 0, raw = sizeof px;
    uint32_t i;
    for (i = 0; i < W * H; i++) {
        px[i * 3] = (uint8_t)(i * 3u);
        px[i * 3 + 1] = (uint8_t)(i * 5u);
        px[i * 3 + 2] = (uint8_t)(i * 7u);
    }
    memset(&info, 0x5a, sizeof info);
    expect(zasset_qoi_encode(px, W, H, 3, 1, enc, sizeof enc, &elen) == ZASSET_OK,
           "rgb enc");
    expect(zasset_qoi_decode(enc, elen, dec, raw, &info) == ZASSET_OK, "rgb dec");
    expect(info.width == W && info.height == H && info.channels == 3 &&
               info.colorspace == 1,
           "rgb info");
    expect(memcmp(px, dec, raw) == 0, "rgb bytes");
}

static void test_qoi_overlong_run(void)
{
    uint8_t enc[32], dec[8];
    struct zasset_qoi_info info;
    stamp_hdr(enc, 3);
    enc[14] = 0xc1;
    enc[22] = 1;
    memset(&info, 0x5a, sizeof info);
    expect(zasset_qoi_decode(enc, 23, dec, sizeof dec, &info) == ZASSET_ERR_ARG,
           "overlong run");
    expect(info_frozen(&info), "overlong info");
}

static void test_qoi_missing_marker(void)
{
    uint8_t enc[32], dec[8];
    struct zasset_qoi_info info;
    stamp_hdr(enc, 3);
    enc[14] = 0xfe;
    enc[15] = 9;
    enc[16] = 8;
    enc[17] = 7;
    memset(&info, 0x5a, sizeof info);
    expect(zasset_qoi_decode(enc, 26, dec, sizeof dec, &info) == ZASSET_ERR_ARG,
           "missing marker");
    expect(info_frozen(&info), "marker info");
}

static void test_qoi_truncated_op(void)
{
    uint8_t enc[32], dec[8];
    struct zasset_qoi_info info;
    stamp_hdr(enc, 4);
    enc[14] = 0xff;
    enc[15] = 1;
    enc[16] = 2;
    enc[23] = 1;
    memset(&info, 0x5a, sizeof info);
    expect(zasset_qoi_decode(enc, 24, dec, sizeof dec, &info) == ZASSET_ERR_ARG,
           "truncated op");
    expect(info_frozen(&info), "trunc op info");
}

static void test_qoi_short_out(void)
{
    uint8_t raw[2 * 2 * 4];
    uint8_t enc[128], dec[16];
    struct zasset_qoi_info info;
    size_t elen = 0;
    fill_solid(raw, 4, 3, 4, 5, 6);
    expect(zasset_qoi_encode(raw, 2, 2, 4, 0, enc, sizeof enc, &elen) == ZASSET_OK,
           "short src");
    memset(&info, 0x5a, sizeof info);
    expect(zasset_qoi_decode(enc, elen, dec, 15, &info) == ZASSET_ERR_FULL,
           "short out");
    expect(info_frozen(&info), "short out info");
}

static void test_empty_asset(void)
{
    struct zasset_slot slots[2];
    uint8_t arena[2 * 4];
    struct zasset_store store;
    uint32_t id = 9, again = 9, n = 7;
    const uint8_t *p;
    expect(zasset_store_init(&store, slots, 2, arena, 4, sizeof arena, 8) ==
               ZASSET_OK,
           "empty init");
    expect(zasset_put(&store, NULL, 0, &id) == ZASSET_OK, "put empty");
    expect(zasset_find(&store, NULL, 0, &again) == ZASSET_OK && again == id,
           "find empty");
    p = zasset_get(&store, id, &n);
    expect(p && n == 0, "get empty");
    expect(zasset_put(&store, NULL, 0, &again) == ZASSET_OK && again == id,
           "dedupe empty");
    expect(slots[id].refs == 2, "empty refs");
}

static void test_dag_and_cascade(void)
{
    struct zasset_slot slots[64];
    uint8_t arena[64];
    struct zasset_store store;
    uint32_t id[64], i;
    uint8_t byte;
    expect(zasset_store_init(&store, slots, 64, arena, 1, 64, 64) == ZASSET_OK,
           "dag init");
    for (i = 0; i < 44; i++) {
        byte = (uint8_t)i;
        expect(zasset_put(&store, &byte, 1, &id[i]) == ZASSET_OK, "dag put");
        expect(zasset_release(&store, id[i]) == ZASSET_OK, "dag rel");
    }
    for (i = 1; i <= 40; i++) {
        expect(zasset_depend(&store, id[0], id[i]) == ZASSET_OK, "fan");
        expect(zasset_depend(&store, id[i], id[41]) == ZASSET_OK, "join a");
        expect(zasset_depend(&store, id[i], id[42]) == ZASSET_OK, "join b");
    }
    expect(zasset_depend(&store, id[0], id[1]) == ZASSET_OK, "dup edge");
    expect(zasset_depend(&store, id[43], id[0]) == ZASSET_OK, "dag not cycle");
    expect(zasset_depend(&store, id[41], id[0]) == ZASSET_ERR_CYCLE, "real cycle");
    expect(zasset_depend(&store, id[0], id[0]) == ZASSET_ERR_ARG, "self");
}

static void test_cascade_evict(void)
{
    struct zasset_slot slots[3];
    uint8_t arena[3 * 16];
    struct zasset_store store;
    uint32_t a, b, c, id;
    uint8_t ba[8], bb[8], bc[16];
    memset(ba, 1, sizeof ba);
    memset(bb, 2, sizeof bb);
    memset(bc, 3, sizeof bc);
    expect(zasset_store_init(&store, slots, 3, arena, 16, sizeof arena, 16) ==
               ZASSET_OK,
           "cas init");
    expect(zasset_put(&store, ba, 8, &a) == ZASSET_OK, "cas a");
    expect(zasset_release(&store, a) == ZASSET_OK, "cas rel a");
    expect(zasset_put(&store, bb, 8, &b) == ZASSET_OK, "cas b");
    expect(zasset_release(&store, b) == ZASSET_OK, "cas rel b");
    expect(zasset_depend(&store, a, b) == ZASSET_OK, "a depends b");
    expect(zasset_put(&store, bc, 16, &c) == ZASSET_OK, "evict chain");
    expect(zasset_find(&store, ba, 8, &id) == ZASSET_ERR_STATE, "a gone");
    expect(zasset_find(&store, bb, 8, &id) == ZASSET_ERR_STATE, "b gone");
    expect(zasset_find(&store, bc, 16, &id) == ZASSET_OK && id == c, "c stays");
}

static void test_clock_rerank(void)
{
    struct zasset_slot slots[3];
    uint8_t arena[3 * 4];
    struct zasset_store store;
    uint32_t a, b, c, n = 0;
    uint8_t ba[1] = {1}, bb[1] = {2}, bc[1] = {3};
    expect(zasset_store_init(&store, slots, 3, arena, 4, sizeof arena, 8) ==
               ZASSET_OK,
           "clk init");
    expect(zasset_put(&store, ba, 1, &a) == ZASSET_OK, "clk a");
    expect(zasset_put(&store, bb, 1, &b) == ZASSET_OK, "clk b");
    expect(zasset_put(&store, bc, 1, &c) == ZASSET_OK, "clk c");
    store.clock = UINT32_MAX;
    slots[a].stamp = 5;
    slots[b].stamp = 9;
    slots[c].stamp = 3;
    expect(zasset_get(&store, b, &n) != NULL, "touch b");
    expect(slots[c].stamp < slots[a].stamp && slots[a].stamp < slots[b].stamp,
           "lru kept");
    expect(slots[c].stamp != 0 && slots[a].stamp != 0, "stamps live");
}

static void test_quest_xp_prereq(void)
{
    struct zquest_log log;
    uint32_t a, b, c;
    uint64_t xp;
    expect(zquest_init(&log) == ZASSET_OK, "xp init");
    expect(zquest_add(&log, 1, 0, 10, &a) == ZASSET_OK, "xp add");
    expect(zquest_add(&log, 1, 1ull << 1, 1, &b) == ZASSET_ERR_ARG, "bit past");
    expect(zquest_add(&log, 1, 1ull << 0, 4, &b) == ZASSET_OK, "bit edge");
    expect(zquest_advance(&log, b, 1) == ZASSET_ERR_PREREQ, "prereq");
    expect(log.obj[b].current_count == 0 && !log.obj[b].complete, "prereq hold");
    xp = UINT64_MAX - 3ull;
    log.xp = xp;
    expect(zquest_advance(&log, a, 1) == ZASSET_ERR_OVERFLOW, "xp overflow");
    expect(log.xp == xp && !log.obj[a].complete && log.obj[a].current_count == 0,
           "xp intact");
    log.xp = 0;
    expect(zquest_advance(&log, a, 1) == ZASSET_OK, "finish a");
    expect(zquest_advance(&log, b, 1) == ZASSET_OK, "finish b");
    expect(zquest_add(&log, 1, 1ull << b, 1, &c) == ZASSET_OK, "next bit");
}

static void test_grid_limits(void)
{
    struct zbuild_grid g;
    uint8_t one = 0, cells[8], seen[8];
    uint32_t queue[8], floating = 42;
    expect(zbuild_init(&g, &one, 1, 65535, 65535, 2) == ZASSET_ERR_OVERFLOW,
           "wh overflow");
    expect(zbuild_init(&g, &one, 1, 1000, 1000, 5000) == ZASSET_ERR_OVERFLOW,
           "vol overflow");
    expect(zbuild_init(&g, cells, 4, 2, 2, 2) == ZASSET_ERR_ARG, "short cells");
    expect(zbuild_init(&g, cells, 8, 2, 2, 2) == ZASSET_OK, "cube");
    expect(zbuild_count_unsupported(&g, queue, 4, seen, 8, &floating) ==
               ZASSET_ERR_ARG,
           "short queue");
    expect(floating == 42, "count intact q");
    expect(zbuild_count_unsupported(&g, queue, 8, seen, 7, &floating) ==
               ZASSET_ERR_ARG,
           "short seen");
    expect(floating == 42, "count intact s");
}

int main(void)
{
    test_qoi_roundtrip();
    test_qoi_fail_closed();
    test_qoi_rgb();
    test_qoi_overlong_run();
    test_qoi_missing_marker();
    test_qoi_truncated_op();
    test_qoi_short_out();
    test_store();
    test_store_budget_fail();
    test_empty_asset();
    test_dag_and_cascade();
    test_cascade_evict();
    test_clock_rerank();
    test_quest();
    test_quest_xp_prereq();
    test_build();
    test_grid_limits();
    bench_qoi();
    if (g_fails) {
        fprintf(stderr, "%d failure(s)\n", g_fails);
        return 1;
    }
    puts("ok");
    return 0;
}
