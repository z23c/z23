/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zasset/zasset.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static int fail(const char *msg)
{
    fprintf(stderr, "zasset: %s\n", msg);
    return 1;
}

static long elapsed_ms(clock_t a, clock_t b)
{
    return (long)((1000ull * (unsigned long long)(b - a)) / (unsigned long long)CLOCKS_PER_SEC);
}

static int self_qoi(void)
{
    enum { W = 256, H = 256, N = 8 };
    static uint8_t px[W * H * 4];
    static uint8_t enc[W * H * 5 + 64];
    static uint8_t dec[W * H * 4];
    struct zasset_qoi_info info;
    clock_t t0, t1;
    size_t elen = 0;
    uint32_t y, x;
    int i;
    long enc_ms, dec_ms;
    unsigned ratio;
    memset(&info, 0x5a, sizeof info);
    for (y = 0; y < H; y++) {
        for (x = 0; x < W; x++) {
            uint8_t *p = px + ((size_t)y * W + x) * 4u;
            uint8_t band = (uint8_t)((x / 16u) * 20u);
            p[0] = band;
            p[1] = (uint8_t)(band + (uint8_t)(y & 1u));
            p[2] = 80;
            p[3] = 255;
        }
    }
    if (zasset_qoi_encode(px, 0, 1, 4, 0, enc, sizeof enc, &elen) == ZASSET_OK)
        return fail("zero dimension accepted");
    t0 = clock();
    for (i = 0; i < N; i++) {
        if (zasset_qoi_encode(px, W, H, 4, 0, enc, sizeof enc, &elen))
            return fail("encode");
    }
    t1 = clock();
    enc_ms = elapsed_ms(t0, t1);
    t0 = clock();
    for (i = 0; i < N; i++) {
        if (zasset_qoi_decode(enc, elen, dec, sizeof dec, &info))
            return fail("decode");
    }
    t1 = clock();
    dec_ms = elapsed_ms(t0, t1);
    if (memcmp(px, dec, sizeof px) != 0) return fail("roundtrip");
    if (info.width != W || info.channels != 4) return fail("info");
    ratio = (unsigned)((elen * 100u) / sizeof px);
    if (ratio >= 50u) return fail("ratio");
    printf("qoi 256x256 reps=%d encode_ms=%ld decode_ms=%ld ratio_pct=%u bytes=%u\n",
           N, enc_ms, dec_ms, ratio, (unsigned)elen);
    return 0;
}

static int self_quest(void)
{
    struct zquest_log log;
    uint32_t id = 0, boss = 0;
    if (zquest_init(&log) || zquest_add(&log, 2, 0, 5, &id) ||
        zquest_add(&log, 1, 1ull, 7, &boss))
        return fail("quest add");
    if (zquest_advance(&log, boss, 1) != ZASSET_ERR_PREREQ) return fail("prereq");
    if (zquest_advance(&log, id, 2) || log.xp != 5) return fail("xp");
    if (zquest_advance(&log, boss, 1) || log.xp != 12) return fail("xp sum");
    return 0;
}

static int self_store_build(void)
{
    struct zasset_slot slots[2];
    uint8_t arena[32];
    struct zasset_store store;
    uint8_t cells[27];
    uint8_t seen[27];
    uint32_t queue[27];
    struct zbuild_grid grid;
    uint32_t floating = 0, asset = 0;
    if (zasset_store_init(&store, slots, 2, arena, 16, sizeof arena, 16))
        return fail("store");
    if (zasset_put(&store, "stone", 5, &asset)) return fail("put");
    if (zasset_release(&store, asset) || zasset_unload(&store, asset))
        return fail("unload");
    if (zbuild_init(&grid, cells, 27, 3, 3, 3)) return fail("grid");
    if (zbuild_place(&grid, 1, 0, 1, 1) || zbuild_place(&grid, 1, 1, 1, 1))
        return fail("place");
    if (zbuild_remove(&grid, 1, 0, 1)) return fail("remove");
    if (zbuild_count_unsupported(&grid, queue, 27, seen, 27, &floating) ||
        floating != 1)
        return fail("floating");
    return 0;
}

static int selftest(void)
{
    int rc = self_qoi();
    if (rc) return rc;
    rc = self_quest();
    if (rc) return rc;
    return self_store_build();
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0) return selftest();
    fprintf(stderr, "usage: zasset selftest\n");
    return 2;
}
