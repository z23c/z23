/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: zdevsdk selftest and 1280x720 capture benchmark. */

#define _POSIX_C_SOURCE 200809L

#include "zdevsdk/zdevsdk.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static uint8_t g_a[1280u * 720u * 4u];
static uint8_t g_b[1280u * 720u * 4u];
static uint8_t g_ppm[1280u * 720u * 3u + 64u];

static uint64_t mono_ms(void)
{
#if defined(_WIN32)
    return 0;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
#endif
}

static int reject_state(const void *state, size_t len, void *ctx)
{
    (void)state;
    (void)len;
    (void)ctx;
    return 1;
}

static int check_capture(void)
{
    const uint8_t px[4] = {1, 2, 3, 4};
    const uint8_t other[4] = {1, 2, 3, 9};
    uint8_t ppm[32];
    size_t n = 0;
    struct zcapture_diff d;
    int rc = zcapture_write_ppm(px, 1, 1, ppm, sizeof ppm, &n);
    if (rc != ZDEVSDK_OK)
        return 1;
    if (n < 11 || ppm[0] != 'P' || ppm[1] != '6')
        return 1;
    rc = zcapture_diff_rgba(px, other, 1, 1, 0, &d);
    if (rc != ZDEVSDK_OK)
        return 1;
    if (d.changed_pixels != 1)
        return 1;
    return 0;
}

static int check_reload_scaffold(void)
{
    uint8_t cur[4] = {9, 9, 9, 9};
    const uint8_t cand[4] = {1, 2, 3, 4};
    char man[128];
    size_t n = 0;
    int rc = zreload_supervised_swap(cur, cand, 4, reject_state, NULL);
    if (rc != ZDEVSDK_ERR_DENIED)
        return 1;
    if (cur[0] != 9)
        return 1;
    rc = zscaffold_validate_spec("app", "owner", ZSCAFFOLD_GAME_2D, 0, man, sizeof man, &n);
    if (rc != ZDEVSDK_OK)
        return 1;
    if (n < 16 || man[0] != '{')
        return 1;
    return 0;
}

static int check_merge_sandbox(void)
{
    const struct zcollab_kv base[] = {{"k", "0"}};
    const struct zcollab_kv ours[] = {{"k", "1"}};
    const struct zcollab_kv theirs[] = {{"k", "2"}};
    struct zcollab_kv merged[2];
    struct zcollab_conflict conf[2];
    size_t mn = 0;
    size_t cn = 0;
    struct zsandbox_budget b;
    int rc = zcollab_merge_kv(base, 1, ours, 1, theirs, 1, merged, 2, &mn, conf, 2, &cn);
    if (rc != ZDEVSDK_OK)
        return 1;
    if (mn != 0 || cn != 1)
        return 1;
    if (strcmp(conf[0].key, "k") != 0)
        return 1;
    memset(&b, 0, sizeof b);
    b.allowed_caps_mask = 1;
    b.max_ops = 1;
    if (zsandbox_check_cap(&b, 2) != ZDEVSDK_ERR_DENIED)
        return 1;
    if (zsandbox_charge_op(&b, 2) != ZDEVSDK_ERR_DENIED)
        return 1;
    if (b.used_ops != 0)
        return 1;
    return 0;
}

static int bench(void)
{
    struct zcapture_diff d;
    size_t n = 0;
    uint64_t t0, t1;
    int rc;
    memset(g_a, 20, sizeof g_a);
    memset(g_b, 20, sizeof g_b);
    g_b[100] = 21;
    t0 = mono_ms();
    rc = zcapture_diff_rgba(g_a, g_b, 1280, 720, 0, &d);
    if (rc == ZDEVSDK_OK)
        rc = zcapture_write_ppm(g_a, 1280, 720, g_ppm, sizeof g_ppm, &n);
    t1 = mono_ms();
    if (rc != ZDEVSDK_OK || d.changed_pixels != 1 || n < 1000u)
        return 1;
    printf("zdevsdk benchmark 1280x720 diff+ppm: %llu ms\n",
           (unsigned long long)(t1 - t0));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "selftest") != 0) {
        fprintf(stderr, "usage: zdevsdk selftest\n");
        return 2;
    }
    if (check_capture() != 0)
        return 1;
    if (check_reload_scaffold() != 0)
        return 1;
    if (check_merge_sandbox() != 0)
        return 1;
    if (bench() != 0) {
        fprintf(stderr, "zdevsdk selftest failed\n");
        return 1;
    }
    printf("zdevsdk selftest ok\n");
    return 0;
}
