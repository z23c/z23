/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcompress/zcompress.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

enum { ZCOMP_DEMO_CAP = 8192 };

static size_t fill_repeat(uint8_t *dst, size_t cap, const char *unit) {
    size_t u = strlen(unit);
    size_t o = 0;
    if (u == 0) return 0;
    while (o + u <= cap) {
        memcpy(dst + o, unit, u);
        o += u;
    }
    return o;
}

static double mb_per_s(size_t bytes, int iters, clock_t a, clock_t b) {
    double sec = (double)(b - a) / (double)CLOCKS_PER_SEC;
    if (sec <= 0.0) return 0.0;
    return ((double)bytes * (double)iters) / (1024.0 * 1024.0) / sec;
}

static int show_one(const char *name, const uint8_t *src, size_t n) {
    uint8_t frame[ZCOMP_FRAME_BYTES + ZCOMP_DEMO_CAP];
    uint8_t back[ZCOMP_DEMO_CAP];
    size_t fn = 0;
    size_t bn = 0;
    uint16_t flags;
    clock_t t0;
    clock_t t1;
    int i;
    int rc = zcomp_frame_encode(src, n, frame, sizeof frame, &fn, 0);
    const int reps = 200;
    if (rc) {
        fprintf(stderr, "zcompress: %s encode failed (%d)\n", name, rc);
        return 1;
    }
    rc = zcomp_frame_decode(frame, fn, back, sizeof back, &bn);
    if (rc || bn != n || (n && memcmp(src, back, n) != 0)) {
        fprintf(stderr, "zcompress: %s roundtrip failed\n", name);
        return 1;
    }
    t0 = clock();
    for (i = 0; i < reps; i++) {
        rc = zcomp_frame_encode(src, n, frame, sizeof frame, &fn, 0);
        if (rc) return 1;
    }
    t1 = clock();
    flags = (uint16_t)(frame[2] | ((uint16_t)frame[3] << 8));
    printf("%s raw=%llu frame=%llu payload=%llu ratio_pct=%.2f flags=%u "
           "mb_s=%.2f fnv=%016llx\n",
           name, (unsigned long long)n, (unsigned long long)fn,
           (unsigned long long)(fn - ZCOMP_FRAME_BYTES),
           n ? (100.0 * (double)(fn - ZCOMP_FRAME_BYTES) / (double)n) : 100.0,
           (unsigned)flags, mb_per_s(n, reps, t0, t1),
           (unsigned long long)zcomp_fnv1a64(src, n));
    return 0;
}

int main(void) {
    uint8_t snap[ZCOMP_DEMO_CAP];
    uint8_t json[ZCOMP_DEMO_CAP];
    size_t ns;
    size_t nj;
    ns = fill_repeat(snap, 4096,
                     "unit id=07 hp=100 x=12 y=40 team=blue state=idle\n");
    nj = fill_repeat(json, 4096,
                     "{\"id\":7,\"hp\":100,\"pos\":[12,40],\"team\":\"blue\"}");
    if (show_one("game_snapshot", snap, ns)) return 1;
    if (show_one("json_records", json, nj)) return 1;
    if (fflush(stdout) != 0) {
        fprintf(stderr, "zcompress: could not flush stdout\n");
        return 1;
    }
    return 0;
}
