/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zanimpack/zanimpack.h"

#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#undef NDEBUG
#include <assert.h>

static uint64_t g_dig = UINT64_C(14695981039346656037);

static void mix(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        g_dig ^= p[i];
        g_dig *= UINT64_C(1099511628211);
    }
}

static void mix_u64(uint64_t v)
{
    uint8_t b[8];
    int i;
    for (i = 0; i < 8; i++)
        b[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
    mix(b, 8);
}

static void put_vec(zanimpack_sample *s, int64_t t, double x, double y, double z)
{
    memset(s, 0, sizeof *s);
    s->time_us = t;
    s->v.x = x;
    s->v.y = y;
    s->v.z = z;
    s->q.w = 1.0;
}

static void put_rot(zanimpack_sample *s, int64_t t, double x, double y, double z, double w)
{
    memset(s, 0, sizeof *s);
    s->time_us = t;
    s->q.x = x;
    s->q.y = y;
    s->q.z = z;
    s->q.w = w;
}

static int encode_one(const zanimpack_sample *keys, uint16_t n, uint8_t ch,
                      double eps, int64_t dur, uint8_t *out, size_t cap,
                      size_t *nbyte)
{
    zanimpack_track_in tr;
    zanimpack_clip_in clip;
    memset(&tr, 0, sizeof tr);
    tr.bone = 1;
    tr.channel = ch;
    tr.key_count = n;
    tr.const_eps = eps;
    tr.keys = keys;
    clip.track_count = 1;
    clip.duration_us = dur;
    clip.tracks = &tr;
    return zanimpack_encode(&clip, out, cap, nbyte);
}

static void check_unit(double x, double y, double z, double w)
{
    zanimpack_quat q, u;
    uint8_t b[6];
    double nrm, deg = 0;
    q.x = x;
    q.y = y;
    q.z = z;
    q.w = w;
    assert(zanimpack_quat_pack(&q, b) == ZANIMPACK_OK);
    assert(zanimpack_quat_unpack(b, &u) == ZANIMPACK_OK);
    nrm = u.x * u.x + u.y * u.y + u.z * u.z + u.w * u.w;
    assert(fabs(nrm - 1.0) < 1e-12);
    assert(zanimpack_quat_angle_deg(&q, &u, &deg) == ZANIMPACK_OK);
    assert(deg < 0.02);
}

static void check_grid(double x, double y, double z, double w)
{
    double n2 = x * x + y * y + z * z + w * w;
    double inv = 1.0 / sqrt(n2);
    check_unit(x * inv, y * inv, z * inv, w * inv);
}

static void test_sphere(void)
{
    int ix, iy, iz, iw;
    for (ix = -4; ix <= 4; ix++) {
        for (iy = -4; iy <= 4; iy++) {
            for (iz = -4; iz <= 4; iz++) {
                for (iw = -4; iw <= 4; iw++) {
                    if (ix == 0 && iy == 0 && iz == 0 && iw == 0) continue;
                    check_grid(ix, iy, iz, iw);
                }
            }
        }
    }
}

static void check_axis(int deg, int axis)
{
    double rad = (double)deg * (3.14159265358979323846 / 180.0);
    double h = 0.5 * rad;
    double s = sin(h);
    double c = cos(h);
    double x = 0, y = 0, z = 0;
    if (axis == 0) x = s;
    else if (axis == 1) y = s;
    else z = s;
    check_unit(x, y, z, c);
}

static void test_axes(void)
{
    int deg, axis;
    for (deg = 0; deg < 360; deg += 5) {
        for (axis = 0; axis < 3; axis++)
            check_axis(deg, axis);
    }
}

static double measure(const zanimpack_sample *keys, uint16_t n, uint8_t ch,
                      int64_t dur)
{
    uint8_t buf[2048];
    size_t nb = 0;
    zanimpack_clip_view view;
    uint16_t i;
    double worst = 0;
    assert(encode_one(keys, n, ch, 0.0, dur, buf, sizeof buf, &nb) == ZANIMPACK_OK);
    assert(zanimpack_decode(buf, nb, &view) == ZANIMPACK_OK);
    for (i = 0; i < n; i++) {
        zanimpack_sample s;
        double dx, dy, dz, e;
        assert(zanimpack_eval(&view, 0, keys[i].time_us, &s) == ZANIMPACK_OK);
        dx = s.v.x - keys[i].v.x;
        dy = s.v.y - keys[i].v.y;
        dz = s.v.z - keys[i].v.z;
        e = sqrt(dx * dx + dy * dy + dz * dz);
        if (e > worst) worst = e;
    }
    return worst;
}

static void test_box(double origin, double span, uint8_t ch)
{
    zanimpack_sample k[5];
    double err, cell, bound;
    put_vec(&k[0], 0, origin, origin, origin);
    put_vec(&k[1], 1000, origin + span, origin, origin + span * 0.5);
    put_vec(&k[2], 2000, origin, origin + span, origin);
    put_vec(&k[3], 3000, origin + span, origin + span, origin + span);
    put_vec(&k[4], 4000, origin + span * 0.5, origin + span * 0.25,
            origin + span * 0.75);
    err = measure(k, 5, ch, 4000);
    cell = span / 65535.0;
    bound = 0.5 * sqrt(cell * cell * 3.0);
    assert(err < span * 0.01);
    assert(err <= bound + 1e-4);
}

static void test_const(void)
{
    zanimpack_sample c[64], v[64];
    uint8_t bc[4096], bv[4096];
    size_t nc = 0, nv = 0;
    zanimpack_clip_view view;
    zanimpack_sample s;
    uint16_t i;
    for (i = 0; i < 64; i++) {
        put_vec(&c[i], (int64_t)i * 1000, 3.0, 4.0, 5.0);
        put_vec(&v[i], (int64_t)i * 1000, (double)i, 4.0, 5.0);
    }
    assert(encode_one(c, 64, ZANIMPACK_CH_POS, 1e-9, 63000, bc, sizeof bc, &nc) ==
           ZANIMPACK_OK);
    assert(encode_one(v, 64, ZANIMPACK_CH_POS, 1e-9, 63000, bv, sizeof bv, &nv) ==
           ZANIMPACK_OK);
    assert(zanimpack_decode(bc, nc, &view) == ZANIMPACK_OK);
    assert(view.tracks[0].key_count == 1);
    assert((view.tracks[0].flags & 1u) == 1u);
    assert(nv > nc * 8u);
    assert(zanimpack_eval(&view, 0, 50000, &s) == ZANIMPACK_OK);
    assert(fabs(s.v.x - 3.0) < 1e-9);
    assert(fabs(s.v.y - 4.0) < 1e-9);
    assert(fabs(s.v.z - 5.0) < 1e-9);
    mix(bc, nc);
    mix(bv, nv);
}

static void test_slerp(void)
{
    zanimpack_sample k[2];
    uint8_t buf[256], again[256];
    size_t nb = 0, nb2 = 0;
    zanimpack_clip_view view;
    double prev = -1.0;
    double h = sqrt(0.5);
    int step;
    put_rot(&k[0], 0, 0, 0, 0, 1);
    put_rot(&k[1], 1000000, 0, h, 0, h);
    assert(encode_one(k, 2, ZANIMPACK_CH_ROT, 0.0, 1000000, buf, sizeof buf, &nb) ==
           ZANIMPACK_OK);
    assert(encode_one(k, 2, ZANIMPACK_CH_ROT, 0.0, 1000000, again, sizeof again,
                      &nb2) == ZANIMPACK_OK);
    assert(nb2 == nb);
    assert(memcmp(buf, again, nb) == 0);
    assert(zanimpack_decode(buf, nb, &view) == ZANIMPACK_OK);
    for (step = 0; step <= 20; step++) {
        zanimpack_sample o;
        double deg = 0;
        int64_t t = (int64_t)step * 50000;
        assert(zanimpack_eval(&view, 0, t, &o) == ZANIMPACK_OK);
        assert(zanimpack_quat_angle_deg(&k[0].q, &o.q, &deg) == ZANIMPACK_OK);
        if (step > 0) assert(deg + 1e-3 >= prev);
        if (step > 0) assert(deg - prev < 8.0);
        prev = deg;
    }
    assert(prev > 80.0);
    assert(prev < 100.0);
    mix(buf, nb);
}

static void swap_times(uint8_t *buf)
{
    int i;
    for (i = 0; i < 8; i++) {
        uint8_t t = buf[22 + i];
        buf[22 + i] = buf[36 + i];
        buf[36 + i] = t;
    }
}

static void test_reject(void)
{
    zanimpack_sample k[2];
    uint8_t buf[256], extra[256];
    size_t nb = 0;
    zanimpack_clip_view view;
    zanimpack_quat q, u;
    uint8_t packed[6];
    alignas(64) unsigned char raw[2048];
    zanimpack_sample *keys;
    zanimpack_track_in tr;
    zanimpack_clip_in clip;
    size_t nalias = 0;
    put_rot(&k[0], 0, 0, 0, 0, 1);
    put_rot(&k[1], 1000, 1, 0, 0, 0);
    assert(encode_one(k, 2, ZANIMPACK_CH_ROT, 0.0, 1000, buf, sizeof buf, &nb) ==
           ZANIMPACK_OK);
    assert(zanimpack_decode(buf, 0, &view) == ZANIMPACK_ERR_TRUNC);
    assert(zanimpack_decode(buf, 3, &view) == ZANIMPACK_ERR_TRUNC);
    assert(zanimpack_decode(buf, nb - 1, &view) == ZANIMPACK_ERR_TRUNC);
    assert(zanimpack_decode(NULL, 0, &view) == ZANIMPACK_ERR_TRUNC);
    assert(zanimpack_decode(NULL, 4, &view) == ZANIMPACK_ERR_NULL);
    assert(zanimpack_decode(buf, nb, NULL) == ZANIMPACK_ERR_NULL);
    memcpy(extra, buf, nb);
    extra[nb] = 0;
    assert(zanimpack_decode(extra, nb + 1, &view) == ZANIMPACK_ERR_CORRUPT);
    extra[0] ^= 0xffu;
    assert(zanimpack_decode(extra, nb, &view) == ZANIMPACK_ERR_CORRUPT);
    memcpy(extra, buf, nb);
    extra[4] = 9;
    assert(zanimpack_decode(extra, nb, &view) == ZANIMPACK_ERR_CORRUPT);
    memcpy(extra, buf, nb);
    extra[5] = 1;
    assert(zanimpack_decode(extra, nb, &view) == ZANIMPACK_ERR_CORRUPT);
    memcpy(extra, buf, nb);
    extra[6] = 0xffu;
    extra[7] = 0xffu;
    assert(zanimpack_decode(extra, nb, &view) == ZANIMPACK_ERR_CORRUPT);
    memcpy(extra, buf, nb);
    extra[18] = 9;
    assert(zanimpack_decode(extra, nb, &view) == ZANIMPACK_ERR_CORRUPT);
    memcpy(extra, buf, nb);
    swap_times(extra);
    assert(zanimpack_decode(extra, nb, &view) == ZANIMPACK_ERR_CORRUPT);
    assert(encode_one(k, 2, ZANIMPACK_CH_ROT, 0.0, 1000, buf, 8, &nb) ==
           ZANIMPACK_ERR_SMALL);
    q.x = 0;
    q.y = 0;
    q.z = 0;
    q.w = 1;
    assert(zanimpack_quat_pack(&q, packed) == ZANIMPACK_OK);
    packed[5] = (uint8_t)(packed[5] | 0x80u);
    assert(zanimpack_quat_unpack(packed, &u) == ZANIMPACK_ERR_CORRUPT);
    packed[0] = 3;
    packed[1] = 0;
    packed[2] = 1;
    packed[3] = 0;
    packed[4] = 0;
    packed[5] = 0;
    assert(zanimpack_quat_unpack(packed, &u) == ZANIMPACK_ERR_CORRUPT);
    assert(zanimpack_quat_pack(&q, (uint8_t *)&q) == ZANIMPACK_ERR_ALIAS);
    keys = (zanimpack_sample *)raw;
    put_vec(keys, 0, 1, 2, 3);
    memset(&tr, 0, sizeof tr);
    tr.channel = ZANIMPACK_CH_POS;
    tr.key_count = 1;
    tr.const_eps = 0;
    tr.keys = keys;
    clip.track_count = 1;
    clip.duration_us = 0;
    clip.tracks = &tr;
    assert(zanimpack_encode(&clip, raw, sizeof raw, &nalias) == ZANIMPACK_ERR_ALIAS);
    assert(encode_one(k, 2, ZANIMPACK_CH_ROT, 0.0, 1000, buf, sizeof buf, &nb) ==
           ZANIMPACK_OK);
    assert(zanimpack_decode(buf, nb, &view) == ZANIMPACK_OK);
    assert(zanimpack_eval(&view, 0, 0, (zanimpack_sample *)&view) ==
           ZANIMPACK_ERR_ALIAS);
    memcpy(raw, buf, nb);
    assert(zanimpack_decode(raw, nb, (zanimpack_clip_view *)(void *)raw) ==
           ZANIMPACK_ERR_ALIAS);
}

static void test_digest_clip(void)
{
    zanimpack_quat q;
    uint8_t packed[6];
    zanimpack_clip_in empty;
    uint8_t buf[32];
    size_t n = 0;
    q.x = 0;
    q.y = 0;
    q.z = 0;
    q.w = 1;
    assert(zanimpack_quat_pack(&q, packed) == ZANIMPACK_OK);
    mix(packed, 6);
    memset(&empty, 0, sizeof empty);
    assert(zanimpack_encode(&empty, buf, sizeof buf, &n) == ZANIMPACK_OK);
    assert(n == 16);
    mix(buf, n);
    mix_u64(zanimpack_bound(2, 4));
}

int main(void)
{
    test_sphere();
    test_axes();
    test_box(0.0, 4.0, ZANIMPACK_CH_POS);
    test_box(1e8, 2.0, ZANIMPACK_CH_POS);
    test_box(-1e8, 2.0, ZANIMPACK_CH_SCALE);
    test_const();
    test_slerp();
    test_reject();
    test_digest_clip();
    printf("%016" PRIx64 "\n", g_dig);
    return 0;
}
