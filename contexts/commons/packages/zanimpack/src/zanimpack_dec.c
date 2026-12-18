/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zanimpack_priv.h"

#include <string.h>

static int64_t key_time(const uint8_t *keys, uint16_t i)
{
    uint64_t u = 0;
    int64_t t = 0;
    int k;
    for (k = 0; k < 8; k++)
        u |= (uint64_t)keys[(size_t)i * ZAP_KEY + (size_t)k] << (8 * k);
    memcpy(&t, &u, sizeof t);
    return t;
}

static int packed_times(const uint8_t *keys, uint16_t n, int64_t dur)
{
    uint16_t i;
    int64_t prev = 0;
    for (i = 0; i < n; i++) {
        int64_t t = key_time(keys, i);
        if (t < 0) return ZANIMPACK_ERR_CORRUPT;
        if (t > dur) return ZANIMPACK_ERR_CORRUPT;
        if (i > 0 && t <= prev) return ZANIMPACK_ERR_CORRUPT;
        prev = t;
    }
    return 0;
}

static int magic_ok(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    if (a != (uint64_t)'Z') return 0;
    if (b != (uint64_t)'A') return 0;
    if (c != (uint64_t)'N') return 0;
    if (d != (uint64_t)'1') return 0;
    return 1;
}

static int read_header(zap_in *in, uint16_t *tracks, int64_t *dur)
{
    uint64_t a = 0, b = 0, c = 0, d = 0, ver = 0, flags = 0, nt = 0, du = 0;
    int64_t dv = 0;
    if (zap_rle(in, 1, &a)) return in->err;
    if (zap_rle(in, 1, &b)) return in->err;
    if (zap_rle(in, 1, &c)) return in->err;
    if (zap_rle(in, 1, &d)) return in->err;
    if (!magic_ok(a, b, c, d)) return ZANIMPACK_ERR_CORRUPT;
    if (zap_rle(in, 1, &ver)) return in->err;
    if (ver != 1) return ZANIMPACK_ERR_CORRUPT;
    if (zap_rle(in, 1, &flags)) return in->err;
    if (flags != 0) return ZANIMPACK_ERR_CORRUPT;
    if (zap_rle(in, 2, &nt)) return in->err;
    if (nt > ZANIMPACK_MAX_TRACKS) return ZANIMPACK_ERR_CORRUPT;
    if (zap_rle(in, 8, &du)) return in->err;
    memcpy(&dv, &du, sizeof dv);
    if (dv < 0) return ZANIMPACK_ERR_CORRUPT;
    *tracks = (uint16_t)nt;
    *dur = dv;
    return 0;
}

static int read_ids(zap_in *in, zanimpack_track_view *tv)
{
    uint64_t bone = 0, ch = 0, flags = 0, kc = 0;
    if (zap_rle(in, 2, &bone)) return in->err;
    if (zap_rle(in, 1, &ch)) return in->err;
    if (zap_rle(in, 1, &flags)) return in->err;
    if (zap_rle(in, 2, &kc)) return in->err;
    if (ch > ZANIMPACK_CH_SCALE) return ZANIMPACK_ERR_CORRUPT;
    if (flags > ZAP_F_CONST) return ZANIMPACK_ERR_CORRUPT;
    if (kc == 0) return ZANIMPACK_ERR_CORRUPT;
    if (kc > ZANIMPACK_MAX_KEYS) return ZANIMPACK_ERR_CORRUPT;
    if ((flags & ZAP_F_CONST) && kc != 1) return ZANIMPACK_ERR_CORRUPT;
    tv->bone = (uint16_t)bone;
    tv->channel = (uint8_t)ch;
    tv->flags = (uint8_t)flags;
    tv->key_count = (uint16_t)kc;
    return 0;
}

static int box_ordered(const zanimpack_track_view *tv)
{
    if (!zap_finite(tv->min_x)) return 0;
    if (!zap_finite(tv->max_x)) return 0;
    if (!zap_finite(tv->min_y)) return 0;
    if (!zap_finite(tv->max_y)) return 0;
    if (!zap_finite(tv->min_z)) return 0;
    if (!zap_finite(tv->max_z)) return 0;
    if (tv->max_x < tv->min_x || !zap_finite(tv->max_x - tv->min_x)) return 0;
    if (tv->max_y < tv->min_y || !zap_finite(tv->max_y - tv->min_y)) return 0;
    if (tv->max_z < tv->min_z || !zap_finite(tv->max_z - tv->min_z)) return 0;
    return 1;
}

static int read_box(zap_in *in, zanimpack_track_view *tv)
{
    if (zap_rf64(in, &tv->min_x)) return in->err;
    if (zap_rf64(in, &tv->min_y)) return in->err;
    if (zap_rf64(in, &tv->min_z)) return in->err;
    if (zap_rf64(in, &tv->max_x)) return in->err;
    if (zap_rf64(in, &tv->max_y)) return in->err;
    if (zap_rf64(in, &tv->max_z)) return in->err;
    if (!box_ordered(tv)) return ZANIMPACK_ERR_CORRUPT;
    return 0;
}

static int check_quats(const uint8_t *keys, uint16_t n)
{
    uint16_t i;
    for (i = 0; i < n; i++) {
        zanimpack_quat q;
        const uint8_t *packed = keys + (size_t)i * ZAP_KEY + 8;
        if (zanimpack_quat_unpack(packed, &q)) return ZANIMPACK_ERR_CORRUPT;
    }
    return 0;
}

static int read_payload(zap_in *in, zanimpack_track_view *tv, int64_t dur)
{
    size_t bytes = (size_t)tv->key_count * (size_t)ZAP_KEY;
    int rc;
    if (bytes > in->n - in->i) return ZANIMPACK_ERR_TRUNC;
    tv->keys = in->p + in->i;
    tv->keys_n = bytes;
    rc = packed_times(tv->keys, tv->key_count, dur);
    if (rc) return rc;
    if (tv->channel == ZANIMPACK_CH_ROT) {
        rc = check_quats(tv->keys, tv->key_count);
        if (rc) return rc;
    }
    in->i += bytes;
    return 0;
}

static int read_track(zap_in *in, zanimpack_track_view *tv, int64_t dur)
{
    int rc = read_ids(in, tv);
    if (rc) return rc;
    if (tv->channel != ZANIMPACK_CH_ROT) {
        rc = read_box(in, tv);
        if (rc) return rc;
    }
    return read_payload(in, tv, dur);
}

static void wipe(zanimpack_clip_view *view)
{
    memset(view, 0, sizeof *view);
}

int zanimpack_decode(const uint8_t *bytes, size_t n, zanimpack_clip_view *view)
{
    zap_in in;
    uint16_t tracks = 0;
    uint16_t i;
    int64_t dur = 0;
    int rc;
    if (!view) return ZANIMPACK_ERR_NULL;
    if (!bytes && n > 0) return ZANIMPACK_ERR_NULL;
    if (n > 0 && zap_overlap(bytes, n, view, sizeof *view))
        return ZANIMPACK_ERR_ALIAS;
    wipe(view);
    if (n == 0) return ZANIMPACK_ERR_TRUNC;
    in.p = bytes;
    in.n = n;
    in.i = 0;
    in.err = 0;
    rc = read_header(&in, &tracks, &dur);
    if (rc) return rc;
    view->track_count = tracks;
    view->duration_us = dur;
    for (i = 0; i < tracks; i++) {
        rc = read_track(&in, &view->tracks[i], dur);
        if (rc) {
            wipe(view);
            return rc;
        }
    }
    if (in.i != in.n) {
        wipe(view);
        return ZANIMPACK_ERR_CORRUPT;
    }
    return ZANIMPACK_OK;
}

static void segment(const uint8_t *keys, uint16_t n, int64_t time,
                    uint16_t *i0, uint16_t *i1, double *alpha)
{
    uint16_t i = 0;
    int64_t t0, t1;
    volatile double num, den, a;
    if (n <= 1) {
        *i0 = 0;
        *i1 = 0;
        *alpha = 0;
        return;
    }
    while (i + 1 < n) {
        if (time < key_time(keys, (uint16_t)(i + 1))) break;
        i++;
    }
    *i0 = i;
    if (i + 1 >= n) {
        *i1 = i;
        *alpha = 0;
        return;
    }
    t0 = key_time(keys, i);
    t1 = key_time(keys, (uint16_t)(i + 1));
    *i1 = (uint16_t)(i + 1);
    if (time <= t0) {
        *alpha = 0;
        return;
    }
    if (t1 <= t0) {
        *alpha = 0;
        return;
    }
    num = (double)(time - t0);
    den = (double)(t1 - t0);
    a = num / den;
    if (a < 0.0) a = 0.0;
    if (a > 1.0) a = 1.0;
    *alpha = a;
}

static unsigned u16_at(const uint8_t *p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

static int eval_rot(const zanimpack_track_view *tv, uint16_t i0, uint16_t i1,
                    double alpha, zanimpack_sample *out)
{
    zanimpack_quat a, b;
    const uint8_t *pa = tv->keys + (size_t)i0 * ZAP_KEY + 8;
    const uint8_t *pb = tv->keys + (size_t)i1 * ZAP_KEY + 8;
    if (zanimpack_quat_unpack(pa, &a)) return ZANIMPACK_ERR_CORRUPT;
    if (zanimpack_quat_unpack(pb, &b)) return ZANIMPACK_ERR_CORRUPT;
    zap_slerp(&a, &b, alpha, &out->q);
    return ZANIMPACK_OK;
}

static void eval_vec(const zanimpack_track_view *tv, uint16_t i0, uint16_t i1,
                     double alpha, zanimpack_sample *out)
{
    const uint8_t *a = tv->keys + (size_t)i0 * ZAP_KEY + 8;
    const uint8_t *b = tv->keys + (size_t)i1 * ZAP_KEY + 8;
    double x0 = zap_dq16(u16_at(a), tv->min_x, tv->max_x);
    double y0 = zap_dq16(u16_at(a + 2), tv->min_y, tv->max_y);
    double z0 = zap_dq16(u16_at(a + 4), tv->min_z, tv->max_z);
    double x1 = zap_dq16(u16_at(b), tv->min_x, tv->max_x);
    double y1 = zap_dq16(u16_at(b + 2), tv->min_y, tv->max_y);
    double z1 = zap_dq16(u16_at(b + 4), tv->min_z, tv->max_z);
    out->v.x = x0 + (x1 - x0) * alpha;
    out->v.y = y0 + (y1 - y0) * alpha;
    out->v.z = z0 + (z1 - z0) * alpha;
}

int zanimpack_eval(const zanimpack_clip_view *view, uint16_t track,
                   int64_t time_us, zanimpack_sample *out)
{
    const zanimpack_track_view *tv;
    uint16_t i0 = 0, i1 = 0;
    double alpha = 0;
    if (!view || !out) return ZANIMPACK_ERR_NULL;
    if (track >= view->track_count) return ZANIMPACK_ERR_RANGE;
    if (time_us < 0) return ZANIMPACK_ERR_RANGE;
    tv = &view->tracks[track];
    if (zap_overlap(out, sizeof *out, view, sizeof *view))
        return ZANIMPACK_ERR_ALIAS;
    if (tv->keys && zap_overlap(out, sizeof *out, tv->keys, tv->keys_n))
        return ZANIMPACK_ERR_ALIAS;
    if (!tv->keys) return ZANIMPACK_ERR_CORRUPT;
    if (tv->key_count == 0) return ZANIMPACK_ERR_CORRUPT;
    memset(out, 0, sizeof *out);
    out->time_us = time_us;
    out->q.w = 1.0;
    segment(tv->keys, tv->key_count, time_us, &i0, &i1, &alpha);
    if (tv->channel == ZANIMPACK_CH_ROT)
        return eval_rot(tv, i0, i1, alpha, out);
    eval_vec(tv, i0, i1, alpha, out);
    return ZANIMPACK_OK;
}
