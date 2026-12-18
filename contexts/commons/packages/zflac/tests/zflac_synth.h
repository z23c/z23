/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFLAC_SYNTH_H
#define ZFLAC_SYNTH_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    ZFS_CONST = 0,
    ZFS_VERB = 1,
    ZFS_FIXED = 2,
    ZFS_LPC = 3,
    ZFS_MAX_BLOCK = 256,
    ZFS_MAX_CH = 8
};

struct zfs_opt {
    int assign;
    int bps;
    int rate;
    int variable;
    uint64_t number;
    uint32_t block;
    unsigned repeat;
    int kind;
    int order;
    int rice;
    int rice2;
    int escape_bits;
    int porder;
    int prec;
    int shift;
    int32_t coeff[32];
};

struct zfs_loc {
    size_t len;
    size_t frame;
    size_t crc8;
    size_t sub;
    size_t crc16;
};

struct zfs_bw {
    uint8_t *p;
    size_t cap;
    size_t i;
    unsigned b;
    int ok;
};

static void zfs_init(struct zfs_bw *w, uint8_t *p, size_t cap)
{
    w->p = p;
    w->cap = cap;
    w->i = 0;
    w->b = 0;
    w->ok = cap > 0u;
    if (cap)
        p[0] = 0;
}

static void zfs_put(struct zfs_bw *w, uint32_t v, unsigned n)
{
    if (!w->ok)
        return;
    while (n > 0u) {
        unsigned space, take, shift;
        uint32_t bits;

        if (w->i >= w->cap) {
            w->ok = 0;
            return;
        }
        space = 8u - w->b;
        take = n;
        if (take > space)
            take = space;
        shift = n - take;
        bits = (v >> shift) & ((1u << take) - 1u);
        w->p[w->i] = (uint8_t)(w->p[w->i] | (uint8_t)(bits << (space - take)));
        w->b += take;
        n -= take;
        if (w->b == 8u) {
            w->b = 0;
            w->i++;
            if (w->i < w->cap)
                w->p[w->i] = 0;
        }
    }
}

static void zfs_signed(struct zfs_bw *w, int32_t s, unsigned width)
{
    uint32_t mask;

    if (width == 0u)
        return;
    if (width >= 32u)
        mask = 0xffffffffu;
    else
        mask = (1u << width) - 1u;
    zfs_put(w, (uint32_t)s & mask, width);
}

static int zfs_fits(int32_t s, unsigned bps)
{
    int64_t maxv, minv;

    if (bps == 0u || bps > 31u)
        return 0;
    maxv = ((int64_t)1 << (bps - 1u)) - 1;
    minv = -((int64_t)1 << (bps - 1u));
    if (s > maxv || s < minv)
        return 0;
    return 1;
}

static unsigned zfs_utf_need(uint64_t v)
{
    if (v < 0x80ull)
        return 1;
    if (v < 0x800ull)
        return 2;
    if (v < 0x10000ull)
        return 3;
    if (v < 0x200000ull)
        return 4;
    if (v < 0x4000000ull)
        return 5;
    if (v < 0x80000000ull)
        return 6;
    return 7;
}

static void zfs_utf8(struct zfs_bw *w, uint64_t v)
{
    unsigned n = zfs_utf_need(v);
    unsigned i;
    uint32_t lead;

    if (n == 1u) {
        zfs_put(w, (uint32_t)v, 8);
        return;
    }
    lead = (uint32_t)((v >> (6u * (n - 1u))) & ((1u << (7u - n)) - 1u));
    lead |= (0xffu << (8u - n)) & 0xffu;
    zfs_put(w, lead, 8);
    for (i = 1; i < n; i++) {
        unsigned sh = 6u * (n - 1u - i);
        uint32_t c = (uint32_t)((v >> sh) & 0x3fu) | 0x80u;

        zfs_put(w, c, 8);
    }
}

static int zfs_block_code(uint32_t n, unsigned *extra, unsigned *ebits)
{
    static const uint16_t k[16] = {
        0, 192, 576, 1152, 2304, 4608, 0, 0,
        256, 512, 1024, 2048, 4096, 8192, 16384, 32768
    };
    unsigned i;

    for (i = 0; i < 16u; i++) {
        if (k[i] != 0u && k[i] == n) {
            *extra = 0;
            *ebits = 0;
            return (int)i;
        }
    }
    if (n >= 1u && n <= 256u) {
        *extra = n - 1u;
        *ebits = 8;
        return 6;
    }
    if (n <= 65536u) {
        *extra = n - 1u;
        *ebits = 16;
        return 7;
    }
    return -1;
}

static unsigned zfs_bps_code(int bps)
{
    if (bps == 8)
        return 1;
    if (bps == 12)
        return 2;
    if (bps == 16)
        return 4;
    if (bps == 20)
        return 5;
    if (bps == 24)
        return 6;
    return 0;
}

static int64_t zfs_asr(int64_t v, unsigned n)
{
    uint64_t u;

    if (n == 0u)
        return v;
    if (v >= 0)
        return v >> n;
    u = (uint64_t)v >> n;
    u |= ~0ull << (64u - n);
    memcpy(&v, &u, sizeof v);
    return v;
}

static int zfs_pred_fixed(const int32_t *s, uint32_t i, int order, int32_t *out)
{
    int64_t p;

    if (order <= 0)
        p = 0;
    else if (order == 1)
        p = s[i - 1u];
    else if (order == 2)
        p = 2 * (int64_t)s[i - 1u] - s[i - 2u];
    else if (order == 3)
        p = 3 * (int64_t)s[i - 1u] - 3 * (int64_t)s[i - 2u] + s[i - 3u];
    else if (order == 4)
        p = 4 * (int64_t)s[i - 1u] - 6 * (int64_t)s[i - 2u] +
            4 * (int64_t)s[i - 3u] - s[i - 4u];
    else
        return 0;
    if (p > INT32_MAX || p < INT32_MIN)
        return 0;
    *out = (int32_t)p;
    return 1;
}

static int zfs_pred_lpc(const int32_t *s, uint32_t i, const struct zfs_opt *o,
                        int32_t *out)
{
    int64_t acc = 0;
    int j;

    for (j = 0; j < o->order; j++)
        acc += (int64_t)o->coeff[j] * s[i - 1u - (uint32_t)j];
    if (o->shift > 0)
        acc = zfs_asr(acc, (unsigned)o->shift);
    else if (o->shift < 0)
        acc <<= (unsigned)(-o->shift);
    if (acc > INT32_MAX || acc < INT32_MIN)
        return 0;
    *out = (int32_t)acc;
    return 1;
}

static int zfs_residual(const int32_t *s, uint32_t n, const struct zfs_opt *o,
                        int32_t *res)
{
    uint32_t i;
    int pred = 0;

    if (o->kind == ZFS_FIXED || o->kind == ZFS_LPC)
        pred = o->order;
    for (i = (uint32_t)pred; i < n; i++) {
        int32_t p = 0;
        int64_t r;

        if (o->kind == ZFS_FIXED && !zfs_pred_fixed(s, i, o->order, &p))
            return 0;
        if (o->kind == ZFS_LPC && !zfs_pred_lpc(s, i, o, &p))
            return 0;
        r = (int64_t)s[i] - p;
        if (r > INT32_MAX || r < INT32_MIN)
            return 0;
        res[i - (uint32_t)pred] = (int32_t)r;
    }
    return 1;
}

static int zfs_rice_one(struct zfs_bw *w, int32_t sample, unsigned param)
{
    uint64_t u, q;

    if (sample >= 0)
        u = (uint64_t)(uint32_t)sample << 1;
    else
        u = ((uint64_t)(0u - (uint32_t)sample) << 1) - 1ull;
    if (param > 31u)
        return 0;
    q = u >> param;
    if (q > 4096ull)
        return 0;
    while (q > 0ull) {
        zfs_put(w, 0, 1);
        q--;
    }
    zfs_put(w, 1, 1);
    if (param)
        zfs_put(w, (uint32_t)(u & ((1ull << param) - 1ull)), param);
    return w->ok;
}

static int zfs_part(struct zfs_bw *w, const int32_t *res, uint32_t count,
                    const struct zfs_opt *o)
{
    unsigned bits = o->rice2 ? 5u : 4u;
    unsigned escape = o->rice2 ? 31u : 15u;
    unsigned i;
    int limit = o->rice2 ? 30 : 14;

    if (o->escape_bits > 0) {
        zfs_put(w, escape, bits);
        zfs_put(w, (uint32_t)o->escape_bits, 5);
        for (i = 0; i < count; i++)
            zfs_signed(w, res[i], (unsigned)o->escape_bits);
        return w->ok;
    }
    if (o->rice < 0 || o->rice > limit)
        return 0;
    zfs_put(w, (uint32_t)o->rice, bits);
    for (i = 0; i < count; i++) {
        if (!zfs_rice_one(w, res[i], (unsigned)o->rice))
            return 0;
    }
    return w->ok;
}

static int zfs_parts(struct zfs_bw *w, const int32_t *res, uint32_t block,
                     unsigned pred, const struct zfs_opt *o)
{
    unsigned parts, psize, p;
    uint32_t at = 0;

    if (o->porder < 0 || o->porder > 8)
        return 0;
    parts = 1u << (unsigned)o->porder;
    if (block == 0u || (block & (parts - 1u)) != 0u)
        return 0;
    psize = block >> (unsigned)o->porder;
    if (pred > psize)
        return 0;
    zfs_put(w, o->rice2 ? 1u : 0u, 2);
    zfs_put(w, (uint32_t)o->porder, 4);
    for (p = 0; p < parts; p++) {
        unsigned cnt = psize;

        if (p == 0u)
            cnt = psize - pred;
        if (!zfs_part(w, res + at, cnt, o))
            return 0;
        at += cnt;
    }
    return w->ok;
}

static unsigned zfs_sub_type(const struct zfs_opt *o)
{
    if (o->kind == ZFS_CONST)
        return 0;
    if (o->kind == ZFS_VERB)
        return 1;
    if (o->kind == ZFS_FIXED)
        return 8u + (unsigned)o->order;
    return 31u + (unsigned)o->order;
}

static int zfs_lpc_hdr(struct zfs_bw *w, const struct zfs_opt *o)
{
    unsigned j;

    if (o->prec < 1 || o->prec > 15)
        return 0;
    if (o->shift < -16 || o->shift > 15)
        return 0;
    zfs_put(w, (uint32_t)(o->prec - 1), 4);
    zfs_signed(w, o->shift, 5);
    for (j = 0; j < (unsigned)o->order; j++) {
        if (!zfs_fits(o->coeff[j], (unsigned)o->prec))
            return 0;
        zfs_signed(w, o->coeff[j], (unsigned)o->prec);
    }
    return w->ok;
}

static int zfs_channel(struct zfs_bw *w, const int32_t *s, uint32_t n,
                       unsigned bps, const struct zfs_opt *o)
{
    int32_t res[ZFS_MAX_BLOCK];
    unsigned pred = 0;
    uint32_t i;

    zfs_put(w, 0, 1);
    zfs_put(w, zfs_sub_type(o), 6);
    zfs_put(w, 0, 1);
    if (o->kind == ZFS_CONST) {
        for (i = 1; i < n; i++) {
            if (s[i] != s[0])
                return 0;
        }
        zfs_signed(w, s[0], bps);
        return w->ok;
    }
    if (o->kind == ZFS_VERB) {
        for (i = 0; i < n; i++)
            zfs_signed(w, s[i], bps);
        return w->ok;
    }
    if (o->kind == ZFS_FIXED || o->kind == ZFS_LPC)
        pred = (unsigned)o->order;
    if (pred > n || pred > 32u)
        return 0;
    for (i = 0; i < pred; i++)
        zfs_signed(w, s[i], bps);
    if (o->kind == ZFS_LPC && !zfs_lpc_hdr(w, o))
        return 0;
    if (!zfs_residual(s, n, o, res))
        return 0;
    return zfs_parts(w, res, n, pred, o);
}

static int32_t zfs_mid(int32_t l, int32_t r)
{
    int64_t s = (int64_t)l + r;

    if (s >= 0)
        return (int32_t)(s >> 1);
    return (int32_t)(-(((-s) + 1) >> 1));
}

static unsigned zfs_nch(int assign)
{
    if (assign < 8)
        return (unsigned)assign + 1u;
    return 2u;
}

static int zfs_fill(const struct zfs_opt *o, const int32_t *pcm, int32_t enc[][ZFS_MAX_BLOCK],
                    unsigned *bps)
{
    unsigned nch = zfs_nch(o->assign);
    unsigned ch, i;
    unsigned width = (unsigned)o->bps;

    if (width < 4u || width > 24u)
        width = 16u;
    for (ch = 0; ch < nch; ch++)
        bps[ch] = width;
    if (o->assign >= 8) {
        bps[1] = width + 1u;
        if (o->assign == 9) {
            bps[0] = width + 1u;
            bps[1] = width;
        }
    }
    for (i = 0; i < o->block; i++) {
        int32_t l, r, side;

        if (o->assign < 8) {
            for (ch = 0; ch < nch; ch++)
                enc[ch][i] = pcm[i * nch + ch];
            continue;
        }
        l = pcm[i * 2u];
        r = pcm[i * 2u + 1u];
        side = (int32_t)((int64_t)l - r);
        if (o->assign == 8) {
            enc[0][i] = l;
            enc[1][i] = side;
        } else if (o->assign == 9) {
            enc[0][i] = side;
            enc[1][i] = r;
        } else {
            enc[0][i] = zfs_mid(l, r);
            enc[1][i] = side;
        }
    }
    for (ch = 0; ch < nch; ch++) {
        for (i = 0; i < o->block; i++) {
            if (!zfs_fits(enc[ch][i], bps[ch]))
                return 0;
        }
    }
    return 1;
}

static void zfs_streaminfo(struct zfs_bw *w, const struct zfs_opt *o, unsigned reps)
{
    uint64_t total = (uint64_t)o->block * reps;
    unsigned i;

    zfs_put(w, (uint32_t)o->block, 16);
    zfs_put(w, (uint32_t)o->block, 16);
    zfs_put(w, 0, 24);
    zfs_put(w, 0, 24);
    zfs_put(w, (uint32_t)o->rate, 20);
    zfs_put(w, zfs_nch(o->assign) - 1u, 3);
    zfs_put(w, (uint32_t)o->bps - 1u, 5);
    zfs_put(w, (uint32_t)(total >> 32), 4);
    zfs_put(w, (uint32_t)total, 32);
    for (i = 0; i < 16u; i++)
        zfs_put(w, 0, 8);
}

static uint8_t zfs_crc8(const uint8_t *p, size_t n)
{
    uint8_t crc = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        unsigned b;

        crc ^= p[i];
        for (b = 0; b < 8u; b++) {
            if (crc & 0x80u)
                crc = (uint8_t)((crc << 1) ^ 0x07u);
            else
                crc = (uint8_t)(crc << 1);
        }
    }
    return crc;
}

static uint16_t zfs_crc16(const uint8_t *p, size_t n)
{
    uint16_t crc = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        unsigned b;

        crc ^= (uint16_t)((uint16_t)p[i] << 8);
        for (b = 0; b < 8u; b++) {
            if (crc & 0x8000u)
                crc = (uint16_t)((crc << 1) ^ 0x8005u);
            else
                crc = (uint16_t)(crc << 1);
        }
    }
    return crc;
}

static int zfs_frame(struct zfs_bw *w, const struct zfs_opt *o, int32_t enc[][ZFS_MAX_BLOCK],
                     const unsigned *bps, uint64_t number, int first, struct zfs_loc *loc)
{
    unsigned extra = 0, ebits = 0;
    int code = zfs_block_code(o->block, &extra, &ebits);
    unsigned nch = zfs_nch(o->assign);
    unsigned ch;
    size_t start, c8, c16;
    uint16_t sum;

    if (code < 0 || w->b != 0u)
        return 0;
    start = w->i;
    zfs_put(w, 0x3ffeu, 14);
    zfs_put(w, 0, 1);
    zfs_put(w, o->variable ? 1u : 0u, 1);
    zfs_put(w, (uint32_t)code, 4);
    zfs_put(w, 0, 4);
    zfs_put(w, (uint32_t)o->assign, 4);
    zfs_put(w, zfs_bps_code(o->bps), 3);
    zfs_put(w, 0, 1);
    zfs_utf8(w, number);
    if (ebits)
        zfs_put(w, extra, ebits);
    if (w->b != 0u)
        return 0;
    c8 = w->i;
    zfs_put(w, 0, 8);
    if (first && loc) {
        loc->frame = start;
        loc->crc8 = c8;
        loc->sub = w->i;
    }
    for (ch = 0; ch < nch; ch++) {
        if (!zfs_channel(w, enc[ch], o->block, bps[ch], o))
            return 0;
    }
    if (w->b != 0u)
        zfs_put(w, 0, 8u - w->b);
    if (w->b != 0u)
        return 0;
    c16 = w->i;
    zfs_put(w, 0, 16);
    w->p[c8] = zfs_crc8(w->p + start, c8 - start);
    sum = zfs_crc16(w->p + start, c16 - start);
    w->p[c16] = (uint8_t)(sum >> 8);
    w->p[c16 + 1u] = (uint8_t)sum;
    if (first && loc)
        loc->crc16 = c16;
    return w->ok;
}

static int zfs_ready_kind(const struct zfs_opt *o)
{
    if (o->kind == ZFS_FIXED && (o->order < 0 || o->order > 4))
        return 0;
    if (o->kind == ZFS_LPC && (o->order < 1 || o->order > 32))
        return 0;
    return 1;
}

static int zfs_ready(const struct zfs_opt *o)
{
    unsigned reps = o->repeat ? o->repeat : 1u;

    if (o->block == 0u || o->block > ZFS_MAX_BLOCK)
        return 0;
    if (o->assign < 0 || o->assign > 10)
        return 0;
    if (zfs_nch(o->assign) > ZFS_MAX_CH)
        return 0;
    if (o->bps < 1 || o->bps > 32)
        return 0;
    if (o->rate < 0 || o->rate > 1048575)
        return 0;
    if (!zfs_ready_kind(o))
        return 0;
    if (reps > 8u)
        return 0;
    return 1;
}

static size_t zfs_write(uint8_t *dst, size_t cap, const struct zfs_opt *o,
                        const int32_t *pcm, struct zfs_loc *loc)
{
    struct zfs_bw w;
    int32_t enc[ZFS_MAX_CH][ZFS_MAX_BLOCK];
    unsigned bps[ZFS_MAX_CH];
    unsigned reps, rep;

    if (!dst || !o || !pcm || !zfs_ready(o))
        return 0;
    if (!zfs_fill(o, pcm, enc, bps))
        return 0;
    zfs_init(&w, dst, cap);
    zfs_put(&w, 0x66, 8);
    zfs_put(&w, 0x4c, 8);
    zfs_put(&w, 0x61, 8);
    zfs_put(&w, 0x43, 8);
    zfs_put(&w, 0x80, 8);
    zfs_put(&w, 0, 16);
    zfs_put(&w, 34, 8);
    reps = o->repeat ? o->repeat : 1u;
    zfs_streaminfo(&w, o, reps);
    for (rep = 0; rep < reps; rep++) {
        uint64_t number = o->number + rep;

        if (o->variable)
            number = o->number + (uint64_t)rep * o->block;
        if (!zfs_frame(&w, o, enc, bps, number, rep == 0u, loc))
            return 0;
    }
    if (loc)
        loc->len = w.i;
    return w.ok && w.b == 0u ? w.i : 0u;
}

#endif
