/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zflac/zflac.h"
#include "zflac_synth.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
/* kind order assign pat bps rate block repeat number
   rice rice2 esc porder prec shift c0 c1 var */
struct row {
    int kind, order, assign, pat, bps, rate, block, repeat, number;
    int rice, rice2, esc, porder, prec, shift, c0, c1, var;
};
static const struct row k_rows[] = {
    { ZFS_CONST, 0, 0, 0, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_VERB, 0, 0, 1, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_FIXED, 0, 0, 5, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_FIXED, 1, 0, 0, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_FIXED, 2, 0, 2, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_FIXED, 3, 0, 3, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_FIXED, 4, 0, 4, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_LPC, 2, 0, 2, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 4, 0, 2, -1, 0 },
    { ZFS_LPC, 2, 0, 2, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 4, 1, 4, -2, 0 },
    { ZFS_LPC, 2, 0, 5, 16, 44100, 16, 1, 0, 1, 0, 0, 0, 4, 1, 4, -2, 0 },
    { ZFS_FIXED, 0, 0, 5, 16, 44100, 16, 1, 0, 3, 1, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_FIXED, 2, 0, 2, 16, 44100, 16, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
    { ZFS_FIXED, 0, 0, 1, 16, 44100, 16, 1, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0 },
    { ZFS_VERB, 0, 10, 6, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_VERB, 0, 8, 6, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_VERB, 0, 9, 6, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_CONST, 0, 10, 7, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_CONST, 0, 8, 7, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_CONST, 0, 9, 7, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_VERB, 0, 10, 8, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_VERB, 0, 10, 9, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_CONST, 0, 0, 0, 16, 44100, 192, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_CONST, 0, 0, 0, 16, 44100, 256, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_CONST, 0, 0, 0, 16, 44100, 16, 1, 128, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
    { ZFS_VERB, 0, 0, 1, 24, 96000, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_VERB, 0, 0, 11, 4, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_VERB, 0, 7, 10, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { ZFS_CONST, 0, 0, 0, 16, 44100, 16, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }
};
static void mix(uint64_t *d, uint64_t v)
{
    for (unsigned i = 0; i < 8u; i++) {
        *d ^= (uint8_t)(v >> (i * 8u));
        *d *= UINT64_C(1099511628211);
    }
}
static int32_t pat_lo(int pat, unsigned i, unsigned ch)
{
    if (pat == 0)
        return 7;
    if (pat == 1)
        return (int32_t)((i * 17u + ch * 3u) % 41u) - 20;
    if (pat == 2)
        return (int32_t)i;
    if (pat == 3)
        return (int32_t)(i * i);
    if (pat == 4)
        return (int32_t)(i * i * i);
    return (int32_t)i + (i == 7u ? 4 : 0);
}
static int32_t pat_hi(int pat, unsigned i, unsigned ch)
{
    if (pat == 6)
        return ch == 0u ? (int32_t)i * 2 - 3 : (int32_t)i - 8;
    if (pat == 7)
        return ch == 0u ? 30000 : -30000;
    if (pat == 8)
        return ch == 0u ? -7 : -2;
    if (pat == 9)
        return ch == 0u ? -1 : -4;
    if (pat == 10)
        return (int32_t)ch - 2;
    return (int32_t)(i & 7u) - 3;
}
static int32_t sample_at(int pat, unsigned i, unsigned ch)
{
    if (pat < 6)
        return pat_lo(pat, i, ch);
    return pat_hi(pat, i, ch);
}
static void opt_from(const struct row *r, struct zfs_opt *o)
{
    *o = (struct zfs_opt){
        .kind = r->kind, .order = r->order, .assign = r->assign,
        .bps = r->bps, .rate = r->rate, .block = (uint32_t)r->block,
        .repeat = (unsigned)r->repeat, .number = (uint64_t)r->number,
        .rice = r->rice, .rice2 = r->rice2, .escape_bits = r->esc,
        .porder = r->porder, .prec = r->prec, .shift = r->shift,
        .coeff = { r->c0, r->c1 }, .variable = r->var
    };
}
static unsigned row_nch(const struct row *r)
{
    if (r->assign < 8)
        return (unsigned)r->assign + 1u;
    return 2u;
}
static void fill_pcm(const struct row *r, int32_t *pcm)
{
    unsigned nch = row_nch(r);
    unsigned i, ch, k = 0;
    for (i = 0; i < (unsigned)r->block; i++) {
        for (ch = 0; ch < nch; ch++)
            pcm[k++] = sample_at(r->pat, i, ch);
    }
}
static int check_out(const struct row *r, const int32_t *pcm, const int32_t *out,
                     const zflac_info *info, uint32_t frames, uint64_t samples)
{
    unsigned reps = r->repeat ? (unsigned)r->repeat : 1u;
    unsigned nch = row_nch(r);
    unsigned span = (unsigned)r->block * nch;
    unsigned total = span * reps;
    unsigned i;
    if (info->sample_rate != (uint32_t)r->rate)
        return 11;
    if (info->channels != nch)
        return 12;
    if (info->bits_per_sample != (uint32_t)r->bps)
        return 13;
    if (info->total_samples != (uint64_t)r->block * reps)
        return 14;
    if (samples != info->total_samples || frames != reps)
        return 15;
    if (info->min_block != (uint32_t)r->block)
        return 17;
    if (info->max_block != (uint32_t)r->block)
        return 18;
    for (i = 0; i < total; i++) {
        if (out[i] != pcm[i % span])
            return 16;
    }
    return 0;
}
static int run_row(const struct row *r, uint64_t *dig)
{
    struct zfs_opt o;
    struct zfs_loc loc;
    int32_t pcm[256 * 8], out[256 * 8 * 2];
    uint8_t buf[16384];
    zflac_info info;
    uint32_t frames = 7;
    uint64_t samples = 7;
    size_t n;
    int st;
    opt_from(r, &o);
    fill_pcm(r, pcm);
    memset(&loc, 0, sizeof loc);
    n = zfs_write(buf, sizeof buf, &o, pcm, &loc);
    if (n == 0u || n > sizeof buf)
        return 21;
    if (buf[0] != 0x66u || buf[1] != 0x4cu || buf[2] != 0x61u || buf[3] != 0x43u)
        return 23;
    if (loc.frame >= n || buf[loc.frame] != 0xffu)
        return 24;
    st = zflac_decode(buf, n, out, sizeof out / sizeof out[0], &info, &frames, &samples);
    if (st != ZFLAC_OK)
        return 40 + st;
    st = check_out(r, pcm, out, &info, frames, samples);
    if (st)
        return st;
    mix(dig, (uint64_t)(uint32_t)out[0]);
    mix(dig, samples);
    mix(dig, info.sample_rate);
    return 0;
}
static int run_bad(const struct row *r, int want)
{
    struct zfs_opt o;
    struct zfs_loc loc;
    int32_t pcm[256], out[8];
    uint8_t buf[4096];
    zflac_info info;
    uint32_t fr = 5;
    uint64_t ns = 5;
    size_t n;
    int st;
    opt_from(r, &o);
    fill_pcm(r, pcm);
    n = zfs_write(buf, sizeof buf, &o, pcm, &loc);
    if (n == 0u)
        return 90;
    st = zflac_decode(buf, n, out, 8, &info, &fr, &ns);
    if (st != want)
        return 110 + st;
    if (fr != 0u || ns != 0u)
        return 91;
    return 0;
}
static int info_case(int kind)
{
    struct row r = {
        ZFS_CONST, 0, 0, 0, 16, 44100, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    if (kind == 0)
        r.bps = 32;
    else if (kind == 1)
        r.bps = 3;
    else if (kind == 2)
        r.rate = 0;
    else
        r.block = 8;
    return run_bad(&r, ZFLAC_ERR_INFO);
}
static int arg_cases(void)
{
    zflac_info info;
    uint32_t fr = 1;
    uint64_t ns = 1;
    int32_t pcm[4];
    uint8_t b[4] = { 0, 0, 0, 0 };
    int st = zflac_decode(NULL, 1, pcm, 4, &info, &fr, &ns);
    if (st != ZFLAC_ERR_ARG || fr != 0u || ns != 0u)
        return 60;
    fr = 1;
    ns = 1;
    st = zflac_decode(b, 3, pcm, 4, &info, &fr, &ns);
    if (st != ZFLAC_ERR_TRUNC || fr != 0u || ns != 0u)
        return 61;
    if (info.sample_rate != 0u)
        return 62;
    return 0;
}
static int prep(uint8_t *buf, size_t cap, struct zfs_loc *loc, size_t *n)
{
    struct row r = {
        ZFS_FIXED, 0, 0, 5, 16, 44100, 16, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0
    };
    struct zfs_opt o;
    int32_t pcm[32], out[32];
    zflac_info info;
    uint32_t fr = 0;
    uint64_t ns = 0;
    int st;
    opt_from(&r, &o);
    fill_pcm(&r, pcm);
    *n = zfs_write(buf, cap, &o, pcm, loc);
    if (*n == 0u)
        return 82;
    if (loc->frame + 6u >= *n)
        return 83;
    static const uint8_t header[] = { 0xff, 0xf8, 0x60, 0x08, 0, 0x0f };
    if (memcmp(buf + loc->frame, header, sizeof header) != 0)
        return 84;
    st = zflac_decode(buf, *n, out, 32, &info, &fr, &ns);
    if (st != ZFLAC_OK || ns != 16u)
        return 89;
    return 0;
}
static int mut_apply(int which, uint8_t *b, size_t *n, const struct zfs_loc *loc)
{
    if (which == 0) { b[0] ^= 0x01u; return ZFLAC_ERR_MAGIC; }
    if (which == 1) { b[loc->frame] = 0xfeu; return ZFLAC_ERR_SYNC; }
    if (which == 2) { b[loc->frame + 1u] = 0xfau; return ZFLAC_ERR_SYNC; }
    if (which == 3) { b[loc->crc8] ^= 0x01u; return ZFLAC_ERR_CRC; }
    if (which == 4) { b[loc->crc16 + 1u] ^= 0x01u; return ZFLAC_ERR_CRC; }
    if (which == 5) { *n = loc->sub + 1u; return ZFLAC_ERR_TRUNC; }
    if (which == 6) { b[loc->sub] = 0x1eu; return ZFLAC_ERR_ORDER; }
    b[loc->frame + 4u] = 0x80u;
    return ZFLAC_ERR_UTF8;
}
static int mut_case(int which, const uint8_t *src, size_t n, const struct zfs_loc *loc)
{
    uint8_t b[8192];
    int32_t pcm[16];
    zflac_info info;
    uint32_t fr = 2;
    uint64_t ns = 2;
    size_t use = n;
    int want, st;
    if (n > sizeof b)
        return 80;
    memcpy(b, src, n);
    want = mut_apply(which, b, &use, loc);
    st = zflac_decode(b, use, pcm, 16, &info, &fr, &ns);
    if (st != want)
        return 100 + st;
    if (fr != 0u || ns != 0u)
        return 81;
    return 0;
}
static int cap_case(const uint8_t *b, size_t n)
{
    int32_t pcm[1] = { 0 };
    zflac_info info;
    uint32_t fr = 4;
    uint64_t ns = 4;
    int st = zflac_decode(b, n, pcm, 1, &info, &fr, &ns);
    if (st != ZFLAC_ERR_CAPACITY)
        return 70;
    if (fr != 0u || ns != 0u)
        return 71;
    return 0;
}
static void check(int rc, int id, uint64_t *d)
{
    if (rc) {
        fprintf(stderr, "fail %d rc %d\n", id, rc);
        assert(rc == 0);
    }
    mix(d, (uint64_t)id);
}
static void stream_case(unsigned block)
{
    struct zfs_opt o = { .kind = ZFS_VERB, .bps = 16, .rate = 44100, .block = 64 };
    struct zfs_loc loc;
    int32_t input[88], output[112], storage[200];
    uint8_t *src = (uint8_t *)(storage + 1), tail[192];
    zflac_info info;
    uint32_t frames;
    uint64_t samples;
    for (int i = 0; i < 88; i++)
        input[i] = i - 44;
    size_t n = zfs_write(src, sizeof storage - sizeof *storage, &o, input, NULL);
    o.block = block;
    o.repeat = 2;
    o.number = 1;
    size_t m = zfs_write(tail, sizeof tail, &o, input + 64, &loc);
    assert(n && m && m > loc.crc16 + 2 && n + m - loc.frame <= 99 * sizeof *storage);
    memset(src + 22, 0, 4); /* Clear total_samples (high nibble already zero). */
    memcpy(src + n, tail + loc.frame, m - loc.frame);
    size_t end = n + loc.crc16 + 2 - loc.frame;
    assert(zflac_decode(src, end, output, 88, &info, &frames, &samples) == ZFLAC_OK);
    assert(info.total_samples == 0 && frames == 2 && samples == 64 + block);
    assert(memcmp(input, output, samples * sizeof *input) == 0);
    assert(zflac_decode(src, end, NULL, 0, &info, NULL, NULL) == ZFLAC_ERR_ARG);
    assert(zflac_decode(src, end, storage + 2, 88, &info, NULL, NULL) == ZFLAC_ERR_ARG);
    assert(zflac_decode(src, end, storage, 88, &info, NULL, NULL) == ZFLAC_ERR_ARG);
    assert(zflac_decode(src, end + 1, output, 88, &info, NULL, NULL) == ZFLAC_ERR_HEADER);
    assert(zflac_decode(src, n + m - loc.frame, output, 112, &info, NULL, NULL) == ZFLAC_ERR_HEADER);
    src = memmove((uint8_t *)storage + 100 * sizeof *storage - end, src, end);
    assert(zflac_decode(src, end, storage + 100, 88, &info, NULL, NULL) == ZFLAC_OK);
}
int main(void)
{
    uint64_t d = UINT64_C(14695981039346656037);
    uint8_t buf[8192];
    struct zfs_loc loc;
    size_t n = 0;
    for (size_t i = 0; i < sizeof k_rows / sizeof k_rows[0]; i++)
        check(run_row(&k_rows[i], &d), (int)i, &d);
    check(arg_cases(), 100, &d);
    for (int i = 0; i < 4; i++)
        check(info_case(i), 110 + i, &d);
    memset(&loc, 0, sizeof loc);
    check(prep(buf, sizeof buf, &loc, &n), 200, &d);
    check(cap_case(buf, n), 201, &d);
    for (int i = 0; i < 8; i++)
        check(mut_case(i, buf, n, &loc), 300 + i, &d);
    stream_case(24);
    stream_case(8);
    mix(&d, (uint64_t)(unsigned char)zflac_status_name(ZFLAC_OK)[0]);
    printf("%016" PRIx64 "\n", d);
    return 0;
}
