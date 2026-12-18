/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpng_internal.h"

#include <string.h>

static const uint16_t k_lbase[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
    67, 83, 99, 115, 131, 163, 195, 227, 258
};
static const uint8_t k_lextra[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5,
    5, 5, 5, 0
};
static const uint16_t k_dbase[30] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513,
    769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
};
static const uint8_t k_dextra[30] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10,
    11, 11, 12, 12, 13, 13
};

static int huff_count(struct zpng_huff *h, const uint8_t *lens, int nsym)
{
    int i;
    memset(h, 0, sizeof *h);
    if (nsym < 1 || nsym > 288) return ZPNG_ERR_FORMAT;
    for (i = 0; i < nsym; i++) {
        unsigned L = lens[i];
        if (L > 15u) return ZPNG_ERR_FORMAT;
        h->count[L]++;
        if ((int)L > h->maxb) h->maxb = (int)L;
    }
    return ZPNG_OK;
}

static int huff_check(const struct zpng_huff *h)
{
    int left = 1;
    int bits;
    for (bits = 1; bits <= 15; bits++) {
        left <<= 1;
        if (left < (int)h->count[bits]) return ZPNG_ERR_FORMAT;
        left -= (int)h->count[bits];
    }
    return ZPNG_OK;
}

static int huff_assign(struct zpng_huff *h, const uint8_t *lens, int nsym)
{
    unsigned code = 0;
    unsigned offs = 0;
    unsigned nextp[16];
    int bits, i;
    h->count[0] = 0;
    for (bits = 1; bits <= 15; bits++) {
        code = (code + h->count[bits - 1]) << 1;
        if (h->count[bits] && code > 0xffffu) return ZPNG_ERR_FORMAT;
        h->first[bits] = (uint16_t)code;
        h->index[bits] = (uint16_t)offs;
        nextp[bits] = offs;
        offs += h->count[bits];
    }
    for (i = 0; i < nsym; i++) {
        unsigned L = lens[i];
        if (L) h->symbol[nextp[L]++] = (uint16_t)i;
    }
    return ZPNG_OK;
}

int zpngi_huff_build(struct zpng_huff *h, const uint8_t *lens, int nsym)
{
    int rc = huff_count(h, lens, nsym);
    if (rc) return rc;
    if (h->maxb == 0) return ZPNG_OK;
    rc = huff_check(h);
    if (rc) return rc;
    return huff_assign(h, lens, nsym);
}

int zpngi_huff_dec(const struct zpng_huff *h, struct zpng_bits *b, unsigned *sym)
{
    unsigned code = 0;
    int len;
    if (h->maxb == 0) return ZPNG_ERR_FORMAT;
    for (len = 1; len <= h->maxb; len++) {
        unsigned bit, first, cnt;
        if (zpngi_pull(b, 1, &bit)) return ZPNG_ERR_TRUNC;
        code = (code << 1) | bit;
        first = h->first[len];
        cnt = h->count[len];
        if (cnt && code >= first && code - first < cnt) {
            *sym = h->symbol[h->index[len] + (code - first)];
            return ZPNG_OK;
        }
    }
    return ZPNG_ERR_FORMAT;
}

void zpngi_fixed_lens(uint8_t *lit, uint8_t *dist)
{
    int i;
    for (i = 0; i <= 143; i++) lit[i] = 8;
    for (i = 144; i <= 255; i++) lit[i] = 9;
    for (i = 256; i <= 279; i++) lit[i] = 7;
    for (i = 280; i <= 287; i++) lit[i] = 8;
    for (i = 0; i < 32; i++) dist[i] = 5;
}

int zpngi_len_decode(unsigned sym, struct zpng_bits *b, unsigned *len)
{
    unsigned x = 0;
    if (sym < 257u || sym > 285u) return ZPNG_ERR_FORMAT;
    sym -= 257u;
    if (k_lextra[sym] && zpngi_pull(b, k_lextra[sym], &x)) return ZPNG_ERR_TRUNC;
    *len = (unsigned)k_lbase[sym] + x;
    return ZPNG_OK;
}

int zpngi_dist_decode(unsigned code, struct zpng_bits *b, unsigned *dist)
{
    unsigned x = 0;
    if (code > 29u) return ZPNG_ERR_FORMAT;
    if (k_dextra[code] && zpngi_pull(b, k_dextra[code], &x)) return ZPNG_ERR_TRUNC;
    *dist = (unsigned)k_dbase[code] + x;
    return ZPNG_OK;
}

int zpngi_len_encode(unsigned length, unsigned *sym, unsigned *extra, int *eb)
{
    int i;
    if (length < 3u || length > 258u) return -1;
    for (i = 28; i >= 0; i--) {
        if (length >= k_lbase[i]) {
            *sym = (unsigned)i + 257u;
            *eb = k_lextra[i];
            *extra = length - k_lbase[i];
            return 0;
        }
    }
    return -1;
}

int zpngi_dist_encode(unsigned dist, unsigned *sym, unsigned *extra, int *eb)
{
    int i;
    if (dist < 1u || dist > 32768u) return -1;
    for (i = 29; i >= 0; i--) {
        if (dist >= k_dbase[i]) {
            *sym = (unsigned)i;
            *eb = k_dextra[i];
            *extra = dist - k_dbase[i];
            return 0;
        }
    }
    return -1;
}
