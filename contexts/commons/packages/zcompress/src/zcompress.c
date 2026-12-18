/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcompress/zcompress.h"

#include <string.h>

enum { ZCOMP_MIN_MATCH = 4 };
enum { ZCOMP_MAX_MATCH = 131 };
enum { ZCOMP_MAX_LIT = 127 };
enum { ZCOMP_MAX_DIST = 65535 };
enum { ZCOMP_RLE_MIN = 3 };
enum { ZCOMP_RLE_MAX = 255 };
enum { ZCOMP_SCRATCH = 16384 };

static int zcomp_args(const uint8_t *src, size_t src_n, const uint8_t *dst,
                      size_t dst_cap, const size_t *out_n) {
    if (!out_n) return ZCOMP_ERR_ARG;
    if (src_n && !src) return ZCOMP_ERR_ARG;
    if (dst_cap && !dst) return ZCOMP_ERR_ARG;
    if (src_n > UINT32_MAX || dst_cap > UINT32_MAX) return ZCOMP_ERR_RANGE;
    return ZCOMP_OK;
}

static uint32_t zcomp_slot(const uint8_t *p) {
    uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                 ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    v *= 0x9E3779B1u;
    return v & (ZCOMP_HASH_SLOTS - 1);
}

static uint32_t zcomp_match_at(const uint8_t *src, uint32_t i, uint32_t n,
                               uint32_t cand) {
    uint32_t max = n - i;
    uint32_t k = 0;
    if (max > ZCOMP_MAX_MATCH) max = ZCOMP_MAX_MATCH;
    if (cand >= i) return 0;
    if (i - cand > ZCOMP_MAX_DIST) return 0;
    while (k < max && src[cand + k] == src[i + k]) k++;
    return k >= ZCOMP_MIN_MATCH ? k : 0;
}

static int zcomp_try_match(const uint8_t *src, uint32_t n, uint32_t i,
                           zcomp_hash *hash, uint32_t *mlen, uint32_t *dist) {
    uint32_t slot;
    uint32_t prev;
    uint32_t cand;
    uint32_t got;
    if (n - i < ZCOMP_MIN_MATCH) return 0;
    slot = zcomp_slot(src + i);
    prev = hash->pos[slot];
    hash->pos[slot] = i + 1u;
    if (prev == 0) return 0;
    cand = prev - 1u;
    got = zcomp_match_at(src, i, n, cand);
    if (got == 0) return 0;
    *mlen = got;
    *dist = i - cand;
    return 1;
}

static int zcomp_room(uint8_t *wp, uint8_t *end, size_t n) {
    if (n == 0) return ZCOMP_OK;
    if (!wp || !end || wp > end) return ZCOMP_ERR_NOSPACE;
    if ((size_t)(end - wp) < n) return ZCOMP_ERR_NOSPACE;
    return ZCOMP_OK;
}

static int zcomp_put_chunks(uint8_t **wp, uint8_t *end, const uint8_t *lit,
                            size_t n, size_t max_chunk) {
    while (n > 0) {
        size_t chunk = n > max_chunk ? max_chunk : n;
        if (zcomp_room(*wp, end, 1u + chunk)) return ZCOMP_ERR_NOSPACE;
        *(*wp)++ = (uint8_t)chunk;
        memcpy(*wp, lit, chunk);
        *wp += chunk;
        lit += chunk;
        n -= chunk;
    }
    return ZCOMP_OK;
}

static int zcomp_put_match(uint8_t **wp, uint8_t *end, uint32_t mlen,
                           uint32_t dist) {
    if (mlen < ZCOMP_MIN_MATCH || mlen > ZCOMP_MAX_MATCH) return ZCOMP_ERR_ARG;
    if (dist < 1u || dist > ZCOMP_MAX_DIST) return ZCOMP_ERR_ARG;
    if (zcomp_room(*wp, end, 3u)) return ZCOMP_ERR_NOSPACE;
    *(*wp)++ = (uint8_t)(0x80u | (mlen - ZCOMP_MIN_MATCH));
    *(*wp)++ = (uint8_t)(dist & 0xffu);
    *(*wp)++ = (uint8_t)((dist >> 8) & 0xffu);
    return ZCOMP_OK;
}

static int zcomp_lz_step(const uint8_t *src, uint32_t n, zcomp_hash *hash,
                         uint8_t **wp, uint8_t *end, uint32_t *i,
                         uint32_t *lit) {
    uint32_t mlen = 0;
    uint32_t dist = 0;
    int rc;
    if (zcomp_try_match(src, n, *i, hash, &mlen, &dist)) {
        rc = zcomp_put_chunks(wp, end, src + *lit, (size_t)(*i - *lit),
                              ZCOMP_MAX_LIT);
        if (rc) return rc;
        rc = zcomp_put_match(wp, end, mlen, dist);
        if (rc) return rc;
        *i += mlen;
        *lit = *i;
        return ZCOMP_OK;
    }
    *i += 1u;
    return ZCOMP_OK;
}

static int zcomp_lz_body(const uint8_t *src, uint32_t n, uint8_t *dst,
                         size_t dst_cap, size_t *out_n, zcomp_hash *hash) {
    uint8_t *wp;
    uint8_t *end;
    uint32_t i = 0;
    uint32_t lit = 0;
    int rc;
    if (n == 0) {
        *out_n = 0;
        return ZCOMP_OK;
    }
    if (!dst) return ZCOMP_ERR_NOSPACE;
    wp = dst;
    end = dst + dst_cap;
    while (i < n) {
        rc = zcomp_lz_step(src, n, hash, &wp, end, &i, &lit);
        if (rc) return rc;
    }
    rc = zcomp_put_chunks(&wp, end, src + lit, (size_t)(n - lit), ZCOMP_MAX_LIT);
    if (rc) return rc;
    *out_n = (size_t)(wp - dst);
    return ZCOMP_OK;
}

int zcomp_lz_compress(const uint8_t *src, size_t src_n, uint8_t *dst,
                      size_t dst_cap, size_t *out_n, zcomp_hash *hash) {
    zcomp_hash local;
    int rc = zcomp_args(src, src_n, dst, dst_cap, out_n);
    if (rc) return rc;
    if (!hash) hash = &local;
    memset(hash, 0, sizeof(*hash));
    return zcomp_lz_body(src, (uint32_t)src_n, dst, dst_cap, out_n, hash);
}

static int zcomp_take(const uint8_t **ip, const uint8_t *iend, size_t n,
                      const uint8_t **start) {
    if (n > (size_t)(iend - *ip)) return ZCOMP_ERR_FORMAT;
    *start = *ip;
    *ip += n;
    return ZCOMP_OK;
}

static int zcomp_lz_lit(const uint8_t **ip, const uint8_t *iend, uint8_t **op,
                        uint8_t *oend, uint8_t tag) {
    const uint8_t *bytes = 0;
    int rc;
    if (tag == 0) return ZCOMP_ERR_FORMAT;
    rc = zcomp_take(ip, iend, tag, &bytes);
    if (rc) return rc;
    if (zcomp_room(*op, oend, tag)) return ZCOMP_ERR_NOSPACE;
    memcpy(*op, bytes, tag);
    *op += tag;
    return ZCOMP_OK;
}

static int zcomp_copy_match(uint8_t *op, uint8_t *ostart, uint32_t mlen,
                            uint32_t dist) {
    uint32_t produced = (uint32_t)(op - ostart);
    uint32_t k;
    uint8_t *from;
    if (dist == 0 || dist > produced) return ZCOMP_ERR_FORMAT;
    from = op - dist;
    for (k = 0; k < mlen; k++) op[k] = from[k];
    return ZCOMP_OK;
}

static int zcomp_lz_match(const uint8_t **ip, const uint8_t *iend, uint8_t **op,
                          uint8_t *ostart, uint8_t *oend, uint8_t tag) {
    const uint8_t *offb = 0;
    uint32_t mlen = (uint32_t)(tag & 0x7fu) + ZCOMP_MIN_MATCH;
    uint32_t dist;
    int rc;
    rc = zcomp_take(ip, iend, 2, &offb);
    if (rc) return rc;
    dist = (uint32_t)offb[0] | ((uint32_t)offb[1] << 8);
    if (zcomp_room(*op, oend, mlen)) return ZCOMP_ERR_NOSPACE;
    rc = zcomp_copy_match(*op, ostart, mlen, dist);
    if (rc) return rc;
    *op += mlen;
    return ZCOMP_OK;
}

static int zcomp_lz_one(const uint8_t **ip, const uint8_t *iend, uint8_t **op,
                        uint8_t *ostart, uint8_t *oend) {
    uint8_t tag;
    if (*ip >= iend) return ZCOMP_ERR_FORMAT;
    tag = *(*ip)++;
    if ((tag & 0x80u) == 0)
        return zcomp_lz_lit(ip, iend, op, oend, tag);
    return zcomp_lz_match(ip, iend, op, ostart, oend, tag);
}

int zcomp_lz_decompress(const uint8_t *src, size_t src_n, uint8_t *dst,
                        size_t dst_cap, size_t *out_n) {
    const uint8_t *ip;
    const uint8_t *iend;
    uint8_t *op;
    uint8_t *oend;
    int rc = zcomp_args(src, src_n, dst, dst_cap, out_n);
    if (rc) return rc;
    if (src_n == 0) {
        *out_n = 0;
        return ZCOMP_OK;
    }
    if (!dst) return ZCOMP_ERR_NOSPACE;
    ip = src;
    iend = src + src_n;
    op = dst;
    oend = dst + dst_cap;
    while (ip < iend) {
        rc = zcomp_lz_one(&ip, iend, &op, dst, oend);
        if (rc) return rc;
    }
    *out_n = (size_t)(op - dst);
    return ZCOMP_OK;
}

static uint32_t zcomp_run(const uint8_t *src, uint32_t i, uint32_t n) {
    uint32_t k = 1;
    uint8_t b = src[i];
    while (i + k < n && src[i + k] == b && k < ZCOMP_RLE_MAX) k++;
    return k;
}

static int zcomp_put_rep(uint8_t **wp, uint8_t *end, uint8_t value,
                         uint32_t run) {
    if (run < 1u || run > ZCOMP_RLE_MAX) return ZCOMP_ERR_ARG;
    if (zcomp_room(*wp, end, 3u)) return ZCOMP_ERR_NOSPACE;
    *(*wp)++ = 0;
    *(*wp)++ = (uint8_t)run;
    *(*wp)++ = value;
    return ZCOMP_OK;
}

static int zcomp_rle_step(const uint8_t *src, uint32_t n, uint8_t **wp,
                          uint8_t *end, uint32_t *i, uint32_t *lit) {
    uint32_t run;
    int rc;
    if (*i >= n) return ZCOMP_OK;
    run = zcomp_run(src, *i, n);
    if (run >= ZCOMP_RLE_MIN) {
        rc = zcomp_put_chunks(wp, end, src + *lit, (size_t)(*i - *lit),
                              ZCOMP_RLE_MAX);
        if (rc) return rc;
        rc = zcomp_put_rep(wp, end, src[*i], run);
        if (rc) return rc;
        *i += run;
        *lit = *i;
        return ZCOMP_OK;
    }
    *i += 1u;
    return ZCOMP_OK;
}

static int zcomp_rle_body(const uint8_t *src, uint32_t n, uint8_t *dst,
                          size_t dst_cap, size_t *out_n) {
    uint8_t *wp;
    uint8_t *end;
    uint32_t i = 0;
    uint32_t lit = 0;
    int rc;
    if (n == 0) {
        *out_n = 0;
        return ZCOMP_OK;
    }
    if (!dst) return ZCOMP_ERR_NOSPACE;
    wp = dst;
    end = dst + dst_cap;
    while (i < n) {
        rc = zcomp_rle_step(src, n, &wp, end, &i, &lit);
        if (rc) return rc;
    }
    rc = zcomp_put_chunks(&wp, end, src + lit, (size_t)(n - lit), ZCOMP_RLE_MAX);
    if (rc) return rc;
    *out_n = (size_t)(wp - dst);
    return ZCOMP_OK;
}

int zcomp_rle_compress(const uint8_t *src, size_t src_n, uint8_t *dst,
                       size_t dst_cap, size_t *out_n) {
    int rc = zcomp_args(src, src_n, dst, dst_cap, out_n);
    if (rc) return rc;
    return zcomp_rle_body(src, (uint32_t)src_n, dst, dst_cap, out_n);
}

static int zcomp_rle_rep(const uint8_t **ip, const uint8_t *iend, uint8_t **op,
                         uint8_t *oend) {
    const uint8_t *meta = 0;
    uint32_t run;
    uint32_t k;
    int rc = zcomp_take(ip, iend, 2, &meta);
    if (rc) return rc;
    run = meta[0];
    if (run == 0) return ZCOMP_ERR_FORMAT;
    if (zcomp_room(*op, oend, run)) return ZCOMP_ERR_NOSPACE;
    for (k = 0; k < run; k++) (*op)[k] = meta[1];
    *op += run;
    return ZCOMP_OK;
}

static int zcomp_rle_one(const uint8_t **ip, const uint8_t *iend, uint8_t **op,
                         uint8_t *oend) {
    uint8_t tag;
    if (*ip >= iend) return ZCOMP_ERR_FORMAT;
    tag = *(*ip)++;
    if (tag == 0) return zcomp_rle_rep(ip, iend, op, oend);
    return zcomp_lz_lit(ip, iend, op, oend, tag);
}

int zcomp_rle_decompress(const uint8_t *src, size_t src_n, uint8_t *dst,
                         size_t dst_cap, size_t *out_n) {
    const uint8_t *ip;
    const uint8_t *iend;
    uint8_t *op;
    uint8_t *oend;
    int rc = zcomp_args(src, src_n, dst, dst_cap, out_n);
    if (rc) return rc;
    if (src_n == 0) {
        *out_n = 0;
        return ZCOMP_OK;
    }
    if (!dst) return ZCOMP_ERR_NOSPACE;
    ip = src;
    iend = src + src_n;
    op = dst;
    oend = dst + dst_cap;
    while (ip < iend) {
        rc = zcomp_rle_one(&ip, iend, &op, oend);
        if (rc) return rc;
    }
    *out_n = (size_t)(op - dst);
    return ZCOMP_OK;
}

uint64_t zcomp_fnv1a64(const uint8_t *data, size_t n) {
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    size_t i;
    if (n && !data) return 0;
    for (i = 0; i < n; i++) {
        h ^= data[i];
        h *= UINT64_C(0x100000001b3);
    }
    return h;
}

static int zcomp_usable(int rc, size_t got, uint32_t raw) {
    if (rc != ZCOMP_OK) return 0;
    if (raw == 0) return got == 0;
    return got < raw;
}

static void zcomp_keep(uint8_t *scratch, const uint8_t *pay, size_t got,
                       uint16_t flag, uint16_t *best_flag, uint32_t *best_n,
                       int *have) {
    if (*have && got >= *best_n) return;
    if (got) memcpy(scratch, pay, got);
    *best_n = (uint32_t)got;
    *best_flag = flag;
    *have = 1;
}

static int zcomp_attempt(const uint8_t *src, uint32_t raw, uint8_t *pay,
                         uint32_t avail, uint8_t *scratch, zcomp_hash *hash,
                         int want_rle, uint16_t *best_flag, uint32_t *best_n,
                         int *have) {
    size_t got = 0;
    int rc;
    if (want_rle)
        rc = zcomp_rle_compress(src, raw, pay, avail, &got);
    else
        rc = zcomp_lz_compress(src, raw, pay, avail, &got, hash);
    if (rc != ZCOMP_OK && rc != ZCOMP_ERR_NOSPACE) return rc;
    if (zcomp_usable(rc, got, raw))
        zcomp_keep(scratch, pay, got, want_rle ? ZCOMP_FLAG_RLE : 0, best_flag,
                   best_n, have);
    return ZCOMP_OK;
}

static int zcomp_store(const uint8_t *src, uint32_t raw, uint8_t *pay,
                       uint32_t avail, uint16_t *flags, uint32_t *comp) {
    if (avail < raw) return ZCOMP_ERR_NOSPACE;
    if (raw) memcpy(pay, src, raw);
    *flags = ZCOMP_FLAG_STORE;
    *comp = raw;
    return ZCOMP_OK;
}

static int zcomp_pick_small(const uint8_t *src, uint32_t raw, uint8_t *pay,
                            uint32_t avail, zcomp_hash *hash, uint16_t *flags,
                            uint32_t *comp) {
    uint8_t scratch[ZCOMP_SCRATCH];
    uint16_t best_flag = ZCOMP_FLAG_STORE;
    uint32_t best_n = 0;
    int have = 0;
    int rc = zcomp_attempt(src, raw, pay, avail, scratch, hash, 0, &best_flag,
                           &best_n, &have);
    if (rc) return rc;
    rc = zcomp_attempt(src, raw, pay, avail, scratch, hash, 1, &best_flag,
                       &best_n, &have);
    if (rc) return rc;
    if (!have) return zcomp_store(src, raw, pay, avail, flags, comp);
    if (best_n) memcpy(pay, scratch, best_n);
    *flags = best_flag;
    *comp = best_n;
    return ZCOMP_OK;
}

static int zcomp_pick_large(const uint8_t *src, uint32_t raw, uint8_t *pay,
                            uint32_t avail, zcomp_hash *hash, uint16_t *flags,
                            uint32_t *comp) {
    size_t got = 0;
    int rc = zcomp_lz_compress(src, raw, pay, avail, &got, hash);
    if (rc != ZCOMP_OK && rc != ZCOMP_ERR_NOSPACE) return rc;
    if (zcomp_usable(rc, got, raw)) {
        *flags = 0;
        *comp = (uint32_t)got;
        return ZCOMP_OK;
    }
    return zcomp_store(src, raw, pay, avail, flags, comp);
}

static int zcomp_pick(const uint8_t *src, uint32_t raw, uint8_t *pay,
                      uint32_t avail, zcomp_hash *hash, uint16_t *flags,
                      uint32_t *comp) {
    if (raw <= ZCOMP_SCRATCH)
        return zcomp_pick_small(src, raw, pay, avail, hash, flags, comp);
    return zcomp_pick_large(src, raw, pay, avail, hash, flags, comp);
}

static void zcomp_seal(uint8_t *dst, uint16_t flags, uint32_t raw,
                       uint32_t comp, uint64_t sum) {
    uint32_t i;
    dst[0] = (uint8_t)ZCOMP_MAGIC;
    dst[1] = (uint8_t)(ZCOMP_MAGIC >> 8);
    dst[2] = (uint8_t)flags;
    dst[3] = (uint8_t)(flags >> 8);
    dst[4] = (uint8_t)raw;
    dst[5] = (uint8_t)(raw >> 8);
    dst[6] = (uint8_t)(raw >> 16);
    dst[7] = (uint8_t)(raw >> 24);
    dst[8] = (uint8_t)comp;
    dst[9] = (uint8_t)(comp >> 8);
    dst[10] = (uint8_t)(comp >> 16);
    dst[11] = (uint8_t)(comp >> 24);
    for (i = 0; i < 8u; i++) dst[12u + i] = (uint8_t)(sum >> (8u * i));
}

int zcomp_frame_encode(const uint8_t *src, size_t src_n, uint8_t *dst,
                       size_t dst_cap, size_t *out_n, zcomp_hash *hash) {
    uint16_t flags = ZCOMP_FLAG_STORE;
    uint32_t comp = 0;
    uint32_t avail;
    int rc = zcomp_args(src, src_n, dst, dst_cap, out_n);
    if (rc) return rc;
    if (dst_cap < ZCOMP_FRAME_BYTES) return ZCOMP_ERR_NOSPACE;
    avail = (uint32_t)(dst_cap - ZCOMP_FRAME_BYTES);
    rc = zcomp_pick(src, (uint32_t)src_n, dst + ZCOMP_FRAME_BYTES, avail, hash,
                    &flags, &comp);
    if (rc) return rc;
    zcomp_seal(dst, flags, (uint32_t)src_n, comp, zcomp_fnv1a64(src, src_n));
    *out_n = (size_t)ZCOMP_FRAME_BYTES + comp;
    return ZCOMP_OK;
}

static int zcomp_hdr(const uint8_t *src, size_t src_n, uint16_t *flags,
                     uint32_t *raw, uint32_t *comp, uint64_t *sum) {
    uint16_t fl;
    uint32_t i;
    uint64_t digest = 0;
    if (src_n < ZCOMP_FRAME_BYTES || !src) return ZCOMP_ERR_FORMAT;
    if ((uint16_t)(src[0] | ((uint16_t)src[1] << 8)) != (uint16_t)ZCOMP_MAGIC)
        return ZCOMP_ERR_FORMAT;
    fl = (uint16_t)(src[2] | ((uint16_t)src[3] << 8));
    if ((fl & (uint16_t)~(ZCOMP_FLAG_STORE | ZCOMP_FLAG_RLE)) != 0)
        return ZCOMP_ERR_FORMAT;
    if ((fl & ZCOMP_FLAG_STORE) && (fl & ZCOMP_FLAG_RLE)) return ZCOMP_ERR_FORMAT;
    *raw = (uint32_t)src[4] | ((uint32_t)src[5] << 8) | ((uint32_t)src[6] << 16) |
           ((uint32_t)src[7] << 24);
    *comp = (uint32_t)src[8] | ((uint32_t)src[9] << 8) |
            ((uint32_t)src[10] << 16) | ((uint32_t)src[11] << 24);
    for (i = 0; i < 8u; i++) digest |= (uint64_t)src[12u + i] << (8u * i);
    *sum = digest;
    if ((size_t)ZCOMP_FRAME_BYTES + *comp != src_n) return ZCOMP_ERR_FORMAT;
    if ((fl & ZCOMP_FLAG_STORE) && *comp != *raw) return ZCOMP_ERR_FORMAT;
    *flags = fl;
    return ZCOMP_OK;
}

static int zcomp_inflate(uint16_t flags, const uint8_t *pay, uint32_t comp,
                         uint8_t *dst, uint32_t raw, size_t *got) {
    if (flags & ZCOMP_FLAG_STORE) {
        if (comp) memcpy(dst, pay, comp);
        *got = comp;
        return ZCOMP_OK;
    }
    if (flags & ZCOMP_FLAG_RLE)
        return zcomp_rle_decompress(pay, comp, dst, raw, got);
    return zcomp_lz_decompress(pay, comp, dst, raw, got);
}

static int zcomp_open(uint16_t flags, const uint8_t *pay, uint32_t comp,
                      uint8_t *dst, size_t dst_cap, uint32_t raw, uint64_t sum,
                      size_t *out_n) {
    size_t got = 0;
    int rc;
    if (raw > dst_cap) return ZCOMP_ERR_NOSPACE;
    if (raw && !dst) return ZCOMP_ERR_ARG;
    rc = zcomp_inflate(flags, pay, comp, dst, raw, &got);
    if (rc) return rc;
    if (got != raw) return ZCOMP_ERR_FORMAT;
    if (zcomp_fnv1a64(dst, got) != sum) return ZCOMP_ERR_CHECK;
    *out_n = got;
    return ZCOMP_OK;
}

int zcomp_frame_decode(const uint8_t *src, size_t src_n, uint8_t *dst,
                       size_t dst_cap, size_t *out_n) {
    uint16_t flags = 0;
    uint32_t raw = 0;
    uint32_t comp = 0;
    uint64_t sum = 0;
    int rc = zcomp_args(src, src_n, dst, dst_cap, out_n);
    if (rc) return rc;
    rc = zcomp_hdr(src, src_n, &flags, &raw, &comp, &sum);
    if (rc) return rc;
    return zcomp_open(flags, src + ZCOMP_FRAME_BYTES, comp, dst, dst_cap, raw,
                      sum, out_n);
}
