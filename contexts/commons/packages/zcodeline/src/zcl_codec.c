/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcl_internal.h"

#include "zcontract/zcontract.h"

#include <string.h>

static void zcl_store_prefix(uint8_t p[12], uint32_t count)
{
    p[0] = 'Z';
    p[1] = 'C';
    p[2] = 'L';
    p[3] = 'N';
    zcl_store_u16(p + 4, (uint16_t)ZCL_WIRE_VERSION);
    zcl_store_u16(p + 6, 0);
    zcl_store_u32(p + 8, count);
}

static int zcl_prefix_ok(const uint8_t *p, uint32_t *count)
{
    if (p[0] != 'Z' || p[1] != 'C' || p[2] != 'L' || p[3] != 'N')
        return 0;
    if (zcl_load_u16(p + 4) != ZCL_WIRE_VERSION)
        return 0;
    if (zcl_load_u16(p + 6) != 0)
        return 0;
    *count = zcl_load_u32(p + 8);
    return 1;
}

static void zcl_store_rec(uint8_t *p, const struct zcl_line_rec *r)
{
    memset(p, 0, ZCL_WIRE_REC_BYTES);
    zcl_store_u64(p, r->line_id);
    zcl_store_u64(p + 8, r->birth_commit);
    zcl_store_u32(p + 16, r->file_id);
    zcl_store_u16(p + 20, r->chapter_id);
    p[22] = r->author_class;
    p[23] = r->flags;
    zcl_store_u64(p + 24, r->birth_tick);
    zcl_store_u64(p + 32, r->death_tick);
    zcl_store_u32(p + 40, r->churn_count);
    zcl_store_u32(p + 44, r->fixup_count);
    zcl_store_u32(p + 48, r->test_hits);
    zcl_store_u16(p + 52, r->complexity_weight);
}

static void zcl_load_rec(const uint8_t *p, struct zcl_line_rec *r, uint16_t *reserved)
{
    memset(r, 0, sizeof *r);
    r->line_id = zcl_load_u64(p);
    r->birth_commit = zcl_load_u64(p + 8);
    r->file_id = zcl_load_u32(p + 16);
    r->chapter_id = zcl_load_u16(p + 20);
    r->author_class = p[22];
    r->flags = p[23];
    r->birth_tick = zcl_load_u64(p + 24);
    r->death_tick = zcl_load_u64(p + 32);
    r->churn_count = zcl_load_u32(p + 40);
    r->fixup_count = zcl_load_u32(p + 44);
    r->test_hits = zcl_load_u32(p + 48);
    r->complexity_weight = zcl_load_u16(p + 52);
    *reserved = zcl_load_u16(p + 54);
}

static int zcl_encode_ok(const struct zcl_ledger *l)
{
    if (!l || l->count > l->capacity)
        return 0;
    if (l->count && !l->recs)
        return 0;
    for (uint32_t i = 0; i < l->count; ++i)
        if (!zcl_rec_ok(&l->recs[i]))
            return 0;
    if (l->count && !zcl_ids_unique(l->recs, l->count))
        return 0;
    return 1;
}

static int zcl_need_bytes(uint32_t count, size_t *need)
{
    size_t body = 0;
    if (!zcl_mul_size(count, ZCL_WIRE_REC_BYTES, &body))
        return 0;
    if (body > SIZE_MAX - ZCL_WIRE_HEADER_BYTES)
        return 0;
    *need = ZCL_WIRE_HEADER_BYTES + body;
    return 1;
}

static bool zcl_sum_recs(const uint8_t prefix[12], const struct zcl_ledger *l,
                         uint64_t *sum)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, prefix, 12) != ZCONTRACT_OK)
        return false;
    for (uint32_t i = 0; i < l->count; ++i) {
        uint8_t rec[ZCL_WIRE_REC_BYTES];
        zcl_store_rec(rec, &l->recs[i]);
        if (zcontract_digest_update(&digest, rec, sizeof rec) != ZCONTRACT_OK)
            return false;
    }
    *sum = zcontract_digest_finish(&digest);
    return true;
}

static int zcl_wire_recs_ok(const uint8_t *recs, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i) {
        struct zcl_line_rec line;
        uint16_t reserved = 1;
        zcl_load_rec(recs + (size_t)i * ZCL_WIRE_REC_BYTES, &line, &reserved);
        if (reserved != 0 || !zcl_rec_ok(&line))
            return 0;
        for (uint32_t j = 0; j < i; ++j) {
            uint64_t prior = zcl_load_u64(recs + (size_t)j * ZCL_WIRE_REC_BYTES);
            if (prior == line.line_id)
                return 0;
        }
    }
    return 1;
}

bool zcl_ledger_encode(const struct zcl_ledger *l, uint8_t *buf, size_t cap,
                       size_t *out_len)
{
    uint8_t prefix[12];
    size_t need = 0;
    uint64_t sum = 0;
    if (!l || !buf || !out_len || !zcl_encode_ok(l))
        return false;
    if (!zcl_need_bytes(l->count, &need) || cap < need)
        return false;
    if (zcl_alias_ledger(l, buf, cap) || zcl_alias_ledger(l, out_len, sizeof *out_len))
        return false;
    if (zcl_span_overlap(buf, cap, out_len, sizeof *out_len))
        return false;
    zcl_store_prefix(prefix, l->count);
    if (!zcl_sum_recs(prefix, l, &sum))
        return false;
    memcpy(buf, prefix, sizeof prefix);
    zcl_store_u64(buf + 12, sum);
    for (uint32_t i = 0; i < l->count; ++i)
        zcl_store_rec(buf + ZCL_WIRE_HEADER_BYTES + (size_t)i * ZCL_WIRE_REC_BYTES,
                      &l->recs[i]);
    *out_len = need;
    return true;
}

static int zcl_decode_span_ok(const uint8_t *buf, size_t len,
                              const struct zcl_ledger *out_l,
                              const struct zcl_line_rec *storage, uint32_t cap)
{
    size_t store_bytes = 0;
    if (!zcl_mul_size(cap, sizeof *storage, &store_bytes))
        return 0;
    if (zcl_span_overlap(buf, len, out_l, sizeof *out_l))
        return 0;
    if (zcl_span_overlap(buf, len, storage, store_bytes))
        return 0;
    if (zcl_span_overlap(out_l, sizeof *out_l, storage, store_bytes))
        return 0;
    return 1;
}

static int zcl_decode_frame(const uint8_t *buf, size_t len, uint32_t cap,
                            uint32_t *count)
{
    size_t need = 0;
    uint64_t expect = 0;
    if (!zcl_prefix_ok(buf, count))
        return 0;
    if (!zcl_need_bytes(*count, &need) || len != need || *count > cap)
        return 0;
    if (!zcl_fnv2(buf, 12, buf + ZCL_WIRE_HEADER_BYTES,
                  need - ZCL_WIRE_HEADER_BYTES, &expect))
        return 0;
    if (zcl_load_u64(buf + 12) != expect)
        return 0;
    return zcl_wire_recs_ok(buf + ZCL_WIRE_HEADER_BYTES, *count);
}

bool zcl_ledger_decode(const uint8_t *buf, size_t len, struct zcl_ledger *out_l,
                       struct zcl_line_rec *storage, uint32_t cap)
{
    uint32_t count = 0;
    if (!buf || !out_l || !storage || len < ZCL_WIRE_HEADER_BYTES)
        return false;
    if (!zcl_decode_span_ok(buf, len, out_l, storage, cap))
        return false;
    if (!zcl_decode_frame(buf, len, cap, &count))
        return false;
    for (uint32_t i = 0; i < count; ++i) {
        uint16_t reserved = 0;
        zcl_load_rec(buf + ZCL_WIRE_HEADER_BYTES + (size_t)i * ZCL_WIRE_REC_BYTES,
                     &storage[i], &reserved);
    }
    out_l->recs = storage;
    out_l->capacity = cap;
    out_l->count = count;
    return true;
}
