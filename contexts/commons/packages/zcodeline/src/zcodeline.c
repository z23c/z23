/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcl_internal.h"

#include "zcontract/zcontract.h"

#include <string.h>

static_assert(sizeof(struct zcl_line_rec) == 56, "line record layout");
static_assert(ZCL_AUTHOR_HUMAN == 0 && ZCL_AUTHOR_UNKNOWN == 5, "author range");

bool zcl_span_overlap(const void *a, size_t a_n, const void *b, size_t b_n)
{
    if (!a || !b || !a_n || !b_n)
        return false;
    uintptr_t as = (uintptr_t)a;
    uintptr_t bs = (uintptr_t)b;
    if (a_n > UINTPTR_MAX - as || b_n > UINTPTR_MAX - bs)
        return true;
    uintptr_t ae = as + a_n;
    uintptr_t be = bs + b_n;
    return as < be && bs < ae;
}

bool zcl_mul_size(uint32_t n, size_t elem, size_t *out)
{
    if (!out)
        return false;
    if (n && elem > SIZE_MAX / n)
        return false;
    *out = (size_t)n * elem;
    return true;
}

bool zcl_alias_ledger(const struct zcl_ledger *l, const void *p, size_t n)
{
    size_t bytes = 0;
    if (!l)
        return true;
    if (l->recs && l->capacity &&
        !zcl_mul_size(l->capacity, sizeof(struct zcl_line_rec), &bytes))
        return true;
    if (zcl_span_overlap(p, n, l, sizeof *l))
        return true;
    return zcl_span_overlap(p, n, l->recs, bytes);
}

void zcl_store_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

void zcl_store_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

void zcl_store_u64(uint8_t *p, uint64_t v)
{
    zcl_store_u32(p, (uint32_t)v);
    zcl_store_u32(p + 4, (uint32_t)(v >> 32));
}

uint16_t zcl_load_u16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

uint32_t zcl_load_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

uint64_t zcl_load_u64(const uint8_t *p)
{
    return (uint64_t)zcl_load_u32(p) | ((uint64_t)zcl_load_u32(p + 4) << 32);
}

int zcl_at_now(const struct zcl_line_rec *r, uint64_t now)
{
    if (r->birth_tick > now)
        return -2;
    if (!zcl_rec_ok(r))
        return -1;
    if (r->flags == ZCL_FLAG_DEAD && r->death_tick <= now)
        return 0;
    return 1;
}

bool zcl_rec_ok(const struct zcl_line_rec *r)
{
    if (!r || r->author_class > ZCL_AUTHOR_UNKNOWN || r->birth_tick == 0)
        return false;
    if (r->flags == ZCL_FLAG_ALIVE)
        return r->death_tick == 0;
    if (r->flags == ZCL_FLAG_DEAD)
        return r->death_tick >= r->birth_tick;
    return false;
}

bool zcl_ids_unique(const struct zcl_line_rec *recs, uint32_t n)
{
    for (uint32_t i = 1; i < n; ++i)
        for (uint32_t j = 0; j < i; ++j)
            if (recs[i].line_id == recs[j].line_id)
                return false;
    return true;
}

uint32_t zcl_sat_u32(uint32_t a, uint32_t b)
{
    uint64_t sum = (uint64_t)a + (uint64_t)b;
    if (sum > UINT32_MAX)
        return UINT32_MAX;
    return (uint32_t)sum;
}

double zcl_fragility(const struct zcl_line_rec *r)
{
    double churn = (double)r->churn_count;
    double churn_p = churn / (churn + 4.0);
    double fixup_p = 0.0;
    double weight = (double)r->complexity_weight;
    double weight_p = weight / (weight + 8.0);
    double bare = r->test_hits == 0 ? 1.0 : 0.0;
    double score;
    if (r->churn_count) {
        fixup_p = (double)r->fixup_count / churn;
        if (fixup_p > 1.0)
            fixup_p = 1.0;
    }
    score = 0.40 * churn_p + 0.30 * fixup_p + 0.20 * weight_p + 0.10 * bare;
    if (score < 0.0)
        return 0.0;
    if (score > 1.0)
        return 1.0;
    return score;
}

bool zcl_fnv2(const void *a, size_t a_n, const void *b, size_t b_n, uint64_t *out)
{
    struct zcontract_digest digest;
    if (!out)
        return false;
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, a, a_n) != ZCONTRACT_OK)
        return false;
    if (zcontract_digest_update(&digest, b, b_n) != ZCONTRACT_OK)
        return false;
    *out = zcontract_digest_finish(&digest);
    return true;
}

static int zcl_trim_byte(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static void zcl_trim(const char *text, size_t len, size_t *begin, size_t *end)
{
    size_t i = 0;
    size_t j = len;
    while (i < j && zcl_trim_byte(text[i]))
        ++i;
    while (j > i && zcl_trim_byte(text[j - 1]))
        --j;
    *begin = i;
    *end = j;
}

uint64_t zcl_line_hash(uint64_t birth_commit_hash, uint32_t file_id,
                       uint32_t ordinal, const char *text, size_t len)
{
    size_t begin = 0;
    size_t end = 0;
    uint8_t prefix[24];
    struct zcontract_digest digest;
    if (len && !text)
        return 0;
    if (text)
        zcl_trim(text, len, &begin, &end);
    zcl_store_u64(prefix, birth_commit_hash);
    zcl_store_u32(prefix + 8, file_id);
    zcl_store_u32(prefix + 12, ordinal);
    zcl_store_u64(prefix + 16, (uint64_t)(end - begin));
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, "zcodeline.line.v1", 18) != ZCONTRACT_OK)
        return 0;
    if (zcontract_digest_update(&digest, prefix, sizeof prefix) != ZCONTRACT_OK)
        return 0;
    if (end > begin &&
        zcontract_digest_update(&digest, text + begin, end - begin) != ZCONTRACT_OK)
        return 0;
    return zcontract_digest_finish(&digest);
}

static int kat_one(struct zcl_ledger *l, uint64_t commit, uint32_t file,
                   uint32_t ordinal, const char *text, uint8_t author,
                   uint16_t chapter, uint64_t birth, uint16_t weight,
                   uint64_t *id_out)
{
    struct zcl_line_rec line;
    uint64_t id = zcl_line_hash(commit, file, ordinal, text, strlen(text));
    memset(&line, 0, sizeof line);
    line.line_id = id;
    line.birth_commit = commit;
    line.file_id = file;
    line.chapter_id = chapter;
    line.author_class = author;
    line.flags = ZCL_FLAG_ALIVE;
    line.birth_tick = birth;
    line.complexity_weight = weight;
    if (!zcl_ledger_add_line(l, &line))
        return 0;
    if (id_out)
        *id_out = id;
    return 1;
}

static int kat_fill(struct zcl_ledger *l, struct zcl_line_rec *recs)
{
    uint64_t alpha = 0;
    uint64_t beta = 0;
    zcl_ledger_init(l, recs, 3);
    if (!kat_one(l, UINT64_C(0xA1), 3, 1, " alpha ", ZCL_AUTHOR_HUMAN, 16, 5, 2,
                 &alpha))
        return 0;
    if (!kat_one(l, UINT64_C(0xA1), 3, 2, "beta", ZCL_AUTHOR_AGENT_2, 16, 5, 1,
                 &beta))
        return 0;
    if (!kat_one(l, UINT64_C(0xB2), 9, 3, "gamma", ZCL_AUTHOR_UNKNOWN, 4, 4, 0,
                 NULL))
        return 0;
    if (!zcl_ledger_mark_churn(l, alpha, 1))
        return 0;
    if (!zcl_ledger_record_test_hit(l, alpha, 3))
        return 0;
    if (!zcl_ledger_retire_line(l, beta, 9))
        return 0;
    return 1;
}

uint64_t zcl_known_digest(void)
{
    struct zcl_line_rec recs[3];
    struct zcl_ledger ledger;
    uint8_t buf[ZCL_WIRE_HEADER_BYTES + ZCL_WIRE_REC_BYTES * 3];
    size_t n = 0;
    uint64_t digest = 0;
    if (!kat_fill(&ledger, recs))
        return 0;
    if (!zcl_ledger_encode(&ledger, buf, sizeof buf, &n))
        return 0;
    if (!zcl_fnv2(buf, n, NULL, 0, &digest))
        return 0;
    return digest;
}
