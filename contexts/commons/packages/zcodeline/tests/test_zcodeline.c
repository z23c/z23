/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "zcodeline/zcodeline.h"
#include "zcontract/zcontract.h"

static void near(double a, double b)
{
    double d = a - b;
    if (d < 0.0)
        d = -d;
    assert(d < 1e-12);
}

static double frag_of(uint32_t churn, uint32_t fixup, uint32_t hits, uint16_t weight)
{
    double cp = (double)churn / ((double)churn + 4.0);
    double fp = 0.0;
    double wp = (double)weight / ((double)weight + 8.0);
    double bare = hits == 0 ? 1.0 : 0.0;
    double score;
    if (churn) {
        fp = (double)fixup / (double)churn;
        if (fp > 1.0)
            fp = 1.0;
    }
    score = 0.40 * cp + 0.30 * fp + 0.20 * wp + 0.10 * bare;
    if (score < 0.0)
        return 0.0;
    if (score > 1.0)
        return 1.0;
    return score;
}

static void fill(struct zcl_line_rec *r, uint64_t id, uint64_t commit, uint32_t file,
                 uint8_t author, uint64_t birth)
{
    memset(r, 0, sizeof *r);
    r->line_id = id;
    r->birth_commit = commit;
    r->file_id = file;
    r->author_class = author;
    r->flags = ZCL_FLAG_ALIVE;
    r->birth_tick = birth;
}

static void hold(const struct zcl_ledger *l, const struct zcl_line_rec *s, uint32_t n,
                 struct zcl_ledger *ls, struct zcl_line_rec *ss)
{
    *ls = *l;
    memcpy(ss, s, (size_t)n * sizeof *s);
}

static void same(const struct zcl_ledger *l, const struct zcl_line_rec *s, uint32_t n,
                 const struct zcl_ledger *ls, const struct zcl_line_rec *ss)
{
    assert(memcmp(l, ls, sizeof *l) == 0);
    assert(memcmp(s, ss, (size_t)n * sizeof *s) == 0);
}

static void test_hash(void)
{
    uint64_t a = zcl_line_hash(9, 3, 1, " alpha ", 7);
    uint64_t b = zcl_line_hash(9, 3, 1, "\talpha\r\n", 8);
    uint64_t empty = zcl_line_hash(9, 3, 1, NULL, 0);
    assert(a != 0);
    assert(a == b);
    assert(a == zcl_line_hash(9, 3, 1, "alpha", 5));
    assert(a != zcl_line_hash(9, 3, 1, "a  b", 4));
    assert(a != zcl_line_hash(9, 3, 2, "alpha", 5));
    assert(a != zcl_line_hash(8, 3, 1, "alpha", 5));
    assert(a != zcl_line_hash(9, 4, 1, "alpha", 5));
    assert(zcl_line_hash(9, 3, 1, NULL, 4) == 0);
    assert(empty == zcl_line_hash(9, 3, 1, "", 0));
    assert(empty == zcl_line_hash(9, 3, 1, " \t\r\n", 4));
    assert(empty != 0);
}

static void add_alive(struct zcl_ledger *l, uint64_t id, uint8_t author, uint64_t birth)
{
    struct zcl_line_rec line;
    fill(&line, id, 11, 4, author, birth);
    assert(zcl_ledger_add_line(l, &line));
}

#include "zcl_test_add.h"
#include "zcl_test_km.h"
#include "zcl_test_oracle.h"
#include "zcl_test_codec.h"

int main(void)
{
    test_hash();
    test_add();
    test_mutate();
    test_km();
    test_km_edges();
    test_oracle();
    test_codec();
    test_known();
    return 0;
}
