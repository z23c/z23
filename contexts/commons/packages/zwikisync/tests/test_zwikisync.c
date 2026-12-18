/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "scenario.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void unchanged(const struct zws_fixture *fixture,
                      const struct zws_fixture *before)
{
    assert(memcmp(fixture, before, sizeof *fixture) == 0);
}

static void reject_reconcile(struct zws_fixture *fixture,
                             const struct zws_edit_range *edits, size_t count)
{
    struct zws_fixture before = *fixture;
    assert(!zws_reconcile_file(&fixture->index, 101, 99, 4000, edits, count));
    unchanged(fixture, &before);
}

static void test_model(void)
{
    struct zws_fixture fixture, before;
    assert(zws_fixture_init(&fixture));
    assert(zws_index_validate(&fixture.index));
    assert(fixture.index.chapter_count == 2 && fixture.index.file_count == 3);
    assert(fixture.index.claim_count == 5);

    before = fixture;
    assert(!zws_add_chapter(&fixture.index, &fixture.chapters[0]));
    unchanged(&fixture, &before);
    struct zws_chapter duplicate = fixture.chapters[0];
    assert(!zws_add_chapter(&fixture.index, &duplicate));
    unchanged(&fixture, &before);
    assert(!zws_add_chapter(&fixture.index, NULL));
    unchanged(&fixture, &before);

    struct zws_file_entry extra = fixture.files[0];
    extra.file_id = 999;
    assert(!zws_add_file(&fixture.index, &extra));
    unchanged(&fixture, &before);
    fixture.index.file_count = 2;
    before = fixture;
    duplicate.chapter_id = 16;
    extra = fixture.files[0];
    assert(!zws_add_file(&fixture.index, &extra));
    unchanged(&fixture, &before);
    extra.file_id = 999;
    extra.survival_30d = NAN;
    assert(!zws_add_file(&fixture.index, &extra));
    unchanged(&fixture, &before);
    extra.survival_30d = INFINITY;
    assert(!zws_add_file(&fixture.index, &extra));
    unchanged(&fixture, &before);
    extra.survival_30d = 0.5;
    extra.market_risk_prob = -0.1;
    assert(!zws_add_file(&fixture.index, &extra));
    unchanged(&fixture, &before);
    extra.market_risk_prob = 0.5;
    extra.fixup_density = INFINITY;
    assert(!zws_add_file(&fixture.index, &extra));
    unchanged(&fixture, &before);

    fixture.index.file_count = 3;
    before = fixture;
    struct zws_claim claim = fixture.claims[0];
    assert(!zws_add_claim(&fixture.index, &claim));
    unchanged(&fixture, &before);
    claim.claim_id = 999;
    claim.line_start = 0;
    assert(!zws_add_claim(&fixture.index, &claim));
    unchanged(&fixture, &before);
    claim.line_start = 8;
    claim.line_end = 7;
    assert(!zws_add_claim(&fixture.index, &claim));
    unchanged(&fixture, &before);

    struct zws_index bad;
    memset(&bad, 0x5a, sizeof bad);
    struct zws_index bad_before = bad;
    assert(!zws_index_init(&bad, fixture.chapters, 2,
                           (struct zws_file_entry *)fixture.chapters, 1,
                           fixture.claims, 6));
    assert(memcmp(&bad, &bad_before, sizeof bad) == 0);
}

static void test_reconcile(void)
{
    struct zws_fixture fixture;
    assert(zws_fixture_init(&fixture));
    const struct zws_edit_range edits[] = {{70, 72, 3}, {45, 45, -2}};
    assert(zws_reconcile_file(&fixture.index, 101, UINT64_C(0xabcd), 4001, edits, 2));
    assert(fixture.files[0].alive_lines == 4001);
    assert(fixture.files[0].content_digest == UINT64_C(0xabcd));
    assert(fixture.claims[0].status == ZWS_CLAIM_STALE);
    assert(fixture.claims[0].line_start == 40 && fixture.claims[0].line_end == 60);
    assert(fixture.claims[1].status == ZWS_CLAIM_FRESH);
    assert(fixture.claims[1].line_start == 91 && fixture.claims[1].line_end == 111);
    assert(fixture.claims[2].line_start == 10);

    const struct zws_edit_range zero[] = {{0, 4, 0}};
    reject_reconcile(&fixture, zero, 1);
    const struct zws_edit_range reverse[] = {{9, 8, 0}};
    reject_reconcile(&fixture, reverse, 1);
    const struct zws_edit_range beyond[] = {{1, 4002, 0}};
    reject_reconcile(&fixture, beyond, 1);
    const struct zws_edit_range overlap[] = {{10, 20, 0}, {20, 30, 1}};
    reject_reconcile(&fixture, overlap, 2);
    reject_reconcile(&fixture, (const struct zws_edit_range *)fixture.claims, 1);
    reject_reconcile(&fixture, NULL, 1);

    assert(zws_fixture_init(&fixture));
    const struct zws_edit_range underflow[] = {{10, 20, -50}};
    assert(zws_reconcile_file(&fixture.index, 101, 7, 4000, underflow, 1));
    assert(fixture.claims[0].status == ZWS_CLAIM_BROKEN);
    assert(fixture.claims[0].line_start == 40 && fixture.claims[0].line_end == 60);
    assert(fixture.claims[1].status == ZWS_CLAIM_FRESH);
    assert(fixture.claims[1].line_start == 40 && fixture.claims[1].line_end == 60);

    assert(zws_fixture_init(&fixture));
    fixture.files[0].alive_lines = UINT32_MAX;
    fixture.claims[0].line_start = UINT32_MAX - 5;
    fixture.claims[0].line_end = UINT32_MAX - 4;
    const struct zws_edit_range overflow[] = {{1, 2, 10}};
    assert(zws_reconcile_file(&fixture.index, 101, 8, UINT32_MAX, overflow, 1));
    assert(fixture.claims[0].status == ZWS_CLAIM_BROKEN);
    assert(fixture.claims[0].line_start == UINT32_MAX - 5);
    assert(fixture.claims[1].line_start == 100 && fixture.claims[1].line_end == 120);

    const struct zws_edit_range cancelling[] = {{3, 4, -10}, {1, 2, 10}};
    assert(zws_reconcile_file(&fixture.index, 101, 10, UINT32_MAX, cancelling, 2));
    assert(fixture.claims[0].status == ZWS_CLAIM_BROKEN);
    fixture.claims[0].status = ZWS_CLAIM_FRESH;
    assert(zws_reconcile_file(&fixture.index, 101, 11, UINT32_MAX, cancelling, 2));
    assert(fixture.claims[0].status == ZWS_CLAIM_FRESH);
    assert(fixture.claims[0].line_start == UINT32_MAX - 5);

    assert(zws_fixture_init(&fixture));
    const struct zws_edit_range truncate[] = {{40, 45, 0}};
    assert(zws_reconcile_file(&fixture.index, 101, 9, 50, truncate, 1));
    assert(fixture.claims[0].status == ZWS_CLAIM_BROKEN);
    assert(fixture.claims[1].status == ZWS_CLAIM_BROKEN);
}

static void test_rank(void)
{
    struct zws_fixture fixture;
    assert(zws_fixture_init(&fixture));
    struct zws_chapter_rollup rollup;
    assert(zws_chapter_rollup(&fixture.index, 16, &rollup));
    assert(rollup.file_count == 2 && rollup.stale_claims == 1 && rollup.broken_claims == 1);
    assert(fabs(rollup.fill_ratio - 0.625) < 1e-12);
    assert(fabs(rollup.weighted_survival_30d - 0.88) < 1e-12);
    assert(fabs(rollup.weighted_market_risk - (0.8 + 1.56) / 6.0) < 1e-12);
    assert(rollup.grade == 'C');
    assert(zws_chapter_rollup(&fixture.index, 17, &rollup) && rollup.grade == 'B');
    memset(&rollup, 0x5a, sizeof rollup);
    struct zws_chapter_rollup saved = rollup;
    assert(!zws_chapter_rollup(&fixture.index, 999, &rollup));
    assert(memcmp(&rollup, &saved, sizeof rollup) == 0);

    uint64_t ids[3] = {9, 9, 9};
    size_t count = 9;
    assert(zws_top_risk_files(&fixture.index, ids, 3, &count));
    assert(count == 3 && ids[0] == 102 && ids[1] == 101 && ids[2] == 103);
    uint64_t sentinel[3] = {7, 7, 7};
    count = 77;
    assert(!zws_top_risk_files(&fixture.index, sentinel, 2, &count));
    assert(count == 77 && sentinel[0] == 7 && sentinel[2] == 7);
    struct zws_fixture before = fixture;
    assert(!zws_top_risk_files(&fixture.index, (uint64_t *)fixture.files, 3, &count));
    assert(count == 77);
    unchanged(&fixture, &before);
    assert(!zws_top_risk_files(&fixture.index, sentinel, 3,
                               (size_t *)&fixture.index.file_count));
    assert(fixture.index.file_count == 3 && sentinel[0] == 7);
}

static void test_render(void)
{
    struct zws_fixture fixture;
    assert(zws_fixture_init(&fixture));
    char out[2048], second[2048], before[2048];
    size_t length = 77, second_length = 0;
    assert(zws_render_file_card_json(&fixture.index, 103, out, sizeof out, &length));
    assert(length == strlen(out));
    assert(strstr(out, "\"path\":\"contexts/commons/cards.c\""));
    assert(strstr(out, "\\\"") && strstr(out, "\\\\") && strstr(out, "\\u000a"));
    assert(strstr(out, "\"status\":\"FRESH\""));
    assert(strstr(out, "\"market_fragility_odds\":0.25"));
    assert(zws_render_file_card_json(&fixture.index, 103, second, sizeof second,
                                     &second_length));
    assert(length == second_length && !strcmp(out, second));

    assert(zws_render_file_card_md(&fixture.index, 102, out, sizeof out, &length));
    assert(strstr(out, "# engine/reducer/legacy.c"));
    assert(strstr(out, "progress=1250000/2000000"));
    assert(strstr(out, "survival_pct=72"));
    assert(strstr(out, "[STALE]") && strstr(out, "[BROKEN]"));

    memset(out, '!', sizeof out);
    memcpy(before, out, sizeof out);
    length = 777;
    assert(!zws_render_file_card_json(&fixture.index, 103, out, 16, &length));
    assert(length == 777 && !memcmp(out, before, sizeof out));
    struct zws_fixture fixture_before = fixture;
    assert(!zws_render_file_card_md(&fixture.index, 101, (char *)fixture.files,
                                    512, &length));
    assert(length == 777);
    unchanged(&fixture, &fixture_before);
    assert(!zws_render_file_card_json(&fixture.index, 101, NULL, 20, &length));
    assert(length == 777);

    fixture.files[0].market_risk_prob = 1.0;
    assert(zws_render_file_card_json(&fixture.index, 101, out, sizeof out, &length));
    assert(strstr(out, "\"market_fragility_odds\":null"));
    assert(zws_render_file_card_md(&fixture.index, 101, out, sizeof out, &length));
    assert(strstr(out, "odds=certain"));
}

static void test_digest(void)
{
    struct zws_fixture fixture;
    assert(zws_fixture_init(&fixture));
    uint64_t digest = zws_index_digest(&fixture.index);
    (void)printf("zwikisync_golden=%016" PRIx64 "\n", digest);
    assert(digest == ZWS_GOLDEN_DIGEST);
    fixture.chapters[0].name[40] = 'x';
    assert(zws_index_digest(&fixture.index) == digest);
    fixture.claims[0].status = ZWS_CLAIM_STALE;
    assert(zws_index_digest(&fixture.index) != digest);
    fixture.index.file_count = 4;
    assert(zws_index_digest(&fixture.index) == 0);
}

int main(void)
{
    test_model();
    test_reconcile();
    test_rank();
    test_render();
    test_digest();
    (void)puts("zwikisync tests ok");
    return 0;
}
