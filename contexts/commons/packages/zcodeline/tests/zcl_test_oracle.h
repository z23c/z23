/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Included by tests/test_zcodeline.c after the shared helpers. */

static void test_oracle(void)
{
    struct zcl_line_rec storage[4];
    struct zcl_line_rec line;
    struct zcl_ledger led;
    struct zcl_scorecard card;
    struct zcl_scorecard card_saved;
    struct zcl_hotspot hot[3];
    uint32_t alive = 7;
    uint32_t total = 7;
    uint32_t n = 7;
    double ratio = 7.0;
    double expect;
    memset(storage, 0, sizeof storage);
    zcl_ledger_init(&led, storage, 4);
    fill(&line, 2, 11, 7, ZCL_AUTHOR_HUMAN, 5);
    line.churn_count = 4;
    line.fixup_count = 2;
    line.test_hits = 1;
    assert(zcl_ledger_add_line(&led, &line));
    fill(&line, 9, 11, 7, ZCL_AUTHOR_AGENT_2, 5);
    assert(zcl_ledger_add_line(&led, &line));
    assert(zcl_ledger_retire_line(&led, 9, 8));
    fill(&line, 4, 11, 8, ZCL_AUTHOR_HUMAN, 5);
    line.churn_count = 30;
    assert(zcl_ledger_add_line(&led, &line));
    fill(&line, 15, 11, 7, ZCL_AUTHOR_HUMAN, 100);
    assert(zcl_ledger_add_line(&led, &line));
    assert(zcl_commit_survival(&led, 11, 20, &alive, &total, &ratio));
    assert(alive == 2);
    assert(total == 3);
    near(ratio, 2.0 / 3.0);
    alive = 1;
    total = 1;
    ratio = 1;
    assert(zcl_commit_survival(&led, 99, 20, &alive, &total, &ratio));
    assert(alive == 0);
    assert(total == 0);
    assert(ratio == 0.0);
    memset(&card, 0x5c, sizeof card);
    assert(zcl_file_scorecard(&led, 7, 20, &card));
    assert(card.alive == 1);
    assert(card.dead == 1);
    assert(card.total == 2);
    assert(card.survival_ratio == 0.5);
    assert(card.mean_churn == 2.0);
    assert(card.fixup_density == 0.5);
    expect = 0.5 * (frag_of(4, 2, 1, 0) + frag_of(0, 0, 0, 0));
    near(card.fragility_score, expect);
    assert(card.fragility_score >= 0.0);
    assert(card.fragility_score <= 1.0);
    memcpy(&card_saved, &card, sizeof card);
    assert(!zcl_file_scorecard(NULL, 7, 20, &card));
    assert(memcmp(&card, &card_saved, sizeof card) == 0);
    assert(zcl_top_hotspots(&led, 20, hot, 3, &n));
    assert(n == 2);
    assert(hot[0].line_id == 4);
    assert(hot[1].line_id == 2);
    assert(hot[0].fragility >= hot[1].fragility);
    n = 9;
    assert(zcl_top_hotspots(&led, 20, hot, 1, &n));
    assert(n == 1);
    assert(hot[0].line_id == 4);
    assert(!zcl_commit_survival(NULL, 11, 20, &alive, &total, &ratio));
    assert(!zcl_top_hotspots(&led, 20, hot, 2, NULL));
}
