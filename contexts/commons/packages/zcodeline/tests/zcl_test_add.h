/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Included by tests/test_zcodeline.c after the shared helpers. */

static void test_add(void)
{
    struct zcl_line_rec storage[3];
    struct zcl_line_rec saved[3];
    struct zcl_line_rec line;
    struct zcl_ledger led;
    struct zcl_ledger snap;
    memset(storage, 0x5a, sizeof storage);
    zcl_ledger_init(&led, storage, 2);
    fill(&line, 1, 10, 7, ZCL_AUTHOR_HUMAN, 4);
    assert(zcl_ledger_add_line(&led, &line));
    assert(led.count == 1);
    assert(storage[0].line_id == 1);
    assert(((unsigned char *)&storage[1])[0] == 0x5a);
    hold(&led, storage, 3, &snap, saved);
    line.line_id = 1;
    assert(!zcl_ledger_add_line(&led, &line));
    same(&led, storage, 3, &snap, saved);
    fill(&line, 2, 10, 7, 6, 4);
    assert(!zcl_ledger_add_line(&led, &line));
    same(&led, storage, 3, &snap, saved);
    fill(&line, 2, 10, 7, ZCL_AUTHOR_UNKNOWN, 0);
    assert(!zcl_ledger_add_line(&led, &line));
    same(&led, storage, 3, &snap, saved);
    fill(&line, 2, 10, 7, ZCL_AUTHOR_AGENT_4, 4);
    line.flags = 4;
    assert(!zcl_ledger_add_line(&led, &line));
    same(&led, storage, 3, &snap, saved);
    fill(&line, 2, 10, 7, ZCL_AUTHOR_AGENT_4, 4);
    line.flags = ZCL_FLAG_DEAD;
    line.death_tick = 3;
    assert(!zcl_ledger_add_line(&led, &line));
    same(&led, storage, 3, &snap, saved);
    assert(!zcl_ledger_add_line(NULL, &line));
    assert(!zcl_ledger_add_line(&led, NULL));
    assert(!zcl_ledger_add_line(&led, &storage[0]));
    same(&led, storage, 3, &snap, saved);
    fill(&line, 2, 10, 7, ZCL_AUTHOR_UNKNOWN, 4);
    assert(zcl_ledger_add_line(&led, &line));
    fill(&line, 3, 10, 7, ZCL_AUTHOR_HUMAN, 4);
    hold(&led, storage, 3, &snap, saved);
    assert(!zcl_ledger_add_line(&led, &line));
    same(&led, storage, 3, &snap, saved);
    line.flags = ZCL_FLAG_DEAD;
    line.death_tick = 4;
    line.line_id = 9;
    zcl_ledger_init(&led, storage, 2);
    assert(zcl_ledger_add_line(&led, &line));
    assert(storage[0].flags == ZCL_FLAG_DEAD);
    assert(storage[0].death_tick == 4);
}

static void test_mutate(void)
{
    struct zcl_line_rec storage[2];
    struct zcl_line_rec saved[2];
    struct zcl_line_rec line;
    struct zcl_ledger led;
    struct zcl_ledger snap;
    memset(storage, 0, sizeof storage);
    zcl_ledger_init(&led, storage, 2);
    fill(&line, 5, 1, 2, ZCL_AUTHOR_AGENT_1, 8);
    assert(zcl_ledger_add_line(&led, &line));
    assert(zcl_ledger_mark_churn(&led, 5, 0));
    assert(zcl_ledger_mark_churn(&led, 5, 1));
    assert(storage[0].churn_count == 2);
    assert(storage[0].fixup_count == 1);
    assert(zcl_ledger_record_test_hit(&led, 5, 0));
    assert(zcl_ledger_record_test_hit(&led, 5, 4));
    assert(storage[0].test_hits == 4);
    hold(&led, storage, 2, &snap, saved);
    assert(!zcl_ledger_mark_churn(&led, 5, 2));
    assert(!zcl_ledger_mark_churn(&led, 99, 1));
    assert(!zcl_ledger_record_test_hit(&led, 99, 1));
    same(&led, storage, 2, &snap, saved);
    assert(!zcl_ledger_retire_line(&led, 5, 7));
    same(&led, storage, 2, &snap, saved);
    assert(zcl_ledger_retire_line(&led, 5, 8));
    assert(storage[0].flags == ZCL_FLAG_DEAD);
    assert(storage[0].death_tick == 8);
    hold(&led, storage, 2, &snap, saved);
    assert(!zcl_ledger_retire_line(&led, 5, 9));
    assert(!zcl_ledger_mark_churn(&led, 5, 0));
    assert(!zcl_ledger_record_test_hit(&led, 5, 1));
    same(&led, storage, 2, &snap, saved);
    fill(&line, 6, 1, 2, ZCL_AUTHOR_HUMAN, 3);
    line.churn_count = UINT32_MAX;
    line.fixup_count = UINT32_MAX;
    line.test_hits = UINT32_MAX;
    assert(zcl_ledger_add_line(&led, &line));
    assert(zcl_ledger_mark_churn(&led, 6, 1));
    assert(zcl_ledger_record_test_hit(&led, 6, 5));
    assert(storage[1].churn_count == UINT32_MAX);
    assert(storage[1].fixup_count == UINT32_MAX);
    assert(storage[1].test_hits == UINT32_MAX);
}
