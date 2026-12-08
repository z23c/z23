/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: disjoint volunteer-job feeder proofs, including the native command. */
#include "test/test_core.h"
#include "command/native_command.h"
#include "command/native_dev_contrib_feeder.h"
#include "command/native_contrib_schema.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test/contrib_feeder_fix.h"

int contrib_feeder_extra(void);
int contrib_feeder_card_cap(void);

static int t_emit(void)
{
    struct zcl_dev_contrib_feeder_out *out = tf_new();
    char card[512];
    char doc[1024];
    struct tf_opt o;
    struct json_value rep;
    int bad = 0;
    if (!out) return 1;
    memset(&o, 0, sizeof o);
    tf_bad(&bad, tf_card(card, sizeof card, "bech32m-edge", "codecs-parsers", "S",
                         10, "tests/harness/src/test_bech32.c"));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, card));
    o.backlog = doc;
    o.now = 1700000000;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, !out->ok);
    tf_bad(&bad, out->emitted_count != 1);
    tf_bad(&bad, out->target_open != 6);
    tf_bad(&bad, out->jobs[0].expires_at != o.now + 86400);
    tf_bad(&bad, out->jobs[0].max_attempts != 3);
    tf_bad(&bad, tf_neq(out->jobs[0].base_commit, H40));
    tf_bad(&bad, tf_job(&out->jobs[0], o.now + 86400));
    json_init(&rep);
    tf_bad(&bad, !zcl_dev_contrib_feeder_to_json(out, &rep));
    tf_bad(&bad, tf_neq(json_get_str(json_get(&rep, "schema")), "zcl.contrib_feeder.v1"));
    tf_bad(&bad, json_get_int(json_get(&rep, "emitted_count")) != 1);
    json_free(&rep);
    free(out);
    if (bad) printf("t_emit failed\n");
    return bad;
}

static int t_restrict(void)
{
    struct zcl_dev_contrib_feeder_out *out = tf_new();
    char a[512], b[512], c[512], d[512], e[512], g[512], list[4096], doc[4608];
    struct tf_opt o;
    size_t used = 0;
    int bad = 0;
    if (!out) return 1;
    memset(&o, 0, sizeof o);
    list[0] = '\0';
    tf_bad(&bad, tf_card(a, sizeof a, "bad-core", "codecs-parsers", "S", 10, "core/foo.c"));
    tf_bad(&bad, tf_card(b, sizeof b, "bad-reducer", "codecs-parsers", "S", 10,
                         "engine/reducer/x.c"));
    tf_bad(&bad, tf_card(c, sizeof c, "bad-wallet", "codecs-parsers", "S", 10,
                         "contexts/wallet/w.c"));
    tf_bad(&bad, tf_card(d, sizeof d, "bad-make", "codecs-parsers", "S", 10, "Makefile"));
    tf_bad(&bad, tf_card(e, sizeof e, "bad-dot", "codecs-parsers", "S", 10, "../escape.c"));
    tf_bad(&bad, tf_card(g, sizeof g, "good-card", "codecs-parsers", "S", 10,
                         "tests/harness/src/test_ok.c"));
    tf_bad(&bad, tf_add(list, sizeof list, &used, a, 0));
    tf_bad(&bad, tf_add(list, sizeof list, &used, b, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, c, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, d, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, e, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, g, 1));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, list));
    o.backlog = doc;
    o.now = 1700000000;
    o.target = 6;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, !out->ok);
    tf_bad(&bad, out->rejected_restricted != 5);
    tf_bad(&bad, out->emitted_count != 1);
    tf_bad(&bad, tf_neq(out->jobs[0].card_id, "good-card"));
    free(out);
    if (bad) printf("t_restrict failed\n");
    return bad;
}

static int t_refuse(void)
{
    struct zcl_dev_contrib_feeder_out *out = tf_new();
    char raw[16];
    char card[512];
    char doc[1024];
    struct tf_opt o;
    int bad = 0;
    if (!out) return 1;
    memset(&o, 0, sizeof o);
    o.backlog = "{";
    o.now = 1700000000;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, out->ok);
    tf_bad(&bad, tf_neq(out->error, "bad_backlog"));
    memcpy(raw, "{\"a\":1}", 7);
    raw[7] = '\0';
    raw[8] = 'x';
    o.backlog = raw;
    o.backlog_len = 9;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, out->ok);
    tf_bad(&bad, tf_neq(out->error, "embedded_nul"));
    o.backlog_len = 0;
    tf_bad(&bad, tf_card(card, sizeof card, "good-card", "codecs-parsers", "S", 10,
                         "tests/harness/src/test_ok.c"));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, card));
    o.backlog = doc;
    o.commit = "GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG";
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, out->ok);
    tf_bad(&bad, tf_neq(out->error, "bad_commit"));
    o.commit = NULL;
    o.ttl = 10;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, tf_neq(out->error, "bad_ttl"));
    o.ttl = 0;
    o.area = "not-an-area";
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, tf_neq(out->error, "bad_area"));
    o.area = NULL;
    o.pins = "zz";
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, tf_neq(out->error, "bad_pins"));
    o.pins = NULL;
    o.board = "{";
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, tf_neq(out->error, "bad_board"));
    free(out);
    if (bad) printf("t_refuse failed\n");
    return bad;
}

static int t_board(void)
{
    struct zcl_dev_contrib_feeder_out *out = tf_new();
    char c0[512], c1[512], c2[512], c3[512], list[4096], doc[4608];
    char p0[512], p1[512], p2[512], posts[2048], board[2300];
    struct tf_opt o;
    size_t used = 0;
    int bad = 0;
    if (!out) return 1;
    memset(&o, 0, sizeof o);
    list[0] = '\0';
    tf_bad(&bad, tf_card(c0, sizeof c0, "expired-card", "codecs-parsers", "S", 10,
                         "tests/board/expired.c"));
    tf_bad(&bad, tf_card(c1, sizeof c1, "fresh-card", "codecs-parsers", "S", 10,
                         "tests/board/fresh.c"));
    tf_bad(&bad, tf_card(c2, sizeof c2, "landed-card", "codecs-parsers", "S", 10,
                         "tests/board/landed.c"));
    tf_bad(&bad, tf_card(c3, sizeof c3, "open-card", "codecs-parsers", "S", 10,
                         "tests/board/open.c"));
    tf_bad(&bad, tf_add(list, sizeof list, &used, c0, 0));
    tf_bad(&bad, tf_add(list, sizeof list, &used, c1, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, c2, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, c3, 1));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, list));
    tf_bad(&bad, tf_need(p0, sizeof p0, IDC, PUBB, "expired-card",
                         "tests/board/expired.c", "codecs-parsers", 1700000000));
    tf_bad(&bad, tf_need(p1, sizeof p1, IDD, PUBB, "open-card",
                         "tests/board/open.c", "codecs-parsers", 1700000100));
    tf_bad(&bad, tf_landed(p2, sizeof p2, IDE, PUBB, "landed-card"));
    used = 0;
    posts[0] = '\0';
    tf_bad(&bad, tf_add(posts, sizeof posts, &used, p0, 0));
    tf_bad(&bad, tf_add(posts, sizeof posts, &used, p1, 1));
    tf_bad(&bad, tf_add(posts, sizeof posts, &used, p2, 1));
    tf_bad(&bad, tf_board(board, sizeof board, posts));
    o.backlog = doc;
    o.board = board;
    o.now = 1700000000;
    o.target = 6;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, !out->ok);
    tf_bad(&bad, out->skipped_landed != 1);
    tf_bad(&bad, out->skipped_already_open != 1);
    tf_bad(&bad, out->currently_open != 1);
    tf_bad(&bad, out->emitted_count != 2);
    tf_bad(&bad, tf_neq(out->jobs[0].card_id, "expired-card"));
    tf_bad(&bad, tf_neq(out->jobs[1].card_id, "fresh-card"));
    free(out);
    if (bad) printf("t_board failed\n");
    return bad;
}

static int t_lock(void)
{
    struct zcl_dev_contrib_feeder_out *out = tf_new();
    char a[512], b[512], list[2048], doc[2300], need[512], board[700];
    struct tf_opt o;
    size_t used = 0;
    int bad = 0;
    if (!out) return 1;
    memset(&o, 0, sizeof o);
    list[0] = '\0';
    tf_bad(&bad, tf_card(a, sizeof a, "bech-one", "codecs-parsers", "S", 10,
                         "tests/harness/src/test_bech32.c"));
    tf_bad(&bad, tf_card(b, sizeof b, "bech-two", "codecs-parsers", "S", 10,
                         "tests/harness/src/test_bech32.c"));
    tf_bad(&bad, tf_add(list, sizeof list, &used, a, 0));
    tf_bad(&bad, tf_add(list, sizeof list, &used, b, 1));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, list));
    o.backlog = doc;
    o.now = 1700000000;
    o.target = 6;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, !out->ok);
    tf_bad(&bad, out->emitted_count != 1);
    tf_bad(&bad, out->skipped_path_conflict != 1);
    tf_bad(&bad, tf_neq(out->jobs[0].card_id, "bech-one"));
    tf_bad(&bad, tf_card(a, sizeof a, "child-card", "codecs-parsers", "S", 10,
                         "tests/foo/bar.c"));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, a));
    tf_bad(&bad, tf_need(need, sizeof need, IDC, PUBA, "held-card", "tests/foo/",
                         "codecs-parsers", 1700000100));
    tf_bad(&bad, tf_board(board, sizeof board, need));
    o.backlog = doc;
    o.board = board;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, out->skipped_path_conflict != 1);
    tf_bad(&bad, out->emitted_count != 0);
    tf_bad(&bad, tf_card(a, sizeof a, "safe-card", "codecs-parsers", "S", 10,
                         "tests/foobar.c"));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, a));
    tf_bad(&bad, tf_need(need, sizeof need, IDD, PUBA, "held-card", "tests/foo",
                         "codecs-parsers", 1700000100));
    tf_bad(&bad, tf_board(board, sizeof board, need));
    o.backlog = doc;
    o.board = board;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, out->skipped_path_conflict != 0);
    tf_bad(&bad, out->emitted_count != 1);
    free(out);
    if (bad) printf("t_lock failed\n");
    return bad;
}

static int t_pins(void)
{
    struct zcl_dev_contrib_feeder_out *out = tf_new();
    char a[512], b[512], c[512], d[512], list[4096], doc[4608];
    char n0[512], n1[512], n2[512], posts[1800], board[2000];
    struct tf_opt o;
    size_t used = 0;
    int bad = 0;
    if (!out) return 1;
    memset(&o, 0, sizeof o);
    list[0] = '\0';
    tf_bad(&bad, tf_card(a, sizeof a, "clash-card", "codecs-parsers", "S", 10,
                         "tests/pin/held.c"));
    tf_bad(&bad, tf_card(b, sizeof b, "fresh-card", "codecs-parsers", "S", 10,
                         "tests/pin/fresh.c"));
    tf_bad(&bad, tf_card(c, sizeof c, "held-card", "codecs-parsers", "S", 10,
                         "tests/pin/held.c"));
    tf_bad(&bad, tf_card(d, sizeof d, "victim-card", "codecs-parsers", "S", 10,
                         "tests/pin/victim.c"));
    tf_bad(&bad, tf_add(list, sizeof list, &used, a, 0));
    tf_bad(&bad, tf_add(list, sizeof list, &used, b, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, c, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, d, 1));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, list));
    tf_bad(&bad, tf_need(n0, sizeof n0, IDC, PUBB, "victim-card", "tests/pin/victim.c",
                         "codecs-parsers", 1700000100));
    tf_bad(&bad, tf_need(n1, sizeof n1, IDD, PUBA, "held-card", "tests/pin/held.c",
                         "codecs-parsers", 1700000100));
    tf_bad(&bad, tf_landed(n2, sizeof n2, IDE, PUBB, "fresh-card"));
    used = 0;
    posts[0] = '\0';
    tf_bad(&bad, tf_add(posts, sizeof posts, &used, n0, 0));
    tf_bad(&bad, tf_add(posts, sizeof posts, &used, n1, 1));
    tf_bad(&bad, tf_add(posts, sizeof posts, &used, n2, 1));
    tf_bad(&bad, tf_board(board, sizeof board, posts));
    o.backlog = doc;
    o.board = board;
    o.now = 1700000000;
    o.target = 6;
    o.pins = PUBA;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, !out->ok);
    tf_bad(&bad, out->skipped_landed != 0);
    tf_bad(&bad, out->currently_open != 1);
    tf_bad(&bad, out->skipped_already_open != 1);
    tf_bad(&bad, out->skipped_path_conflict != 1);
    tf_bad(&bad, out->emitted_count != 2);
    tf_bad(&bad, tf_neq(out->jobs[0].card_id, "fresh-card"));
    tf_bad(&bad, tf_neq(out->jobs[1].card_id, "victim-card"));
    free(out);
    if (bad) printf("t_pins failed\n");
    return bad;
}

int test_contrib_feeder(void)
{
    int failures = 0;
    failures += t_emit();
    failures += t_restrict();
    failures += t_refuse();
    failures += t_board();
    failures += t_lock();
    failures += t_pins();
    failures += contrib_feeder_extra();
    failures += contrib_feeder_card_cap();
    if (failures == 0) printf("test_contrib_feeder: all passed\n");
    else printf("test_contrib_feeder: %d FAILED\n", failures);
    return failures;
}
