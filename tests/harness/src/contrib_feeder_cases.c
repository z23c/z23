/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ordering, quota, and command proofs for the feeder. */
#include "test/test_core.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "test/contrib_feeder_fix.h"

static int t_order(void)
{
    struct zcl_dev_contrib_feeder_out *out = tf_new();
    char a[512], b[512], c[512], d[512], list[4096], doc[4608];
    char need[512], board[700];
    struct tf_opt o;
    size_t used = 0;
    int bad = 0;
    if (!out) return 1;
    memset(&o, 0, sizeof o);
    list[0] = '\0';
    tf_bad(&bad, tf_card(a, sizeof a, "aaa-crypto", "crypto-tests", "S", 10, "tests/ord/aaa.c"));
    tf_bad(&bad, tf_card(b, sizeof b, "bbb-codecs", "codecs-parsers", "S", 20, "tests/ord/bbb.c"));
    tf_bad(&bad, tf_card(c, sizeof c, "ccc-codecs", "codecs-parsers", "M", 10, "tests/ord/ccc.c"));
    tf_bad(&bad, tf_card(d, sizeof d, "ddd-crypto", "crypto-tests", "S", 10, "tests/ord/ddd.c"));
    tf_bad(&bad, tf_add(list, sizeof list, &used, a, 0));
    tf_bad(&bad, tf_add(list, sizeof list, &used, b, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, c, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, d, 1));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, list));
    o.backlog = doc;
    o.now = 1700000000;
    o.target = 4;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, !out->ok);
    tf_bad(&bad, out->emitted_count != 4);
    tf_bad(&bad, tf_neq(out->jobs[0].card_id, "aaa-crypto"));
    tf_bad(&bad, tf_neq(out->jobs[1].card_id, "ccc-codecs"));
    tf_bad(&bad, tf_neq(out->jobs[2].card_id, "ddd-crypto"));
    tf_bad(&bad, tf_neq(out->jobs[3].card_id, "bbb-codecs"));
    tf_bad(&bad, tf_need(need, sizeof need, IDC, PUBA, "seed-crypto", "tests/ord/seed.c",
                         "crypto-tests", 1700000100));
    tf_bad(&bad, tf_board(board, sizeof board, need));
    o.board = board;
    o.target = 5;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, out->currently_open != 1);
    tf_bad(&bad, tf_neq(out->jobs[0].card_id, "ccc-codecs"));
    tf_bad(&bad, tf_neq(out->jobs[1].card_id, "aaa-crypto"));
    o.board = NULL;
    o.area = "crypto-tests";
    o.target = 4;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, out->emitted_count != 2);
    tf_bad(&bad, tf_neq(out->jobs[0].card_id, "aaa-crypto"));
    tf_bad(&bad, tf_neq(out->jobs[1].card_id, "ddd-crypto"));
    free(out);
    if (bad) printf("t_order failed\n");
    return bad;
}

static int tf_many(char *dst, size_t cap, int count, long long exp)
{
    size_t used = 0;
    int i;
    dst[0] = '\0';
    for (i = 0; i < count; i++) {
        char one[512], id[65], card[32], path[64];
        int k;
        for (k = 0; k < 64; k++) id[k] = 'a';
        id[0] = (char)('1' + i);
        id[64] = '\0';
        if (snprintf(card, sizeof card, "open-card-%d", i) < 0) return 1;
        if (snprintf(path, sizeof path, "tests/open/p%d.c", i) < 0) return 1;
        if (tf_need(one, sizeof one, id, PUBA, card, path, "docs-claims", exp)) return 1;
        if (tf_add(dst, cap, &used, one, i != 0)) return 1;
    }
    return 0;
}

static int t_target(void)
{
    struct zcl_dev_contrib_feeder_out *out = tf_new();
    char a[512], b[512], c[512], d[512], list[4096], doc[4608];
    char needs[4096], landed[512], posts[4800], board[5200];
    struct tf_opt o;
    size_t used = 0;
    int bad = 0;
    if (!out) return 1;
    memset(&o, 0, sizeof o);
    list[0] = '\0';
    tf_bad(&bad, tf_card(a, sizeof a, "bad-core", "codecs-parsers", "S", 10, "core/foo.c"));
    tf_bad(&bad, tf_card(b, sizeof b, "dup-a", "codecs-parsers", "S", 10,
                         "tests/harness/src/test_bech32.c"));
    tf_bad(&bad, tf_card(c, sizeof c, "dup-b", "codecs-parsers", "S", 10,
                         "tests/harness/src/test_bech32.c"));
    tf_bad(&bad, tf_card(d, sizeof d, "old-card", "codecs-parsers", "S", 10,
                         "tests/target/old.c"));
    tf_bad(&bad, tf_add(list, sizeof list, &used, a, 0));
    tf_bad(&bad, tf_add(list, sizeof list, &used, b, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, c, 1));
    tf_bad(&bad, tf_add(list, sizeof list, &used, d, 1));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, list));
    tf_bad(&bad, tf_many(needs, sizeof needs, 6, 1700000100));
    tf_bad(&bad, tf_landed(landed, sizeof landed, IDE, PUBA, "old-card"));
    used = 0;
    posts[0] = '\0';
    tf_bad(&bad, tf_add(posts, sizeof posts, &used, needs, 0));
    tf_bad(&bad, tf_add(posts, sizeof posts, &used, landed, 1));
    tf_bad(&bad, tf_board(board, sizeof board, posts));
    o.backlog = doc;
    o.board = board;
    o.now = 1700000000;
    o.target = 6;
    tf_bad(&bad, tf_exec(&o, out));
    tf_bad(&bad, !out->ok);
    tf_bad(&bad, out->currently_open != 6);
    tf_bad(&bad, out->emitted_count != 0);
    tf_bad(&bad, out->rejected_restricted != 1);
    tf_bad(&bad, out->skipped_landed != 1);
    tf_bad(&bad, out->skipped_path_conflict != 0);
    free(out);
    if (bad) printf("t_target failed\n");
    return bad;
}

static int tf_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    int n;
    if (!fp) return 1;
    n = fputs(text, fp);
    fclose(fp);
    if (n < 0) return 1;
    return 0;
}

static int tf_path(char *dst, size_t cap, const char *dir, const char *leaf)
{
    int n = snprintf(dst, cap, "%s/%s", dir, leaf);
    if (n < 0 || (size_t)n >= cap) return 1;
    return 0;
}

static int tf_same(const struct zcl_command_spec *spec,
                   const struct zcl_command_spec *full)
{
    if (!spec || !full || spec != full) return 1;
    if (strcmp(spec->path, "dev.fleet.contrib.feed") != 0) return 1;
    if (spec->handler && spec->handler != zcl_native_handle_dev_fleet_contrib_feed)
        return 1;
    return 0;
}

static int t_cli(void)
{
    char dir[PATH_MAX];
    char path[PATH_MAX];
    char card[512];
    char doc[1024];
    struct json_value in;
    struct zcl_command_request req;
    struct zcl_command_reply reply;
    const struct zcl_command_spec *spec;
    const struct zcl_command_spec *full;
    int bad = 0;
    if (!test_mkdtemp(dir, sizeof dir, "feeder")) return 1;
    tf_bad(&bad, tf_card(card, sizeof card, "cli-card", "cli-ux", "S", 10,
                         "tests/cli/cli_card.c"));
    tf_bad(&bad, tf_wrap(doc, sizeof doc, card));
    tf_bad(&bad, tf_path(path, sizeof path, dir, "backlog.json"));
    tf_bad(&bad, tf_write(path, doc));
    json_init(&in);
    json_set_object(&in);
    tf_bad(&bad, !json_push_kv_str(&in, "backlog_file", path));
    tf_bad(&bad, !json_push_kv_str(&in, "base_commit", H40));
    tf_bad(&bad, !json_push_kv_int(&in, "now", 1700000000));
    spec = zcl_command_registry_find(zcl_command_catalog(), "contrib.feed", NULL);
    full = zcl_command_registry_find(zcl_command_catalog(), "dev.fleet.contrib.feed", NULL);
    tf_bad(&bad, tf_same(spec, full));
    memset(&req, 0, sizeof req);
    req.spec = spec;
    req.input = &in;
    zcl_command_reply_init(&reply, "zcl.contrib_feeder.v1");
    zcl_native_handle_dev_fleet_contrib_feed(&req, &reply);
    tf_bad(&bad, reply.status != ZCL_COMMAND_STATUS_PASSED);
    tf_bad(&bad, json_get_int(json_get(&reply.data, "emitted_count")) != 1);
    zcl_command_reply_free(&reply);
    json_free(&in);
    json_init(&in);
    json_set_object(&in);
    tf_bad(&bad, !json_push_kv_str(&in, "backlog_file", path));
    tf_bad(&bad, !json_push_kv_str(&in, "base_commit",
                                   "GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG"));
    tf_bad(&bad, !json_push_kv_int(&in, "now", 1700000000));
    memset(&req, 0, sizeof req);
    req.spec = spec;
    req.input = &in;
    zcl_command_reply_init(&reply, "zcl.contrib_feeder.v1");
    zcl_native_handle_dev_fleet_contrib_feed(&req, &reply);
    tf_bad(&bad, reply.status == ZCL_COMMAND_STATUS_PASSED);
    tf_bad(&bad, tf_neq(reply.error.code, "FEEDER_INPUT"));
    zcl_command_reply_free(&reply);
    json_free(&in);
    remove(path);
    rmdir(dir);
    if (bad) printf("t_cli failed\n");
    return bad;
}

int contrib_feeder_extra(void)
{
    int failures = 0;
    (void)PUBB;
    (void)IDD;
    failures += t_order();
    failures += t_target();
    failures += t_cli();
    return failures;
}
