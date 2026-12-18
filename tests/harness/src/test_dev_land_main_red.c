/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land acceptance tests: status says when main itself may be red. A
 * fixture outcomes ledger of failed and landed rows is read back through
 * `dev land status`; the advisory list and the per-row hint are derived at
 * read time and change nothing. Part of the test_dev_land group; shared
 * fixtures live in test/test_dev_land_common.h. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_dev_land_common.h"

#include "command/native_dev_land_main_red.h"

/* Ledger row builders: seq doubles as the tip, so every row has its own. */
static void dlr_failed(char *out, size_t cap, long long seq,
                       const char *worktree, const char *dimension,
                       const char *detail)
{
    (void)snprintf(out, cap,
        "{\"seq\":%lld,\"tip\":\"%040llx\",\"worktree\":\"%s\","
        "\"state\":\"failed\",\"attempt\":1,\"dimension\":\"%s\","
        "\"detail\":\"%s\"}\n",
        seq, seq, worktree, dimension, detail);
}

static void dlr_landed(char *out, size_t cap, long long seq,
                       const char *worktree)
{
    (void)snprintf(out, cap,
        "{\"seq\":%lld,\"tip\":\"%040llx\",\"worktree\":\"%s\","
        "\"state\":\"landed\",\"attempt\":1}\n",
        seq, seq, worktree);
}

/* Seed the isolated ledger from `text`. */
static bool dlr_seed(struct dlx_call *c, const char *tag, const char *text)
{
    char land[1024], path[1200];
    dlx_isolate(tag);
    dlx_begin(c, "step");
    bool ready = dlx_run(c) && dlx_ok(c);
    dlx_end(c);
    dlx_landdir(land, sizeof(land));
    int n = snprintf(path, sizeof(path), "%s/outcomes.jsonl", land);
    return ready && n > 0 && (size_t)n < sizeof(path) && dlx_write(path, text);
}

/* Seed the ledger from `text`, run status in full (json) form, and leave the
 * call open. */
static bool dlr_status(struct dlx_call *c, const char *tag, const char *text)
{
    if (!dlr_seed(c, tag, text))
        return false;
    dlx_begin_status(c);
    return dlx_run(c) && dlx_ok(c);
}

static const struct json_value *dlr_hint_of(const struct dlx_call *c,
                                            long long seq)
{
    const struct json_value *rows = dlx_arr(c, "outcomes");
    for (size_t i = 0; rows && i < rows->num_children; i++)
        if (json_get_int(json_get(&rows->children[i], "seq")) == seq)
            return json_get(&rows->children[i], "main_red_hint");
    return NULL;
}

#define DLR_TEST_FAIL "test test_mcp_serve: FAIL at tests/x.c:1599 (cond)"

static int dlr_case_0(void)
{
    int failures = 0;
    char a[1024], b[1024], text[4096];
    bool opened = false;
    struct dlx_call c;

    TEST("land: the same test group failing for two candidates marks main red") {
        dlr_failed(a, sizeof(a), 1, "/w/one", "test", DLR_TEST_FAIL);
        dlr_failed(b, sizeof(b), 2, "/w/two", "test", DLR_TEST_FAIL);
        (void)snprintf(text, sizeof(text), "%s%s", a, b);
        ASSERT(dlr_status(&c, "main_red_two", text));
        opened = true;
        const struct json_value *red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 1);
        const struct json_value *s = &red->children[0];
        ASSERT_STR_EQ(json_get_str(json_get(s, "group")), "test_mcp_serve");
        ASSERT_STR_EQ(json_get_str(json_get(s, "dimension")), "test");
        ASSERT_EQ(json_get_int(json_get(s, "first_seq")), 1);
        const struct json_value *rows = json_get(s, "rows");
        ASSERT(rows && rows->num_children == 2);
        ASSERT_EQ(json_get_int(&rows->children[0]), 1);
        ASSERT_EQ(json_get_int(&rows->children[1]), 2);
        ASSERT_STR_EQ(json_get_str(json_get(s, "hint")),
            "main may be red for test_mcp_serve: rows 1, 2 failed it; check main before resubmitting");
        /* The author of the later row reads the same hint on their own row. */
        const struct json_value *h = dlr_hint_of(&c, 2);
        ASSERT(h && strstr(json_get_str(h), "check main before resubmitting"));
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    opened = false;
    dlx_restore();

    return failures;
}

static int dlr_case_1(void)
{
    int failures = 0;
    char a[1024], b[1024], text[4096];
    bool opened = false;
    struct dlx_call c;

    TEST("land: one candidate failing its own test twice does not mark main red") {
        dlr_failed(a, sizeof(a), 1, "/w/one", "test", DLR_TEST_FAIL);
        dlr_failed(b, sizeof(b), 2, "/w/one", "test", DLR_TEST_FAIL);
        (void)snprintf(text, sizeof(text), "%s%s", a, b);
        ASSERT(dlr_status(&c, "main_red_same", text));
        opened = true;
        const struct json_value *red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 0);
        ASSERT(dlr_hint_of(&c, 2) == NULL);
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    opened = false;
    dlx_restore();

    return failures;
}

static int dlr_case_2(void)
{
    int failures = 0;
    char a[1024], b[1024], l[512], text[4096];
    bool opened = false;
    struct dlx_call c;

    TEST("land: a landing after the failures clears it, a landing before does not") {
        char other[1024];
        dlr_failed(a, sizeof(a), 2, "/w/one", "test", DLR_TEST_FAIL);
        dlr_failed(b, sizeof(b), 3, "/w/two", "test", DLR_TEST_FAIL);
        dlr_landed(l, sizeof(l), 1, "/w/r");
        (void)snprintf(text, sizeof(text), "%s%s%s", l, a, b);
        ASSERT(dlr_status(&c, "main_red_before", text)); /* landed first */
        opened = true;
        const struct json_value *red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 1);
        dlx_end(&c);
        opened = false;
        dlx_restore();
        /* Same two failures, then a landing, then a different failure. */
        dlr_landed(l, sizeof(l), 4, "/w/r");
        dlr_failed(other, sizeof(other), 5, "/w/three", "test",
                   "test test_other: FAIL at tests/y.c:7 (x)");
        dlr_failed(a, sizeof(a), 1, "/w/one", "test", DLR_TEST_FAIL);
        dlr_failed(b, sizeof(b), 2, "/w/two", "test", DLR_TEST_FAIL);
        (void)snprintf(text, sizeof(text), "%s%s%s%s", a, b, l, other);
        ASSERT(dlr_status(&c, "main_red_after", text));
        opened = true;
        red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 0);
        ASSERT(dlr_hint_of(&c, 2) == NULL);
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    opened = false;
    dlx_restore();

    return failures;
}

static int dlr_case_3(void)
{
    int failures = 0;
    char a[1024], b[1024], d[1024], text[4096];
    bool opened = false;
    struct dlx_call c;

    TEST("land: the lint dimension is judged the same way, and a compile error is no group") {
        dlr_failed(a, sizeof(a), 1, "/w/one", "lint",
                   "FAIL check-doc-counts: docs/README.md: 3 != 4");
        dlr_failed(b, sizeof(b), 2, "/w/two", "lint",
                   "lint FAIL check-doc-counts: docs/README.md: 5 != 6");
        dlr_failed(d, sizeof(d), 3, "/w/three", "lint",
                   "zcc cc -std=c23 -O2 broke");
        (void)snprintf(text, sizeof(text), "%s%s%s", a, b, d);
        ASSERT(dlr_status(&c, "main_red_lint", text));
        opened = true;
        const struct json_value *red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 1);
        ASSERT_STR_EQ(json_get_str(json_get(&red->children[0], "group")),
                      "check-doc-counts");
        ASSERT_STR_EQ(json_get_str(json_get(&red->children[0], "dimension")), "lint");
        ASSERT(dlr_hint_of(&c, 3) == NULL);
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    dlx_restore();

    return failures;
}

static int dlr_case_4(void)
{
    int failures = 0;

    TEST("land: the group names are read from test and lint details only") {
        char g[DLMR_GROUP_MAX];
        ASSERT(dlmr_group_of("test", "test test_rpc: exit code=1 [x]", g, sizeof(g)));
        ASSERT_STR_EQ(g, "test_rpc");
        ASSERT(dlmr_group_of("lint", "lint FAIL check-a-b: x", g, sizeof(g)));
        ASSERT_STR_EQ(g, "check-a-b");
        ASSERT(!dlmr_group_of("lint", "ok\nFAIL check-late: x", g, sizeof(g)));
        ASSERT(!dlmr_group_of("push", "test test_rpc: FAIL", g, sizeof(g)));
        ASSERT(!dlmr_group_of("test", "proof_failed", g, sizeof(g)));
        PASS();
    } _test_next:;
    return failures;
}

static int dlr_case_5(void)
{
    int failures = 0;
    char a[1024], b[1024], fill[256], text[16384];
    bool opened = false;
    struct dlx_call c;

    TEST("land: failures at different places, or far apart, do not mark main red") {
        /* The same group failing at two different assertions is two bugs. */
        dlr_failed(a, sizeof(a), 1, "/w/one", "test", DLR_TEST_FAIL);
        dlr_failed(b, sizeof(b), 2, "/w/two", "test",
                   "test test_mcp_serve: FAIL at tests/x.c:77 (other)");
        (void)snprintf(text, sizeof(text), "%s%s", a, b);
        ASSERT(dlr_status(&c, "main_red_site", text));
        opened = true;
        const struct json_value *red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 0);
        dlx_end(&c);
        opened = false;
        dlx_restore();
        /* The same failure with DLMR_GAP + 1 unrelated rows between. */
        (void)snprintf(text, sizeof(text), "%s", a);
        for (long long s = 2; s < 2 + DLMR_GAP + 1; s++) {
            dlr_failed(fill, sizeof(fill), s, "/w/f", "push", "PUSH_DECLINED");
            ASSERT(strlen(text) + strlen(fill) < sizeof(text));
            (void)strcat(text, fill);
        }
        dlr_failed(b, sizeof(b), 100, "/w/two", "test", DLR_TEST_FAIL);
        ASSERT(strlen(text) + strlen(b) < sizeof(text));
        (void)strcat(text, b);
        ASSERT(dlr_status(&c, "main_red_gap", text));
        opened = true;
        red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 0);
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    dlx_restore();
    return failures;
}

#define DLR_CX "FAIL check-cyclomatic-complexity: [check-cyclomatic-complexity] " \
    "FAIL 1 complexity violation(s) at cap 15 (mode: RATCHET) "

static void dlr_cx(char *out, size_t cap, long long seq, const char *worktree,
                   const char *site)
{
    char detail[512];
    (void)snprintf(detail, sizeof(detail), DLR_CX "%s: f M=16 exceeds cap 15", site);
    dlr_failed(out, cap, seq, worktree, "lint", detail);
}

static int dlr_case_6(void)
{
    int failures = 0;
    char a[1024], b[1024], d[1024], text[4096];
    bool opened = false;
    struct dlx_call c;

    TEST("land: one lint gate failing at three different sites is three changes, not a red main") {
        dlr_cx(a, sizeof(a), 1, "/w/one", "tools/command/one.c:388");
        dlr_cx(b, sizeof(b), 2, "/w/two", "cognition/two.c:153");
        dlr_cx(d, sizeof(d), 3, "/w/three", "tests/harness/src/three.c:3266");
        (void)snprintf(text, sizeof(text), "%s%s%s", a, b, d);
        ASSERT(dlr_status(&c, "main_red_lint_sites", text));
        opened = true;
        const struct json_value *red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 0);
        ASSERT(dlr_hint_of(&c, 3) == NULL);
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    opened = false;
    dlx_restore();
    return failures;
}

static int dlr_case_6b(void)
{
    int failures = 0;
    char a[1024], b[1024], d[1024], text[4096];
    bool opened = false;
    struct dlx_call c;

    TEST("land: two candidates failing one lint gate at the same site is flagged, and a bare gate name is not a key") {
        dlr_cx(a, sizeof(a), 1, "/w/one", "tools/command/one.c:388");
        dlr_cx(b, sizeof(b), 2, "/w/two", "tools/command/one.c:391");
        (void)snprintf(text, sizeof(text), "%s%s", a, b);
        ASSERT(dlr_status(&c, "main_red_lint_same", text));
        opened = true;
        const struct json_value *red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 1);
        ASSERT_STR_EQ(json_get_str(json_get(&red->children[0], "group")),
                      "check-cyclomatic-complexity");
        ASSERT(dlr_hint_of(&c, 2) != NULL);
        dlx_end(&c);
        opened = false;
        dlx_restore();
        /* Timing-only rows name no site: three authors, no key. */
        dlr_failed(a, sizeof(a), 1, "/w/one", "lint",
                   "FAIL check-flag-registry      744 ms (rc=1)");
        dlr_failed(b, sizeof(b), 2, "/w/two", "lint",
                   "FAIL check-flag-registry      812 ms (rc=1)");
        dlr_failed(d, sizeof(d), 3, "/w/three", "lint",
                   "FAIL check-flag-registry      790 ms (rc=1) [child_proof_failed_exit_2]");
        (void)snprintf(text, sizeof(text), "%s%s%s", a, b, d);
        ASSERT(dlr_status(&c, "main_red_lint_bare", text));
        opened = true;
        red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 0);
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    dlx_restore();
    return failures;
}

static const struct json_value *dlr_was_of(const struct dlx_call *c,
                                           long long seq)
{
    const struct json_value *rows = dlx_arr(c, "outcomes");
    for (size_t i = 0; rows && i < rows->num_children; i++)
        if (json_get_int(json_get(&rows->children[i], "seq")) == seq)
            return json_get(&rows->children[i], "main_red_was_suspect");
    return NULL;
}

static int dlr_case_7(void)
{
    int failures = 0;
    char a[1024], b[1024], l[512], fill[256], text[16384];
    bool opened = false;
    struct dlx_call c;

    TEST("land: after the clearing landing the failed rows keep a bounded was-suspect marking") {
        dlr_failed(a, sizeof(a), 1, "/w/one", "test", DLR_TEST_FAIL);
        dlr_failed(b, sizeof(b), 2, "/w/two", "test", DLR_TEST_FAIL);
        dlr_landed(l, sizeof(l), 3, "/w/r");
        (void)snprintf(text, sizeof(text), "%s%s%s", a, b, l);
        ASSERT(dlr_status(&c, "main_red_was", text));
        opened = true;
        const struct json_value *red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 0);
        ASSERT(dlr_hint_of(&c, 2) == NULL);
        const struct json_value *w = dlr_was_of(&c, 2);
        ASSERT(w != NULL);
        ASSERT_STR_EQ(json_get_str(w),
            "main may have been red for test_mcp_serve: rows 1, 2 failed it; "
            "a landing followed, check whether it repaired main before resubmitting");
        ASSERT(dlr_was_of(&c, 3) == NULL);
        dlx_end(&c);
        opened = false;
        dlx_restore();
        /* DLMR_AFTER outcome rows after the landing, the marking is gone. */
        (void)snprintf(text, sizeof(text), "%s%s%s", a, b, l);
        for (long long s = 4; s < 4 + DLMR_AFTER + 1; s++) {
            dlr_failed(fill, sizeof(fill), s, "/w/f", "push", "PUSH_DECLINED");
            ASSERT(strlen(text) + strlen(fill) < sizeof(text));
            (void)strcat(text, fill);
        }
        ASSERT(dlr_status(&c, "main_red_was_old", text));
        opened = true;
        ASSERT(dlr_was_of(&c, 2) == NULL);
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    dlx_restore();
    return failures;
}

static int dlr_case_8(void)
{
    int failures = 0;
    char a[1024], b[1024], other[1024], text[4096];
    bool opened = false;
    struct dlx_call c;

    TEST("land: a different row that reuses a suspect row's seq gets no hint") {
        dlr_failed(a, sizeof(a), 1, "/w/one", "test", DLR_TEST_FAIL);
        dlr_failed(b, sizeof(b), 2, "/w/two", "test", DLR_TEST_FAIL);
        /* Early ledger history reuses seq values: same seq 2, another tip. */
        (void)snprintf(other, sizeof(other),
            "{\"seq\":2,\"tip\":\"%040llx\",\"worktree\":\"/w/old\","
            "\"state\":\"failed\",\"attempt\":1,\"dimension\":\"push\","
            "\"detail\":\"PUSH_DECLINED\"}\n", 99ULL);
        (void)snprintf(text, sizeof(text), "%s%s%s", a, b, other);
        ASSERT(dlr_status(&c, "main_red_seq_reuse", text));
        opened = true;
        const struct json_value *red = dlx_arr(&c, "main_red");
        ASSERT(red && red->num_children == 1);
        const struct json_value *rows = dlx_arr(&c, "outcomes");
        size_t hinted = 0, seq2 = 0;
        for (size_t i = 0; rows && i < rows->num_children; i++) {
            if (json_get_int(json_get(&rows->children[i], "seq")) != 2)
                continue;
            seq2++;
            if (json_get(&rows->children[i], "main_red_hint"))
                hinted++;
        }
        ASSERT_EQ(seq2, 2);
        ASSERT_EQ(hinted, 1);
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    dlx_restore();
    return failures;
}

/* Ledger row with every field a signed landing carries, so the full form has
 * something to drop: odd seq landed with signature, even seq failed with a
 * long detail and a log path. */
static void dlr_full_row(char *out, size_t cap, long long seq)
{
    char sig[129], signer[65], longd[501];
    memset(sig, (int)(0x61 + seq % 6), 128);
    sig[128] = 0;
    memset(signer, 0x62, 64);
    signer[64] = 0;
    memset(longd, 0x78, 500);
    longd[500] = 0;
    if (seq % 2)
        (void)snprintf(out, cap,
            "{\"seq\":%lld,\"tip\":\"%040llx\",\"worktree\":\"/w/n%lld\","
            "\"state\":\"landed\",\"attempt\":1,\"tip_pushed\":\"%040llx\","
            "\"remote_tip\":\"%040llx\",\"remote_source\":\"%040llx\","
            "\"remote_signer\":\"%s\",\"remote_signature\":\"%s\"}\n",
            seq, seq, seq, seq + 1000, seq + 1000, seq + 2000, signer, sig);
    else
        (void)snprintf(out, cap,
            "{\"seq\":%lld,\"tip\":\"%040llx\",\"worktree\":\"/w/n%lld\","
            "\"state\":\"failed\",\"attempt\":2,\"dimension\":\"test\","
            "\"log_path\":\"state/land/logs/land-%04lld-a2.log\","
            "\"detail\":\"%s\"}\n",
            seq, seq, seq, seq, longd);
}

static bool dlr_compact_seed(struct dlx_call *c)
{
    char row[2048], text[24576];
    size_t used = 0;
    for (long long seq = 1; seq <= 11; seq++) {
        dlr_full_row(row, sizeof(row), seq);
        used += (size_t)snprintf(text + used, sizeof(text) - used, "%s", row);
    }
    return dlr_seed(c, "status_compact", text);
}

static bool dlr_compact_rows_ok(const struct json_value *rows)
{
    static const long long want[] = {9, 10, 11};
    if (!rows || rows->num_children != 3)
        return false;
    for (size_t i = 0; i < 3; i++) {
        const struct json_value *r = &rows->children[i];
        bool landed = want[i] % 2;
        if (json_get_int(json_get(r, "seq")) != want[i] ||
            strlen(json_get_str(json_get(r, "tip"))) != 12 ||
            json_get(r, "remote_signature") || json_get(r, "remote_signer") ||
            json_get(r, "remote_tip") ||
            (json_get(r, "next_action") != NULL) == landed ||
            (json_get(r, "tip_pushed") != NULL) != landed ||
            (json_get(r, "log_path") != NULL) == landed)
            return false;
        if (!landed &&
            (strlen(json_get_str(json_get(r, "detail"))) > 203 ||
             strcmp(json_get_str(json_get(r, "dimension")), "test") != 0))
            return false;
    }
    return true;
}

static int dlr_case_compact(void)
{
    int failures = 0;
    char buf[65536];
    struct dlx_call c;
    bool opened = false;

    TEST("land: default status is compact (3 short rows, <= 4096 bytes) and json keeps every row") {
        ASSERT(dlr_compact_seed(&c));
        dlx_begin(&c, "status");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        opened = true;
        size_t compact = json_write(&c.reply.data, buf, sizeof(buf));
        ASSERT(compact > 0 && compact <= 4096);
        ASSERT(strstr(buf, "remote_signature") == NULL);
        ASSERT(dlr_compact_rows_ok(dlx_arr(&c, "outcomes")));
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "outcomes_omitted")), 7);
        ASSERT(strstr(dlx_str(&c, "outcomes_full"), "--input='{\"json\":true}'") != NULL);
        /* The screen is untouched: it still lists the whole ten-row tail. */
        const char *screen = dlx_str(&c, "screen");
        ASSERT(strstr(screen, "land: 0 queued, nothing in flight\n  #2 ") == screen);
        ASSERT(strstr(screen, "\n  #11 000000000000 landed as 000000000000\n") != NULL);
        dlx_end(&c);
        opened = false;
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        opened = true;
        const struct json_value *rows = dlx_arr(&c, "outcomes");
        ASSERT(rows && rows->num_children == 10);
        for (size_t i = 0; i < rows->num_children; i++) {
            const struct json_value *r = &rows->children[i];
            ASSERT(json_get(r, "remote_tip") && json_get(r, "tip_pushed"));
            if (json_get_int(json_get(r, "seq")) % 2)
                ASSERT_EQ(strlen(json_get_str(json_get(r, "remote_signature"))), 128);
        }
        ASSERT(json_get(&c.reply.data, "outcomes_omitted") == NULL);
        ASSERT(json_get(&c.reply.data, "screen") == NULL);
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    dlx_restore();
    return failures;
}

/* Ask status about one submission by `key`: seq as an int, tip and note as
 * strings. Leaves the call open on success. */
static bool dlr_ask(struct dlx_call *c, const char *key, long long seq,
                    const char *text)
{
    dlx_begin(c, "status");
    if (text)
        (void)json_push_kv_str(&c->input, key, text);
    else
        (void)json_push_kv_int(&c->input, key, seq);
    return dlx_run(c) && dlx_ok(c);
}

static const struct json_value *dlr_mine(const struct dlx_call *c,
                                         const char *where, long long seq)
{
    const struct json_value *m = json_get(&c->reply.data, "mine");
    if (!m || strcmp(json_get_str(json_get(m, "where")), where) != 0 ||
        (seq > 0 && json_get_int(json_get(m, "seq")) != seq) ||
        !json_get_str(json_get(m, "hint")))
        return NULL;
    return m;
}

static bool dlr_leads_with(const struct dlx_call *c, long long seq,
                           size_t nrows, size_t *bytes)
{
    char buf[65536];
    const struct json_value *rows = dlx_arr(c, "outcomes");
    *bytes = json_write(&c->reply.data, buf, sizeof(buf));
    return rows && rows->num_children == nrows && *bytes > 0 &&
           json_get_int(json_get(&rows->children[0], "seq")) == seq;
}

static bool dlr_mine_landed_ok(struct dlx_call *c)
{
    size_t bytes;
    const struct json_value *r;
    bool ok = dlr_ask(c, "seq", 5, NULL) && dlr_leads_with(c, 5, 4, &bytes) &&
              bytes <= 4608 && dlr_mine(c, "outcome", 5);
    if (!ok)
        return false;
    r = &dlx_arr(c, "outcomes")->children[0];
    return strcmp(json_get_str(json_get(r, "state")), "landed") == 0 &&
           strlen(json_get_str(json_get(r, "tip"))) == 12 &&
           strlen(json_get_str(json_get(r, "tip_pushed"))) == 12 &&
           json_get_int(json_get(r, "attempt")) == 1 &&
           !json_get(r, "next_action");
}

static bool dlr_mine_failed_ok(struct dlx_call *c)
{
    size_t bytes;
    const struct json_value *r;
    bool ok = dlr_ask(c, "seq", 4, NULL) && dlr_leads_with(c, 4, 4, &bytes) &&
              bytes <= 4608 && dlr_mine(c, "outcome", 4);
    if (!ok)
        return false;
    r = &dlx_arr(c, "outcomes")->children[0];
    return strcmp(json_get_str(json_get(r, "state")), "failed") == 0 &&
           strcmp(json_get_str(json_get(r, "dimension")), "test") == 0 &&
           strlen(json_get_str(json_get(r, "detail"))) <= 203 &&
           strstr(json_get_str(json_get(r, "next_action")),
                  "--worktree=/w/n4") != NULL &&
           strstr(json_get_str(json_get(r, "log_path")), "land-0004") != NULL;
}

/* A queued row and an in-flight row beside the ledger. */
static bool dlr_seed_queue(void)
{
    char land[1024], path[1200];
    static const char rows[] =
        "{\"seq\":20,\"tip\":\"2020202020202020202020202020202020202020\","
        "\"state\":\"queued\",\"attempt\":1,\"worktree\":\"/w/q20\"}\n"
        "{\"seq\":21,\"tip\":\"db648476e77c14308d77501ad85655e2444043b3\","
        "\"state\":\"inflight\",\"attempt\":1,\"phase\":\"prove\","
        "\"base\":\"3a93e60ebf922af3d119b9facc1d95803f42844b\","
        "\"local\":\"db648476e77c14308d77501ad85655e2444043b3\","
        "\"tree\":\"4514cfd63acc408be3d37023656a8e88bc1be2c6\"}\n";
    dlx_landdir(land, sizeof(land));
    return snprintf(path, sizeof(path), "%s/queue.jsonl", land) <
               (int)sizeof(path) && dlx_write(path, rows);
}

static bool dlr_matches_poll(const struct json_value *row, long long seq)
{
    struct dlx_call one;
    dlx_begin(&one, "status");
    char want[8192], got[8192];
    bool ok = json_push_kv_int(&one.input, "seq", seq) &&
         json_push_kv_bool(&one.input, "poll", true) && dlx_run(&one) && dlx_ok(&one);
    const struct json_value *mine = json_get(&one.reply.data, "mine");
    ok = ok && mine && json_write(mine, want, sizeof(want)) < sizeof(want) &&
         json_write(row, got, sizeof(got)) < sizeof(got) && !strcmp(want, got);
    dlx_end(&one);
    return ok;
}

static bool dlr_batch_matches(struct dlx_call *c)
{
    const char *query = "{\"seqs\":[21,1,20,4,99]}";
    const long long seq[] = {21, 1, 20, 4, 99};
    dlx_begin(c, "status");
    bool ok = json_read(&c->input, query, strlen(query)) && dlx_run(c) && dlx_ok(c);
    const struct json_value *rows = dlx_arr(c, "submissions");
    ok = ok && rows && rows->num_children == 5 && !json_get(&c->reply.data, "mine") &&
         !json_get(&c->reply.data, "outcomes") && !json_get(&c->reply.data, "screen");
    for (size_t i = 0; ok && i < 5; i++) {
        ok = dlr_matches_poll(&rows->children[i], seq[i]);
    }
    dlx_end(c);
    return ok;
}

static int dlr_case_batch(void)
{
    int failures = 0;
    struct dlx_call c;
    TEST("land: batched status matches exact polls beyond the tail and preserves order") {
        ASSERT(dlr_compact_seed(&c) && dlr_seed_queue());
        ASSERT(dlr_batch_matches(&c));
        const char *bad[] = {
            "{\"seqs\":[]}", "{\"seqs\":[1,1]}", "{\"seqs\":[-1]}",
            "{\"seqs\":[1,2,3,4,5,6,7,8,9]}", "{\"seqs\":[\"1\"]}",
            "{\"seqs\":[1],\"seq\":1}", "{\"seqs\":[1],\"poll\":false}",
            "{\"seqs\":[1],\"unit_dir\":\"x\"}", "{\"seqs\":[1],\"details\":true}"
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            dlx_begin(&c, "status");
            bool refused = json_read(&c.input, bad[i], strlen(bad[i])) &&
                           dlx_run(&c) && !dlx_ok(&c) && !strcmp(dlx_err_code(&c), "BAD_INPUT");
            dlx_end(&c);
            ASSERT(refused);
        }
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static bool dlr_mine_queue_ok(struct dlx_call *c)
{
    bool ok = dlr_seed_queue() && dlr_ask(c, "seq", 20, NULL);
    ok = ok && dlr_mine(c, "queued", 20) &&
              dlx_arr(c, "outcomes")->num_children == 3;
    dlx_end(c);
    ok = ok && dlr_ask(c, "seq", 21, NULL) && dlr_mine(c, "in_flight", 21) &&
         dlx_arr(c, "outcomes")->num_children == 3;
    dlx_end(c);
    return ok && dlr_ask(c, "tip", 0, "2020202020202020") &&
           dlr_mine(c, "queued", 20);
}

/* poll=true: only the poller's fields, a few hundred bytes. */
static bool dlr_brief_ok(struct dlx_call *c)
{
    char buf[65536];
    bool ok;
    dlx_begin(c, "status");
    (void)json_push_kv_int(&c->input, "seq", 21);
    (void)json_push_kv_bool(&c->input, "poll", true);
    ok = dlr_seed_queue() && dlx_run(c) && dlx_ok(c);
    ok = ok && dlr_mine(c, "in_flight", 21) &&
         json_write(&c->reply.data, buf, sizeof(buf)) < 700 &&
         !json_get(&c->reply.data, "outcomes") &&
         !json_get(&c->reply.data, "screen") &&
         !json_get(&c->reply.data, "steer") &&
         json_get_int(json_get(&c->reply.data, "queued_count")) == 1 &&
         json_get_int(json_get(json_get(&c->reply.data, "in_flight"), "seq")) == 21 &&
         strcmp(json_get_str(json_get(json_get(&c->reply.data, "in_flight"), "phase")),
                "prove") == 0;
    return ok;
}

static bool dlr_mine_unknown_ok(struct dlx_call *c)
{
    bool ok = dlr_ask(c, "seq", 99, NULL) && dlr_mine(c, "unknown", 99) &&
              dlx_arr(c, "outcomes")->num_children == 3;
    dlx_end(c);
    ok = ok && dlr_ask(c, "tip", 0, "abc") && dlr_mine(c, "unknown", 0) &&
         strstr(json_get_str(json_get(json_get(&c->reply.data, "mine"),
                                      "hint")), "12") != NULL;
    dlx_end(c);
    return ok;
}

static int dlr_case_mine(void)
{
    int failures = 0;
    struct dlx_call c;
    bool opened = false;

    TEST("land: status seq=N finds a row older than the newest three and says where queued, in flight and unknown rows are") {
        ASSERT(dlr_compact_seed(&c));
        dlx_begin(&c, "status");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        opened = true;
        const struct json_value *rows = dlx_arr(&c, "outcomes");
        ASSERT(rows && rows->num_children == 3);
        for (size_t i = 0; i < 3; i++)
            ASSERT(json_get_int(json_get(&rows->children[i], "seq")) > 5);
        ASSERT(json_get(&c.reply.data, "mine") == NULL);
        dlx_end(&c);
        opened = false;
        ASSERT(dlr_mine_landed_ok(&c));
        dlx_end(&c);
        ASSERT(dlr_mine_failed_ok(&c));
        dlx_end(&c);
        ASSERT(dlr_ask(&c, "seq", 11, NULL) && dlr_mine(&c, "outcome", 11) &&
               dlx_arr(&c, "outcomes")->num_children == 3);
        dlx_end(&c);
        ASSERT(dlr_mine_queue_ok(&c));
        dlx_end(&c);
        ASSERT(dlr_brief_ok(&c));
        dlx_end(&c);
        ASSERT(dlr_mine_unknown_ok(&c));
        dlx_end(&c);
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    dlx_restore();
    return failures;
}

/* tip (prefix of the submitted commit) and note find a row 12 deep, and the
 * full --json reply still lists every tail row once. */
static int dlr_case_mine_keys(void)
{
    int failures = 0;
    char row[2048], text[32768];
    struct dlx_call c;
    bool opened = false;
    size_t used = (size_t)snprintf(text, sizeof(text),
        "{\"seq\":1,\"tip\":\"aaaaaaaaaaaa1111111111111111111111111111\","
        "\"worktree\":\"/w/a\",\"note\":\"train-one\",\"state\":\"landed\","
        "\"attempt\":1,\"tip_pushed\":\"bbbbbbbbbbbb2222222222222222222222222222\"}\n");

    TEST("land: status finds a row by tip prefix or note, not by tip_pushed, and json still lists the tail once") {
        for (long long seq = 2; seq <= 12; seq++) {
            dlr_full_row(row, sizeof(row), seq);
            used += (size_t)snprintf(text + used, sizeof(text) - used, "%s", row);
        }
        ASSERT(dlr_seed(&c, "status_mine_keys", text));
        ASSERT(dlr_ask(&c, "tip", 0, "aaaaaaaaaaaa"));
        opened = true;
        size_t bytes;
        ASSERT(dlr_leads_with(&c, 1, 4, &bytes) && dlr_mine(&c, "outcome", 1));
        dlx_end(&c);
        ASSERT(dlr_ask(&c, "tip", 0, "aaaaaaaaaaaa1111111111111111111111111111"));
        ASSERT(dlr_leads_with(&c, 1, 4, &bytes));
        dlx_end(&c);
        ASSERT(dlr_ask(&c, "note", 0, "train-one"));
        ASSERT(dlr_leads_with(&c, 1, 4, &bytes));
        dlx_end(&c);
        ASSERT(dlr_ask(&c, "tip", 0, "bbbbbbbbbbbb") &&
               dlr_mine(&c, "unknown", 0));
        dlx_end(&c);
        dlx_begin_status(&c);
        (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(dlr_leads_with(&c, 1, 11, &bytes) && dlr_mine(&c, "outcome", 1));
        dlx_end(&c);
        opened = false;
        PASS();
    } _test_next:;
    if (opened) dlx_end(&c);
    dlx_restore();
    return failures;
}

#if !defined(_WIN32)
#include "command/native_dev_land_red_breaker.h"

#include <sys/stat.h>
#include <unistd.h>

#define DLR_REPAIR_GROUP "test_red_fixture"

static bool dlr_repair_branch(struct dlx_rig *rig, int seq, const char *path,
                               const char *second)
{
    char branch[40], tip[64], note[40];
    struct dlx_call c;
    (void)snprintf(branch, sizeof(branch), "repair-%d", seq);
    (void)snprintf(note, sizeof(note), "lane-%d", seq);
    if (!dlx_qp_branch(rig, branch, path, "row\n", second,
                       second ? "row\n" : NULL, tip)) return false;
    dlx_submit(&c, rig, tip);
    (void)json_push_kv_str(&c.input, "note", note);
    bool ok = dlx_run(&c) && dlx_ok(&c) && dlx_int(&c, "seq") == seq;
    dlx_end(&c);
    return ok;
}

static bool dlr_repair_call(const char *verb, const char *state, int seq)
{
    struct dlx_call c;
    dlx_begin(&c, verb);
    bool ran = true;
    if (strcmp(verb, "decision") == 0)
        c.request.spec->handler(&c.request, &c.reply);
    else
        ran = dlx_run(&c);
    bool ok = ran && dlx_ok(&c) &&
        (!state || dlx_eq_str(dlx_str(&c, "state"), state)) &&
        (!seq || dlx_int(&c, "seq") == seq);
    if (!ok) printf("[repair %s want=%s/%d got=%s/%lld code=%s] ", verb,
        state ? state : "*", seq, dlx_str(&c, "state"),
        (long long)dlx_int(&c, "seq"), dlx_err_code(&c));
    dlx_end(&c);
    return ok;
}

static bool dlr_parked_setup(struct dlx_rig *rig, const char *tag)
{
    char rig_tag[96];
    dlx_isolate(tag);
    setenv("ZCL_LAND_PROOF_STUB", "red", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    setenv("ZCL_LAND_PROOF_STUB_RED_GROUP", DLR_REPAIR_GROUP, 1);
    setenv("ZCL_LAND_TRAIN_WIDTH", "1", 1);
    (void)snprintf(rig_tag, sizeof(rig_tag), "%s_rig", tag);
    if (!dlx_rig_make(rig, rig_tag)) return false;
    for (int i = 1; i <= 3; i++) {
        char path[40];
        (void)snprintf(path, sizeof(path), "innocent-%d.txt", i);
        if (!dlr_repair_branch(rig, i, path, NULL) ||
            !dlr_repair_call("step", "started", i) ||
            !dlr_repair_call("step", i == 3 ? "parked" : "failed", i))
            return false;
    }
    return true;
}

static bool dlr_repair_setup(struct dlx_rig *rig, const char *tag)
{
    if (!dlr_parked_setup(rig, tag)) return false;
    for (int i = 4; i <= 6; i++) {
        char path[40];
        (void)snprintf(path, sizeof(path), "innocent-%d.txt", i);
        if (!dlr_repair_branch(rig, i, path, NULL)) return false;
    }
    return true;
}

static int dlr_set_parked_age(struct dl_row *rows, size_t n, void *context)
{
    (void)context;
    if (n != 1 || rows[0].seq != 3 || !dlrb_is_parked(&rows[0]))
        return -1;
    (void)snprintf(rows[0].red_main, sizeof(rows[0].red_main),
                   "parked:" DLR_REPAIR_GROUP ":1:9990:10000");
    return 1;
}

static bool dlr_expired_setup(struct dlx_rig *rig)
{
    struct dl_dirs d = {0};
    if (!dlr_parked_setup(rig, "red_expired_only")) return false;
    dlx_landdir(d.land, sizeof(d.land));
    return dl_rows_edit(&d, dlr_set_parked_age, NULL) &&
           setenv("ZCL_LAND_RED_MAIN_AGE_S", "100", 1) == 0 &&
           setenv("ZCL_LAND_RED_MAIN_MAX_S", "1000", 1) == 0 &&
           setenv("ZCL_LAND_RED_MAIN_NOW", "10101", 1) == 0;
}

static int dlr_case_expired_parked_only(void)
{
    int failures = 0;
    struct dlx_call c = {0};
    char land[1024], temp[1200] = {0};
    bool blocked = false;
    TEST("land red main: expired parked-only queue reports a failed rewrite and retries the scoped step") {
        struct dlx_rig rig;
        ASSERT(dlr_expired_setup(&rig));
        dlx_landdir(land, sizeof(land));
        int len = snprintf(temp, sizeof(temp), "%s/queue.jsonl.tmp", land);
        ASSERT(len > 0 && len < (int)sizeof(temp));
        blocked = mkdir(temp, 0700) == 0;
        ASSERT(blocked);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "QUEUE_WRITE_FAILED");
        ASSERT_EQ(dlx_int(&c, "main_red_released"), 0);
        dlx_end(&c);
        ASSERT_EQ(rmdir(temp), 0);
        blocked = false;
        dlx_begin(&c, "step");
        ASSERT(json_push_kv_int(&c.input, "seq", 3));
        /* Drive uses this same scoped step before it runs the proof. */
        zcl_native_handle_dev_land(&c.request, &c.reply);
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        ASSERT_EQ(dlx_int(&c, "seq"), 3);
        ASSERT_EQ(dlx_int(&c, "main_red_released"), 1);
        const struct json_value *releases = dlx_arr(&c, "main_red_releases");
        ASSERT(releases && releases->num_children == 1);
        const struct json_value *release = &releases->children[0];
        ASSERT(dlx_eq_str(json_get_str(json_get(release, "group")), DLR_REPAIR_GROUP));
        ASSERT(dlx_eq_str(json_get_str(json_get(release, "reason")), "evidence_expired"));
        ASSERT_EQ(json_get_int(json_get(release, "evidence_age_s")), 101);
        ASSERT_EQ(json_get_int(json_get(release, "episode_age_s")), 111);
        PASS();
    } _test_next:;
    if (blocked) (void)rmdir(temp);
    dlx_end(&c);
    unsetenv("ZCL_LAND_RED_MAIN_NOW");
    unsetenv("ZCL_LAND_RED_MAIN_AGE_S");
    unsetenv("ZCL_LAND_RED_MAIN_MAX_S");
    unsetenv("ZCL_LAND_PROOF_STUB_RED_GROUP");
    dlx_restore();
    return failures;
}

static int dlr_case_repair_paths(void)
{
    int failures = 0;
    TEST("land repair: exact group source variants match; headers and lookalikes do not") {
        struct dlrb_files f;
        static const char *yes[] = {
            "tests/harness/src/test_rpc.c\n", "tests/harness/src/rpc.c\n"};
        static const char *no[] = {
            "tests/harness/src/test_rpc_extra.c\n", "tests/harness/src/my_test_rpc.c\n",
            "tests/harness/src/test_rpc.h\n", "docs/test_rpc.c\n",
            "tests/harness/src/nested/test_rpc.c\n", "red-fix\n"};
        for (size_t i = 0; i < sizeof(yes) / sizeof(yes[0]); i++) {
            dlrb_files_parse(&f, yes[i]);
            ASSERT(dlrb_files_repair_group(&f, "test_rpc"));
            ASSERT(dlrb_files_repair_group(&f, "rpc"));
        }
        for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++) {
            dlrb_files_parse(&f, no[i]);
            ASSERT(!dlrb_files_repair_group(&f, "test_rpc"));
        }
        dlrb_files_parse(&f, yes[0]); f.known = false;
        ASSERT(!dlrb_files_repair_group(&f, "test_rpc"));
        dlrb_files_parse(&f, "tests/fixtures/rpc/request.json\n");
        dlrb_files_reference_group(&f, "test_rpc", "load(\"tests/fixtures/rpc\")");
        ASSERT(dlrb_files_repair_group(&f, "test_rpc"));
        ASSERT(!dlrb_files_repair_group(&f, "test_other"));
        dlrb_files_parse(&f, "tests/fixtures/rpc/request.json\n");
        dlrb_files_reference_group(&f, "test_rpc", "load(\"tests/fixtures\")");
        ASSERT(!dlrb_files_repair_group(&f, "test_rpc"));
        dlrb_files_reference_group(&f, "test_rpc", "load(\"tests/fixtures/rpc/request.json\")");
        ASSERT(dlrb_files_repair_group(&f, "test_rpc"));
        PASS();
    } _test_next:;
    return failures;
}

static bool dlr_repair_picker_guards(const struct dlx_rig *rig, struct dl_row *rows)
{
    struct dl_row pick;
    bool inflight = false;
    rows[2].publication_hold = true;
    bool ok = !dlrb_pick_repair_row(rig->clone, "origin/main", rows, 3) &&
         dl_step_pick_row_in_wt(rig->clone, rows, 3, &pick, &inflight) && pick.seq == 4;
    rows[2].publication_hold = false;
    (void)snprintf(rows[1].state, sizeof(rows[1].state), "inflight");
    ok = ok && dl_step_pick_row_in_wt(rig->clone, rows, 3, &pick, &inflight) &&
         pick.seq == 4 && inflight;
    setenv("ZCL_LAND_RED_MAIN", "0", 1);
    bool disabled = !dlrb_pick_repair_row(rig->clone, "origin/main", rows, 3);
    unsetenv("ZCL_LAND_RED_MAIN");
    (void)snprintf(rows[0].red_main, sizeof(rows[0].red_main),
                   "parked:" DLR_REPAIR_GROUP ":1:1:1");
    bool expired = !dlrb_pick_repair_row(rig->clone, "origin/main", rows, 3);
    return ok && disabled && expired;
}

static bool dlr_repair_picker(const struct dlx_rig *rig, const char *tip)
{
    struct dl_row *rows = calloc(3, sizeof(*rows)), pick;
    bool inflight = false;
    if (!rows) return false;
    for (size_t i = 0; i < 3; i++) {
        rows[i].seq = (long long)i + 3;
        rows[i].priority_seq = rows[i].seq;
        (void)snprintf(rows[i].state, sizeof(rows[i].state), "queued");
    }
    rows[2].seq = 7; rows[2].priority_seq = 7;
    (void)snprintf(rows[2].tip, sizeof(rows[2].tip), "%s", tip);
    bool ok = dlrb_pick_repair_row(rig->clone, "origin/main", rows, 3) == NULL;
    (void)snprintf(rows[0].phase, sizeof(rows[0].phase), "parked");
    (void)snprintf(rows[0].red_main, sizeof(rows[0].red_main),
        "parked:" DLR_REPAIR_GROUP ":1:%lld:%lld", dlrb_now(), dlrb_now());
    ok = ok && dlrb_pick_repair_row(rig->clone, "origin/main", rows, 3) == &rows[2] &&
         dl_step_pick_row_in_wt(rig->clone, rows, 3, &pick, &inflight) &&
         pick.seq == 7 && !inflight;
    ok = dlr_repair_picker_guards(rig, rows) && ok;
    free(rows);
    return ok;
}

/* A picker pass reads the pinned baseline even when the lane's checkout
 * moves, and a new baseline invalidates a cached verdict for the same tip. */
static bool dlr_repair_picker_baseline(const struct dlx_rig *rig,
                                       struct dl_row *rows, const char *base,
                                       const char *fixture, const char *source)
{
    const char *checkout[] = {"checkout", "--quiet", "--detach", source, NULL};
    rows[1].tip[0] = 0;
    (void)snprintf(rows[2].tip, sizeof(rows[2].tip), "%s", fixture);
    if (dlrb_pick_repair_row(rig->clone, base, rows, 3) != &rows[2] ||
        dlx_git(rig->clone, checkout) != 0)
        return false;
    return dlrb_pick_repair_row(rig->clone, base, rows, 3) == &rows[2] &&
           dlrb_pick_repair_row(rig->clone, base, rows, 3) == &rows[2] &&
           dlrb_pick_repair_row(rig->clone, fixture, rows, 3) == NULL &&
           dlrb_pick_repair_row(rig->clone, base, rows, 3) == &rows[2];
}

static int dlr_case_repair_git(void)
{
    int failures = 0;
    struct dl_row *rows = calloc(3, sizeof(*rows));
    TEST("land repair: real Git fixture and source diffs promote repairs and never park a broken fixture repair") {
        struct dlx_rig rig;
        struct dl_dirs d = {0};
        struct zcl_command_reply reply = {0};
        char base[64], fixture[64], source[64];
        const char *push[] = {"push", "--quiet", "origin", "HEAD:main", NULL};
        static const char src[] = "tests/harness/src/test_fixture_group.c";
        dlx_isolate("repair_real_git");
        setenv("ZCL_LAND_PROOF_STUB", "red", 1);
        ASSERT(rows != NULL);
        ASSERT(dlx_rig_make(&rig, "repair_real_git_rig"));
        ASSERT(dlx_write_dep(rig.clone, src,
            "const char *fixture = \"tests/fixtures/repair_group\";\n"));
        ASSERT(dlx_write_dep(rig.clone, "tests/fixtures/repair_group/input", "before\n"));
        ASSERT(dlx_commit_tree(rig.clone, "seed fixture reference", base));
        ASSERT_EQ(dlx_git(rig.clone, push), 0);
        ASSERT(dlx_qp_branch(&rig, "fixture-change", "tests/fixtures/repair_group/input",
                              "after\n", NULL, NULL, fixture));
        ASSERT(dlx_qp_branch(&rig, "source-change", src, "/* changed */\n",
                              NULL, NULL, source));
        const char *checkout[] = {"checkout", "--quiet", "--detach", base, NULL};
        ASSERT_EQ(dlx_git(rig.clone, checkout), 0);
        for (size_t i = 0; i < 3; i++) {
            rows[i].seq = (long long)i + 1;
            rows[i].priority_seq = rows[i].seq;
            (void)snprintf(rows[i].state, sizeof(rows[i].state), "queued");
        }
        (void)snprintf(rows[0].phase, sizeof(rows[0].phase), "parked");
        (void)snprintf(rows[0].red_main, sizeof(rows[0].red_main),
            "parked:test_fixture_group:1:%lld:%lld", dlrb_now(), dlrb_now());
        (void)snprintf(rows[1].tip, sizeof(rows[1].tip), "%s", base);
        (void)snprintf(rows[2].tip, sizeof(rows[2].tip), "%s", fixture);
        ASSERT(dlrb_pick_repair_row(rig.clone, base, rows, 3) == &rows[2]);
        ASSERT(dlr_repair_picker_baseline(&rig, rows, base, fixture, source));
        (void)snprintf(rows[2].tip, sizeof(rows[2].tip), "%s", source);
        ASSERT(dlrb_pick_repair_row(rig.clone, base, rows, 3) == &rows[2]);
        (void)snprintf(rows[2].base, sizeof(rows[2].base), "%s", base);
        (void)snprintf(rows[2].local, sizeof(rows[2].local), "%s", fixture);
        (void)snprintf(d.wt, sizeof(d.wt), "%s", rig.clone);
        ASSERT(!dlrb_on_failure(&d, &rows[2], "test_fixture_group",
                                "test test_fixture_group: FAIL", &reply));
        ASSERT_STR_EQ(rows[2].state, "queued");
        ASSERT_STR_EQ(rows[2].phase, "");
        ASSERT_STR_EQ(rows[2].red_main, "");
        PASS();
    } _test_next:;
    free(rows);
    dlx_restore();
    return failures;
}

static bool dlr_repair_drive(struct dlx_call *c, int seq)
{
    bool ok = dlx_drive_seq(c, seq) && dlx_ok(c);
    if (!ok)
        printf("[repair drive seq=%d code=%s state=%s detail=%s reason=%s] ",
            seq, dlx_err_code(c), dlx_str(c, "state"),
            dlx_str(c, "detail"), dlx_str(c, "reason"));
    return ok;
}

static int dlr_case_repair_first(void)
{
    int failures = 0;
    struct dlx_call c = {0};
    TEST("land repair: decision, status and step choose repair ahead of three innocent rows; fresh proofs resume FIFO") {
        struct dlx_rig rig;
        ASSERT(dlr_repair_setup(&rig, "repair_first"));
        ASSERT(dlr_repair_branch(&rig, 7, "red-fix", NULL));
        ASSERT(dlr_repair_call("decision", NULL, 7));
        ASSERT(dlx_status_json(&c));
        ASSERT_EQ(json_get_int(json_get(json_get(&c.reply.data, "steer"), "seq")), 7);
        const struct json_value *queued = dlx_arr(&c, "queued");
        const char *tip = NULL;
        for (size_t i = 0; queued && i < queued->num_children; i++)
            if (json_get_int(json_get(&queued->children[i], "seq")) == 7)
                tip = json_get_str(json_get(&queued->children[i], "tip"));
        ASSERT(tip && dlr_repair_picker(&rig, tip));
        dlx_end(&c);
        ASSERT(dlr_repair_drive(&c, 7));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed"); dlx_end(&c);
        ASSERT(dlx_status_json(&c));
        const struct json_value *red = dlx_arr(&c, "main_red_breaker");
        ASSERT(red && red->num_children == 0); dlx_end(&c);
        for (int seq = 3; seq <= 6; seq++) {
            ASSERT(dlr_repair_call("decision", NULL, seq));
            ASSERT(dlr_repair_drive(&c, seq));
            ASSERT_STR_EQ(dlx_str(&c, "state"), "landed"); dlx_end(&c);
        }
        ASSERT(dlr_repair_call("step", "empty", 0));
        PASS();
    } _test_next:;
    dlx_end(&c);
    unsetenv("ZCL_LAND_PROOF_STUB_RED_GROUP"); dlx_restore();
    return failures;
}

static int dlr_case_repair_held_broken(void)
{
    int failures = 0;
    struct dlx_call c = {0};
    TEST("land repair: held repair stays behind unheld rows and broken repair fails instead of parking") {
        struct dlx_rig rig;
        ASSERT(dlr_repair_setup(&rig, "repair_held_broken"));
        ASSERT(dlr_repair_branch(&rig, 7, "red-fix", "red-break"));
        dlx_begin(&c, "hold"); (void)json_push_kv_int(&c.input, "seq", 7);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlr_repair_call("decision", NULL, 4));
        dlx_begin(&c, "release"); (void)json_push_kv_int(&c.input, "seq", 7);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlr_repair_call("decision", NULL, 7));
        ASSERT(dlr_repair_call("step", "started", 7));
        ASSERT(dlr_repair_call("step", "failed", 7));
        ASSERT(dlx_status_json(&c));
        const struct json_value *red = dlx_arr(&c, "main_red_breaker");
        ASSERT(red && red->num_children == 1);
        ASSERT_EQ(json_get_int(json_get(&red->children[0], "parked")), 1);
        dlx_end(&c);
        PASS();
    } _test_next:;
    dlx_end(&c);
    unsetenv("ZCL_LAND_PROOF_STUB_RED_GROUP"); dlx_restore();
    return failures;
}
static bool dlr_queue_row_get(long long seq, struct dl_row *out)
{
    struct dl_dirs d;
    char qpath[4192];
    struct dl_row *rows = NULL;
    size_t n = 0;
    bool found = false;
    if (!dl_dirs_make(&d) ||
        snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.land) >= (int)sizeof(qpath))
        return false;
    if (!dl_load_rows(qpath, &rows, &n, NULL, 0))
        return false;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].seq == seq) { *out = rows[i]; found = true; break; }
    }
    free(rows);
    return found;
}

static bool dlr_stamp_split_group(long long seq, const char *group)
{
    struct dl_dirs d;
    char qpath[4192];
    struct dl_row *rows = NULL;
    size_t n = 0;
    if (!dl_dirs_make(&d) ||
        snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.land) >= (int)sizeof(qpath) ||
        !dl_load_rows(qpath, &rows, &n, NULL, 0))
        return false;
    bool ok = false;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].seq == seq) {
            rows[i].train_solo = 1;
            (void)snprintf(rows[i].train_group, sizeof(rows[i].train_group), "%s", group);
            ok = dl_rewrite_rows(d.land, qpath, rows, n);
            break;
        }
    }
    free(rows);
    return ok;
}

static int dlr_case_train_release_clears_solo(void)
{
    int failures = 0;
    struct dlx_call c = {0};
    TEST("land red main: train released on red main stamps red_main and clears train_solo when repair lands") {
        struct dlx_rig rig;
        struct dl_row r4, r5, r6;
        ASSERT(dlr_repair_setup(&rig, "train_red_clear"));
        ASSERT(setenv("ZCL_LAND_TRAIN_WIDTH", "4", 1) == 0);
        ASSERT(dlr_repair_call("step", "started", 4));
        ASSERT(dlr_repair_call("step", "rebased", 4));
        ASSERT(dlr_queue_row_get(4, &r4) && dlr_queue_row_get(5, &r5) &&
               dlr_queue_row_get(6, &r6));
        ASSERT_EQ(r4.train_solo, 1); ASSERT_EQ(r5.train_solo, 1); ASSERT_EQ(r6.train_solo, 1);
        ASSERT(!dlrb_is_parked(&r4) && !dlrb_is_parked(&r5) && !dlrb_is_parked(&r6));
        ASSERT_STR_EQ(r4.phase, "rebase"); ASSERT_STR_EQ(r5.phase, "");
        ASSERT(strstr(r4.red_main, DLR_REPAIR_GROUP) != NULL);
        ASSERT(strstr(r5.red_main, DLR_REPAIR_GROUP) != NULL);
        /* Give seq=6 a valid split subgroup; clearing red_main must NOT drop its train_solo. */
        char grp[256];
        (void)snprintf(grp, sizeof(grp),
                       "1:0000000000000000000000000000000000000000000000000000000000000001:5=%.40s,6=%.40s",
                       r5.tip, r6.tip);
        ASSERT(dlr_stamp_split_group(6, grp));
        ASSERT(dlr_repair_branch(&rig, 7, "red-fix", NULL));
        ASSERT(dlr_repair_call("decision", NULL, 7));
        ASSERT(dlr_repair_drive(&c, 7));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed"); dlx_end(&c);
        ASSERT(dlr_queue_row_get(4, &r4) && dlr_queue_row_get(5, &r5) &&
               dlr_queue_row_get(6, &r6));
        ASSERT_EQ(r4.train_solo, 0); ASSERT_EQ(r5.train_solo, 0);
        ASSERT_EQ(r6.train_solo, 1); ASSERT(r6.train_group[0] != '\0');
        ASSERT_STR_EQ(r4.red_main, ""); ASSERT_STR_EQ(r5.red_main, "");
        ASSERT_STR_EQ(r6.red_main, "");
        PASS();
    } _test_next:;
    dlx_end(&c);
    unsetenv("ZCL_LAND_TRAIN_WIDTH");
    unsetenv("ZCL_LAND_PROOF_STUB_RED_GROUP"); dlx_restore();
    return failures;
}
#endif
int test_dev_land_main_red_advisory(void)
{
#if !defined(_WIN32)
    int repair = dlr_case_expired_parked_only() + dlr_case_repair_paths() +
                 dlr_case_repair_git() + dlr_case_repair_first() +
                 dlr_case_repair_held_broken() +
                 dlr_case_train_release_clears_solo();
#else
    int repair = 0;
#endif
    return repair + dlr_case_compact() + dlr_case_batch() + dlr_case_mine() + dlr_case_mine_keys() + dlr_case_0() + dlr_case_1() + dlr_case_2() + dlr_case_3() +
           dlr_case_4() + dlr_case_5() + dlr_case_6() + dlr_case_6b() + dlr_case_7() +
           dlr_case_8();
}
