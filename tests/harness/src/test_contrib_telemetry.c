/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: spool, budget, pause, and scorecard proofs for volunteer telemetry.
 * Fixtures live under test-tmp. Nothing here touches a live datadir. */
#include "test/windows_compat.h"
#include "test/test_core.h"
#include "command/native_contrib_telemetry.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <io.h>
#define chmod(path, mode) _chmod((path), (mode))
#define unlink(path) _unlink((path))
#define fileno(stream) _fileno((stream))
#define ftruncate(fd, length) _chsize_s((fd), (long long)(length))
#else
#include <unistd.h>
#endif
static int g_fail;
static char g_dir[PATH_MAX];
#define CK(name, cond)                                                         \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("contrib_telemetry FAIL %s\n", (name));                     \
            g_fail++;                                                          \
        }                                                                      \
    } while (0)
/* Sequence left to right. A function call would leave the order unspecified. */
#define all2(a, b) ((a) && (b))
#define all3(a, b, c) ((a) && (b) && (c))
#define all4(a, b, c, d) ((a) && (b) && (c) && (d))
static void close_fp(FILE *fp)
{
    if (fp)
        fclose(fp);
}
static int write_ok(FILE *fp, const void *bytes, size_t n)
{
    if (!fp)
        return 0;
    return fwrite(bytes, 1, n, fp) == n;
}
static int trunc_ok(FILE *fp, off_t n)
{
    if (!fp)
        return 0;
    return ftruncate(fileno(fp), n) == 0;
}
static int is_link(const char *path)
{
    struct stat info;
    if (lstat(path, &info) != 0)
        return 0;
    return S_ISLNK(info.st_mode) != 0;
}
static int big_file(const char *path, off_t n)
{
    struct stat info;
    if (stat(path, &info) != 0)
        return 0;
    return info.st_size >= n;
}
static int fixture(void)
{
    return test_mkdtemp(g_dir, sizeof g_dir, "ctel") != NULL;
}
static void pjoin(char *out, size_t n, const char *leaf)
{
    snprintf(out, n, "%s/%s", g_dir, leaf);
}
static int slurp(const char *path, char *buf, size_t cap)
{
    FILE *fp;
    struct stat st;
    size_t n;
    if (stat(path, &st) != 0 || st.st_size < 0 || (size_t)st.st_size + 1 > cap)
        return 0;
    fp = fopen(path, "rb");
    if (!fp)
        return 0;
    n = fread(buf, 1, (size_t)st.st_size, fp);
    fclose(fp);
    buf[n] = '\0';
    return n == (size_t)st.st_size;
}
static void ev_at(struct zcl_contrib_telemetry_event *ev, int64_t ts,
                  const char *outcome, int64_t tokens, int64_t elapsed)
{
    memset(ev, 0, sizeof *ev);
    ev->ts_unix = ts;
    ev->state = ZCL_CFSM_CLAIMING;
    snprintf(ev->outcome, sizeof ev->outcome, "%s", outcome);
    snprintf(ev->card_id, sizeof ev->card_id, "card");
    snprintf(ev->area, sizeof ev->area, "cli");
    snprintf(ev->driver, sizeof ev->driver, "grok");
    ev->turnaround_s = 4;
    ev->tokens_used = tokens;
    ev->elapsed_s = elapsed;
    snprintf(ev->landed_commit, sizeof ev->landed_commit, "%s",
             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
}
static void lim_set(struct zcl_contrib_budget_limits *lim, int64_t jobs,
                    int64_t tokens, int64_t minutes, int64_t subs, int br)
{
    memset(lim, 0, sizeof *lim);
    lim->max_jobs_per_day = jobs;
    lim->max_tokens_per_day = tokens;
    lim->max_driver_minutes_per_day = minutes;
    lim->max_submissions_per_hour = subs;
    lim->circuit_breaker_fails = br;
}
static int verdict_is(const struct zcl_contrib_budget_verdict *v, int ok, int br,
                      int64_t cool, const char *why)
{
    return v->allowed == (ok ? true : false) &&
           v->engage_circuit_breaker == (br ? true : false) &&
           v->cooldown_s == cool && strcmp(v->reason, why) == 0;
}
static int eval_ok(const struct zcl_contrib_telemetry_event *ev, size_t n,
                   int64_t now, const struct zcl_contrib_budget_limits *lim,
                   struct zcl_contrib_budget_verdict *out)
{
    return zcl_contrib_telemetry_eval_budget(ev, n, now, lim, out) == true;
}
static void test_roundtrip(void)
{
    char path[PATH_MAX], body[2048];
    struct zcl_contrib_telemetry_event a, b, got[4];
    size_t n = 99;
    FILE *fp;
    char nul[8];
    pjoin(path, sizeof path, "events.jsonl");
    ev_at(&a, 1000, "landed", 12, 3);
    snprintf(a.card_id, sizeof a.card_id, "alpha");
    snprintf(a.reason, sizeof a.reason, "bad\n\x1bX");
    ev_at(&b, 1001, "rejected", 9, 2);
    snprintf(b.card_id, sizeof b.card_id, "beta");
    snprintf(b.reason, sizeof b.reason, "ab\"cd");
    CK("append-a", zcl_contrib_telemetry_append(path, &a));
    CK("append-b", zcl_contrib_telemetry_append(path, &b));
    CK("read", all2(zcl_contrib_telemetry_read_recent(path, got, 4, &n), n == 2));
    CK("card", all3(n == 2, strcmp(got[0].card_id, "alpha") == 0,
                    strcmp(got[1].card_id, "beta") == 0));
    CK("state", all2(n == 2, got[0].state == ZCL_CFSM_CLAIMING));
    CK("reason", all3(n == 2, strcmp(got[0].reason, "bad??X") == 0,
                      strcmp(got[1].reason, "ab\"cd") == 0));
    CK("nums", all4(n == 2, got[0].tokens_used == 12, got[1].turnaround_s == 4,
                    strcmp(got[0].landed_commit,
                           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0));
    CK("slurp", slurp(path, body, sizeof body));
    CK("no-esc", strchr(body, '\x1b') == NULL);
    snprintf(a.outcome, sizeof a.outcome, "nope");
    CK("bad-out", !zcl_contrib_telemetry_append(path, &a));
    pjoin(path, sizeof path, "nul.jsonl");
    ev_at(&a, 5, "landed", 1, 1);
    CK("nul-seed", zcl_contrib_telemetry_append(path, &a));
    fp = fopen(path, "ab");
    nul[0] = '{';
    nul[1] = 'x';
    nul[2] = '\0';
    nul[3] = '}';
    nul[4] = '\n';
    CK("nul-write", write_ok(fp, nul, 5));
    close_fp(fp);
    n = 7;
    CK("nul-read", all2(!zcl_contrib_telemetry_read_recent(path, got, 4, &n), n == 0));
    pjoin(path, sizeof path, "bad.jsonl");
    ev_at(&a, 6, "paused", 0, 0);
    CK("bad-seed", zcl_contrib_telemetry_append(path, &a));
    fp = fopen(path, "ab");
    CK("bad-write", write_ok(fp, "nope\n", 5));
    close_fp(fp);
    n = 3;
    CK("bad-read", all2(!zcl_contrib_telemetry_read_recent(path, got, 4, &n), n == 0));
}
static void test_budget(void)
{
    struct zcl_contrib_telemetry_event ev[8];
    struct zcl_contrib_budget_limits lim;
    struct zcl_contrib_budget_verdict v;
    const int64_t now = 1000000;
    int i;
    lim_set(&lim, -1, 1, 1, 1, 5);
    CK("neg", all2(!eval_ok(NULL, 0, now, &lim, &v), strcmp(v.reason, "bad_args") == 0));
    CK("null-out", !zcl_contrib_telemetry_eval_budget(NULL, 0, now, &lim, NULL));
    lim_set(&lim, 100, 100, 10, 4, 5);
    ev_at(&ev[0], now - 90000, "landed", 1000, 1);
    ev_at(&ev[1], now - 10, "landed", 10, 1);
    CK("age-25h", all2(eval_ok(ev, 2, now, &lim, &v), verdict_is(&v, 1, 0, 5, "ok")));
    ev_at(&ev[0], now - 86400, "landed", 1000, 1);
    ev_at(&ev[1], now - 86399, "landed", 10, 1);
    CK("age-edge", all2(eval_ok(ev, 2, now, &lim, &v), verdict_is(&v, 1, 0, 5, "ok")));
    lim_set(&lim, 2, 100000, 1000, 100, 5);
    for (i = 0; i < 3; i++)
        ev_at(&ev[i], now - 10, "landed", 1, 1);
    CK("jobs", all2(eval_ok(ev, 3, now, &lim, &v),
                    verdict_is(&v, 0, 0, 5, "jobs_per_day")));
    ev_at(&ev[2], now - 90000, "landed", 1, 1);
    CK("jobs-old", all2(eval_ok(ev, 3, now, &lim, &v), verdict_is(&v, 1, 0, 5, "ok")));
    lim_set(&lim, 100, 100, 1000, 100, 5);
    ev_at(&ev[0], now - 10, "landed", 100, 1);
    CK("tok-eq", all2(eval_ok(ev, 1, now, &lim, &v), verdict_is(&v, 1, 0, 5, "ok")));
    ev[0].tokens_used = 101;
    CK("tok", all2(eval_ok(ev, 1, now, &lim, &v),
                   verdict_is(&v, 0, 0, 5, "tokens_per_day")));
    lim_set(&lim, 100, 100000, 10, 100, 5);
    ev_at(&ev[0], now - 10, "landed", 1, 600);
    CK("min-eq", all2(eval_ok(ev, 1, now, &lim, &v), verdict_is(&v, 1, 0, 5, "ok")));
    ev[0].elapsed_s = 601;
    CK("min", all2(eval_ok(ev, 1, now, &lim, &v),
                   verdict_is(&v, 0, 0, 5, "driver_minutes_per_day")));
    lim_set(&lim, 100, 100000, 1000, 1, 5);
    ev_at(&ev[0], now - 10, "landed", 1, 1);
    ev_at(&ev[1], now - 20, "yielded_tie", 1, 1);
    CK("sub", all2(eval_ok(ev, 2, now, &lim, &v),
                   verdict_is(&v, 0, 0, 30 + (now % 30), "submissions_per_hour")));
    ev_at(&ev[0], now - 3700, "landed", 1, 1);
    CK("sub-old", all2(eval_ok(ev, 2, now, &lim, &v),
                      verdict_is(&v, 1, 0, 30 + (now % 30), "ok")));
    lim_set(&lim, 100, 100000, 1000, 0, 5);
    for (i = 0; i < 3; i++)
        ev_at(&ev[i], now - 10, "preflight_caught", 1, 1);
    CK("shield", all2(eval_ok(ev, 3, now, &lim, &v),
                      verdict_is(&v, 1, 0, 30 + (now % 30), "ok")));
    ev_at(&ev[0], now - 5, "nope", 1, 1);
    CK("bad-ev", all2(eval_ok(ev, 1, now, &lim, &v),
                      verdict_is(&v, 0, 0, 30 + (now % 30), "bad_event")));
    CK("empty", all2(eval_ok(NULL, 0, now, &lim, &v),
                     verdict_is(&v, 1, 0, 30 + (now % 30), "ok")));
}
static void test_breaker(void)
{
    struct zcl_contrib_telemetry_event ev[12];
    struct zcl_contrib_budget_limits lim;
    struct zcl_contrib_budget_verdict v;
    const int64_t now = 5000;
    int i;
    lim_set(&lim, 100, 100000, 1000, 100, 0);
    for (i = 0; i < 4; i++)
        ev_at(&ev[i], now - 10, "driver_fail", 1, 1);
    CK("four", all2(eval_ok(ev, 4, now, &lim, &v), verdict_is(&v, 1, 0, 960, "ok")));
    ev_at(&ev[4], now - 9, "driver_fail", 1, 1);
    CK("five", all2(eval_ok(ev, 5, now, &lim, &v),
                    verdict_is(&v, 0, 1, 1800, "driver_circuit_breaker")));
    ev_at(&ev[5], now - 8, "landed", 1, 1);
    CK("reset", all2(eval_ok(ev, 6, now, &lim, &v), verdict_is(&v, 1, 0, 5, "ok")));
    ev_at(&ev[0], now - 3, "net_err", 1, 1);
    CK("net1", all2(eval_ok(ev, 1, now, &lim, &v), verdict_is(&v, 1, 0, 30, "ok")));
    for (i = 0; i < 10; i++)
        ev_at(&ev[i], now - 3, "net_err", 1, 1);
    CK("net10", all2(eval_ok(ev, 10, now, &lim, &v), verdict_is(&v, 1, 0, 600, "ok")));
}
static void test_files(void)
{
    char path[PATH_MAX], link[PATH_MAX], rot[PATH_MAX], body[512], again[512];
    struct zcl_contrib_live_status st;
    struct zcl_contrib_telemetry_event ev, got[2];
    FILE *fp;
    size_t n = 0;
    bool immediate = true;
    char why[64];
    pjoin(path, sizeof path, "status.json");
    memset(&st, 0, sizeof st);
    st.state = ZCL_CFSM_EXECUTING;
    snprintf(st.handle, sizeof st.handle, "alpha");
    CK("st-a", zcl_contrib_telemetry_write_status(path, &st));
    snprintf(st.handle, sizeof st.handle, "beta");
    CK("st-b", zcl_contrib_telemetry_write_status(path, &st));
    CK("st-body", all3(slurp(path, body, sizeof body),
                       strstr(body, "\"handle\":\"beta\"") != NULL,
                       strstr(body, "alpha") == NULL));
    pjoin(link, sizeof link, "link.json");
    snprintf(st.handle, sizeof st.handle, "KEEP");
    CK("keep", zcl_contrib_telemetry_write_status(path, &st));
    CK("symlink", symlink(path, link) == 0);
    snprintf(st.handle, sizeof st.handle, "CHANGED");
    CK("sym-refuse", !zcl_contrib_telemetry_write_status(link, &st));
    CK("sym-keep", all2(slurp(path, body, sizeof body),
                        strstr(body, "\"handle\":\"KEEP\"") != NULL));
    CK("sym-kind", is_link(link));
    pjoin(path, sizeof path, "pause.json");
    CK("drain", zcl_contrib_pause_set(path, false, "finish-card"));
    CK("drain-ck", all3(zcl_contrib_pause_check(path, &immediate, why, sizeof why),
                        !immediate, strcmp(why, "finish-card") == 0));
    CK("imm", zcl_contrib_pause_set(path, true, "stop-now"));
    CK("imm-ck", all3(zcl_contrib_pause_check(path, &immediate, why, sizeof why),
                      immediate, strcmp(why, "stop-now") == 0));
    CK("clear", zcl_contrib_pause_clear(path));
    CK("gone", !zcl_contrib_pause_check(path, &immediate, why, sizeof why));
    CK("clear2", zcl_contrib_pause_clear(path));
    pjoin(path, sizeof path, "mode.jsonl");
    ev_at(&ev, 9, "landed", 1, 1);
    CK("mode-seed", zcl_contrib_telemetry_append(path, &ev));
    CK("mode-body", slurp(path, body, sizeof body));
    CK("mode", chmod(path, 0644) == 0);
    CK("mode-refuse", !zcl_contrib_telemetry_append(path, &ev));
    CK("mode-same", all2(slurp(path, again, sizeof again), strcmp(body, again) == 0));
    pjoin(path, sizeof path, "rot.jsonl");
    snprintf(ev.card_id, sizeof ev.card_id, "old");
    CK("rot-a", zcl_contrib_telemetry_append(path, &ev));
    fp = fopen(path, "r+b");
    CK("rot-trunc", trunc_ok(fp, (off_t)ZCL_CTEL_ROTATE_BYTES));
    close_fp(fp);
    snprintf(ev.card_id, sizeof ev.card_id, "new");
    CK("rot-b", zcl_contrib_telemetry_append(path, &ev));
    pjoin(rot, sizeof rot, "rot.jsonl.1");
    CK("rot-size", big_file(rot, (off_t)ZCL_CTEL_ROTATE_BYTES));
    CK("rot-read", all3(zcl_contrib_telemetry_read_recent(path, got, 2, &n), n == 1,
                        strcmp(got[0].card_id, "new") == 0));
}
static void fill_status(struct zcl_contrib_live_status *st, int tier, int64_t landed)
{
    memset(st, 0, sizeof *st);
    st->state = ZCL_CFSM_EXECUTING;
    snprintf(st->handle, sizeof st->handle, "ada");
    snprintf(st->pubkey, sizeof st->pubkey, "0123456789abcdef");
    snprintf(st->compute_mode, sizeof st->compute_mode, "local");
    snprintf(st->driver, sizeof st->driver, "grok");
    st->tier = tier;
    st->rank = 2;
    st->total_ranked = 9;
    st->landed_commits = landed;
    st->current_streak = 4;
    st->preflight_caught_total = 3;
    st->lines_added = 10;
    st->lines_deleted = 2;
    st->jobs_24h = 1;
    st->tokens_24h = 0;
    st->minutes_24h = 0;
    st->submissions_1h = 0;
}
static const char k_card[] =
    "Handle: ada  Pubkey: 01234567...  TIER 0  Mode: local  Driver: grok\n"
    "FSM: [CLAIM > EXEC > PREFLIGHT > PUBLISH > LAND]  step=executing\n"
    "Budget: jobs 1/4 [#####...............] tokens 0/100 minutes 0/10 sub/h 0/4\n"
    "Preflight Shield: 3\n"
    "Impact: landed 1  lines +10 / -2  streak 4  rank #2 / 9\n"
    "Next: T0->T1 [######..............] landed 1/3\n"
    "Events:\n"
    "card=card1 area=cli turnaround_s=12 tokens=40 outcome=landed\n"
    "card=card2 area=docs turnaround_s=3 tokens=5 outcome=rejected\n";
static void test_scorecard(void)
{
    struct zcl_contrib_live_status st;
    struct zcl_contrib_budget_limits lim;
    struct zcl_contrib_telemetry_event ev[6];
    char full[2048], tiny[8], guard = 'Q';
    size_t n, m;
    int i;
    lim_set(&lim, 4, 100, 10, 4, 5);
    fill_status(&st, 0, 1);
    memset(ev, 0, sizeof ev);
    snprintf(ev[0].card_id, sizeof ev[0].card_id, "card1");
    snprintf(ev[0].area, sizeof ev[0].area, "cli");
    snprintf(ev[0].outcome, sizeof ev[0].outcome, "landed");
    ev[0].turnaround_s = 12;
    ev[0].tokens_used = 40;
    snprintf(ev[1].card_id, sizeof ev[1].card_id, "card2");
    snprintf(ev[1].area, sizeof ev[1].area, "docs");
    snprintf(ev[1].outcome, sizeof ev[1].outcome, "rejected");
    ev[1].turnaround_s = 3;
    ev[1].tokens_used = 5;
    n = zcl_contrib_scorecard_render(&st, &lim, ev, 2, full, sizeof full);
    if (strcmp(full, k_card) != 0) {
        printf("contrib_telemetry card mismatch\n--got--\n%s--want--\n%s", full, k_card);
        g_fail++;
    }
    CK("card-len", all2(n == strlen(k_card), n + 1 < sizeof full));
    CK("fsm-name", strcmp(zcl_contrib_fsm_name(ZCL_CFSM_EXECUTING), "executing") == 0);
    CK("fsm-bad", strcmp(zcl_contrib_fsm_name(ZCL_CFSM_COUNT), "unknown") == 0);
    m = zcl_contrib_scorecard_render(&st, &lim, ev, 2, tiny, sizeof tiny);
    CK("trunc", all3(m == 7, tiny[7] == '\0', memcmp(tiny, full, 7) == 0));
    CK("cap0", all2(zcl_contrib_scorecard_render(&st, &lim, ev, 2, &guard, 0) == 0,
                    guard == 'Q'));
    CK("null-out", zcl_contrib_scorecard_render(&st, &lim, ev, 2, NULL, 8) == 0);
    fill_status(&st, 1, 15);
    for (i = 0; i < 3; i++)
        snprintf(ev[i].outcome, sizeof ev[i].outcome, "landed");
    snprintf(ev[3].outcome, sizeof ev[3].outcome, "rejected");
    snprintf(ev[4].outcome, sizeof ev[4].outcome, "rejected");
    n = zcl_contrib_scorecard_render(&st, &lim, ev, 5, full, sizeof full);
    CK("t1", all2(all4(n > 0, strstr(full, "TIER 1") != NULL,
                      strstr(full, "Next: T1->T2 [###############.....] first-try 60% need 80%") != NULL,
                      strstr(full, "Preflight Shield: 3") != NULL),
                 strstr(full, "[CLAIM > EXEC > PREFLIGHT > PUBLISH > LAND]") != NULL));
    fill_status(&st, 2, 20);
    n = zcl_contrib_scorecard_render(&st, &lim, NULL, 0, full, sizeof full);
    CK("t2", all2(n > 0, strstr(full, "Next: T2 [####################] complete") != NULL));
    fill_status(&st, 7, 1);
    n = zcl_contrib_scorecard_render(&st, &lim, NULL, 0, full, sizeof full);
    CK("tbad", all3(n > 0, strstr(full, "TIER ?") != NULL,
                    strstr(full, "Next: ? [....................] held") != NULL));
    fill_status(&st, 0, 1);
    st.lines_added = -4;
    st.lines_deleted = -8;
    snprintf(st.handle, sizeof st.handle, "a\nb\x1b" "c");
    n = zcl_contrib_scorecard_render(&st, &lim, NULL, 4, full, sizeof full);
    CK("inject", all4(n > 0, strstr(full, "Handle: a?b?c  Pubkey:") != NULL,
                     strchr(full, '\x1b') == NULL, strstr(full, "lines +0 / -0") != NULL));
    for (i = 0; i < 6; i++)
        snprintf(ev[i].card_id, sizeof ev[i].card_id, "e%d", i);
    n = zcl_contrib_scorecard_render(&st, &lim, ev, 6, full, sizeof full);
    CK("tail", all4(n > 0, strstr(full, "card=e1") != NULL,
                   strstr(full, "card=e5") != NULL, strstr(full, "card=e0") == NULL));
}
static void sweep(void)
{
    static const char *const leaf[] = {
        "events.jsonl", "nul.jsonl", "bad.jsonl", "mode.jsonl", "rot.jsonl",
        "rot.jsonl.1", "status.json", "link.json", "pause.json"
    };
    char path[PATH_MAX];
    size_t i;
    for (i = 0; i < sizeof leaf / sizeof leaf[0]; i++) {
        pjoin(path, sizeof path, leaf[i]);
        unlink(path);
    }
}
int test_contrib_telemetry(void)
{
    g_fail = 0;
    CK("fsm", strcmp(zcl_contrib_fsm_name(ZCL_CFSM_IDLE), "idle") == 0);
    if (!fixture()) {
        printf("contrib_telemetry FAIL fixture\n");
        return 1;
    }
    test_roundtrip();
    test_budget();
    test_breaker();
    test_files();
    test_scorecard();
    sweep();
    extern int contrib_cli_cases(void); g_fail += contrib_cli_cases();
    extern int contrib_me_live_cases(void); g_fail += contrib_me_live_cases();
    if (g_fail)
        printf("contrib_telemetry: FAIL (%d)\n", g_fail);
    else
        printf("contrib_telemetry: OK (0)\n");
    return g_fail;
}
