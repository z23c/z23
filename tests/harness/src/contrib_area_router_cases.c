/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: proofs for volunteer area steering and the 7-day DRR router. */
#include "command/native_contrib_area_router.h"
#include "contrib_schema_fixture.h"
#include "json/json.h"

#include <string.h>

static int g_fail;

enum { k_now = 1700000000, k_window = 7 * 86400 };

static int load_pol(struct zcl_contrib_worker_policy *p, const char *raw,
                    char *err, size_t cap)
{
    struct json_value v;
    int ok;
    memset(err, 0, cap);
    json_init(&v);
    ok = json_read(&v, raw, strlen(raw)) &&
         zcl_contrib_worker_policy_parse(&v, p, err, cap);
    json_free(&v);
    return ok;
}

static int ascii_text(const char *s)
{
    size_t i;
    if (!s || !s[0]) return 0;
    for (i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return 0;
    }
    return 1;
}

static void test_legacy(void)
{
    struct zcl_contrib_worker_policy p;
    char raw[1600];
    char err[80];
    policy_raw(raw, sizeof raw, "\"" H64A "\"", "\"crypto-tests\"",
               "\"tools/**\"", "", "full-local", 1, 100, "false");
    CK("legacy load", load_pol(&p, raw, err, sizeof err));
    CK("diff default", p.allowed_difficulties == ZCL_CONTRIB_DIFF_BITS_ALL);
    CK("battery default", p.allow_on_battery == false);
    CK("load default", p.max_host_load_pct == 70);
    CK("quiet empty", p.quiet_hours_local[0] == '\0');
    CK("denied empty", p.denied_area_count == 0);
    CK("weights empty", p.area_weight_count == 0);
}

static int insert_extra(char *dst, size_t cap, const char *base, const char *extra)
{
    size_t n = strlen(base);
    size_t m = strlen(extra);
    if (n == 0 || base[n - 1] != '}' || n + m + 1 >= cap) return 0;
    memcpy(dst, base, n - 1);
    dst[n - 1] = ',';
    memcpy(dst + n, extra, m + 1);
    dst[n + m] = '}';
    dst[n + m + 1] = '\0';
    return 1;
}

static void test_round_trip(void)
{
    struct zcl_contrib_worker_policy a, b;
    struct json_value doc, again;
    char base[1600], raw[2400], buf[2400], err[80];
    const char *extra =
        "\"denied_areas\":[\"docs-claims\"],"
        "\"area_weights\":[{\"area\":\"win32-portability\",\"weight_bps\":7000},"
        "{\"area\":\"crypto-tests\",\"weight_bps\":3000}],"
        "\"allowed_difficulties\":\"S,M\","
        "\"quiet_hours_local\":\"22:00-06:00\","
        "\"allow_on_battery\":true,\"max_host_load_pct\":40";
    size_t n;
    policy_raw(base, sizeof base, "\"" H64A "\"",
               "\"win32-portability\",\"crypto-tests\"", "\"tools/**\"", "",
               "full-local", 1, 100, "false");
    CK("extra json", insert_extra(raw, sizeof raw, base, extra));
    CK("steer load", load_pol(&a, raw, err, sizeof err));
    CK("denied docs", a.denied_area_count == 1 &&
                      a.denied_areas[0] == ZCL_CONTRIB_AREA_DOCS_CLAIMS);
    CK("weight bps", a.area_weight_count == 2 &&
                     a.area_weights[0].weight_bps == 7000 &&
                     a.area_weights[1].weight_bps == 3000);
    CK("diff SM", a.allowed_difficulties ==
                  (ZCL_CONTRIB_DIFF_BIT_S | ZCL_CONTRIB_DIFF_BIT_M));
    CK("quiet set", strcmp(a.quiet_hours_local, "22:00-06:00") == 0);
    CK("battery on", a.allow_on_battery);
    CK("load 40", a.max_host_load_pct == 40);
    json_init(&doc);
    json_init(&again);
    CK("steer emit", zcl_contrib_worker_policy_to_json(&a, &doc));
    n = json_write(&doc, buf, sizeof buf);
    CK("steer write", n > 0 && n < sizeof buf && json_read(&again, buf, n));
    CK("steer reparse", zcl_contrib_worker_policy_parse(&again, &b, err, sizeof err));
    CK("steer same", memcmp(&a, &b, sizeof a) == 0);
    json_free(&doc);
    json_free(&again);
}

static void test_rejects(void)
{
    struct zcl_contrib_worker_policy p;
    char base[1600], raw[2000], err[80];
    policy_raw(base, sizeof base, "\"" H64A "\"", "\"crypto-tests\"",
               "\"tools/**\"", "", "full-local", 1, 100, "false");
    CK("quiet piece", insert_extra(raw, sizeof raw, base,
                                   "\"quiet_hours_local\":\"25:00-01:00\""));
    memset(&p, 0x5a, sizeof p);
    CK("bad quiet", !load_pol(&p, raw, err, sizeof err) &&
                    strcmp(err, "bad_quiet_hours") == 0);
    CK("bad quiet cleared", p.handle[0] == '\0' && p.max_host_load_pct == 0);
    CK("load piece", insert_extra(raw, sizeof raw, base, "\"max_host_load_pct\":101"));
    CK("bad load", !load_pol(&p, raw, err, sizeof err) &&
                  strcmp(err, "bad_host_load") == 0);
}

static void test_spec(void)
{
    struct zcl_contrib_worker_policy p;
    char err[80];
    memset(&p, 0, sizeof p);
    p.denied_areas[0] = ZCL_CONTRIB_AREA_DOCS_CLAIMS;
    p.denied_area_count = 1;
    CK("spec weights", zcl_contrib_policy_parse_area_spec(
           "win32-portability:70,crypto-tests:30", &p, err, sizeof err));
    CK("spec areas", p.allowed_area_count == 2 &&
                     p.allowed_areas[0] == ZCL_CONTRIB_AREA_WIN32_PORTABILITY &&
                     p.allowed_areas[1] == ZCL_CONTRIB_AREA_CRYPTO_TESTS);
    CK("spec bps", p.area_weights[0].weight_bps == 7000 &&
                   p.area_weights[1].weight_bps == 3000);
    CK("spec keeps denied", p.denied_area_count == 1);
    CK("spec plain", zcl_contrib_policy_parse_area_spec(
           "win32-portability,crypto-tests", &p, err, sizeof err));
    CK("spec equal", p.area_weight_count == 2 &&
                     p.area_weights[0].weight_bps == 5000 &&
                     p.area_weights[1].weight_bps == 5000);
    p.allowed_area_count = 4;
    CK("spec mixed", !zcl_contrib_policy_parse_area_spec(
           "win32-portability:70,crypto-tests", &p, err, sizeof err));
    CK("spec mixed kept", p.allowed_area_count == 4);
    CK("spec bad area", !zcl_contrib_policy_parse_area_spec(
           "not-an-area", &p, err, sizeof err) &&
                        strcmp(err, "bad_area_spec") == 0);
    CK("spec pct", !zcl_contrib_policy_parse_area_spec(
           "win32-portability:0", &p, err, sizeof err));
    CK("spec pct hi", !zcl_contrib_policy_parse_area_spec(
           "win32-portability:101", &p, err, sizeof err));
}

static void job_set(struct zcl_contrib_job *j, const char *id, int area, int diff,
                    const char *path, const char *reserved)
{
    memset(j, 0, sizeof *j);
    put_str(j->card_id, sizeof j->card_id, id);
    j->area = (enum zcl_contrib_area)area;
    j->difficulty = (enum zcl_contrib_difficulty)diff;
    put_str(j->owned_paths[0], sizeof j->owned_paths[0], path);
    j->owned_path_count = 1;
    if (reserved) put_str(j->reserved_for, sizeof j->reserved_for, reserved);
}

static void ev_set(struct zcl_contrib_telemetry_event *e, int64_t ts, const char *area)
{
    memset(e, 0, sizeof *e);
    e->ts_unix = ts;
    put_str(e->area, sizeof e->area, area);
    put_str(e->outcome, sizeof e->outcome, "submitted");
}

static int steer_pol(struct zcl_contrib_worker_policy *p)
{
    char err[80];
    memset(p, 0, sizeof *p);
    if (!zcl_contrib_policy_parse_area_spec("win32-portability:70,crypto-tests:30",
                                            p, err, sizeof err))
        return 0;
    p->denied_areas[0] = ZCL_CONTRIB_AREA_DOCS_CLAIMS;
    p->denied_area_count = 1;
    p->allowed_difficulties = ZCL_CONTRIB_DIFF_BITS_ALL;
    return 1;
}

static void fill_board(struct zcl_contrib_job *jobs)
{
    job_set(&jobs[0], "card-win", ZCL_CONTRIB_AREA_WIN32_PORTABILITY,
            ZCL_CONTRIB_DIFF_S, "tools/win.c", NULL);
    job_set(&jobs[1], "card-cry", ZCL_CONTRIB_AREA_CRYPTO_TESTS,
            ZCL_CONTRIB_DIFF_S, "tools/cry.c", NULL);
    job_set(&jobs[2], "card-docs", ZCL_CONTRIB_AREA_DOCS_CLAIMS,
            ZCL_CONTRIB_DIFF_S, "docs/claims.md", NULL);
    job_set(&jobs[3], "card-core", ZCL_CONTRIB_AREA_WIN32_PORTABILITY,
            ZCL_CONTRIB_DIFF_S, "core/foo.c", NULL);
    job_set(&jobs[4], "card-wal", ZCL_CONTRIB_AREA_CRYPTO_TESTS,
            ZCL_CONTRIB_DIFF_S, "contexts/wallet/bar.c", NULL);
    job_set(&jobs[5], "card-rev", ZCL_CONTRIB_AREA_REVIEW_AUDIT,
            ZCL_CONTRIB_DIFF_S, "tools/rev.c", NULL);
}

static void fill_history(struct zcl_contrib_telemetry_event *ev)
{
    int i;
    for (i = 0; i < 8; i++) ev_set(&ev[i], k_now - 10, "win32-portability");
    ev_set(&ev[8], k_now - 10, "crypto-tests");
    ev_set(&ev[9], k_now - 20, "crypto-tests");
    ev_set(&ev[10], k_now - k_window - 1, "win32-portability");
    ev_set(&ev[11], k_now + 1, "crypto-tests");
}

static void test_drr(void)
{
    struct zcl_contrib_worker_policy p;
    struct zcl_contrib_job jobs[6];
    struct zcl_contrib_job idle[5];
    struct zcl_contrib_telemetry_event ev[12];
    struct zcl_contrib_router_choice c;
    int rc;
    CK("steer pol", steer_pol(&p));
    fill_board(jobs);
    fill_history(ev);
    rc = zcl_contrib_router_pick(&p, H64A, jobs, 6, ev, 12, k_now, &c);
    CK("drr pick", rc == 1 && c.best_index == 1);
    CK("drr target", c.target_bps == 3000);
    CK("drr actual", c.actual_bps == 2000);
    CK("drr deficit", c.deficit_bps == 1000);
    CK("drr denied", c.drops.denied_area == 1);
    CK("drr forbidden", c.drops.forbidden_path == 2);
    CK("drr other area", c.drops.not_allowed_area == 1);
    CK("drr reason", strstr(c.selection_reason, "crypto-tests") &&
                    strstr(c.selection_reason, "target=30%") &&
                    strstr(c.selection_reason, "actual=20%") &&
                    strstr(c.selection_reason, "deficit=+10%") &&
                    ascii_text(c.selection_reason));
    idle[0] = jobs[0];
    idle[1] = jobs[2];
    idle[2] = jobs[3];
    idle[3] = jobs[4];
    idle[4] = jobs[5];
    rc = zcl_contrib_router_pick(&p, H64A, idle, 5, ev, 12, k_now, &c);
    CK("idle shifts", rc == 1 && c.best_index == 0 && c.target_bps == 10000);
    CK("idle reason", strstr(c.selection_reason, "win32-portability") &&
                     ascii_text(c.selection_reason));
}

static void test_herd(void)
{
    struct zcl_contrib_worker_policy p;
    struct zcl_contrib_job jobs[2];
    struct zcl_contrib_router_choice a, b, again;
    CK("herd pol", steer_pol(&p));
    job_set(&jobs[0], "w32-b", ZCL_CONTRIB_AREA_WIN32_PORTABILITY,
            ZCL_CONTRIB_DIFF_S, "tools/b.c", NULL);
    job_set(&jobs[1], "w32-c", ZCL_CONTRIB_AREA_WIN32_PORTABILITY,
            ZCL_CONTRIB_DIFF_S, "tools/c.c", NULL);
    CK("herd A", zcl_contrib_router_pick(&p, H64A, jobs, 2, NULL, 0, k_now, &a) == 1);
    CK("herd B", zcl_contrib_router_pick(&p, H64B, jobs, 2, NULL, 0, k_now, &b) == 1);
    CK("herd spread", a.best_index == 1 && b.best_index == 0 &&
                      a.best_index != b.best_index);
    CK("herd jitter", a.herd_jitter == 95 && b.herd_jitter == 92);
    CK("herd rank", a.best_rank == (int64_t)10000 * 100 + 95 + 2);
    CK("herd again", zcl_contrib_router_pick(&p, H64A, jobs, 2, NULL, 0, k_now,
                                             &again) == 1 &&
                     memcmp(&a, &again, sizeof a) == 0);
    CK("herd ascii", strstr(a.selection_reason, "win32-portability") &&
                     strchr(a.selection_reason, '%') && ascii_text(a.selection_reason));
}

static void test_filters(void)
{
    struct zcl_contrib_worker_policy p;
    struct zcl_contrib_job jobs[2];
    struct zcl_contrib_telemetry_event ev;
    struct zcl_contrib_router_choice c;
    CK("filter pol", steer_pol(&p));
    job_set(&jobs[0], "card-L", ZCL_CONTRIB_AREA_WIN32_PORTABILITY,
            ZCL_CONTRIB_DIFF_L, "tools/large.c", NULL);
    p.allowed_difficulties = ZCL_CONTRIB_DIFF_BIT_S;
    CK("diff drop", zcl_contrib_router_pick(&p, H64A, jobs, 1, NULL, 0, k_now, &c) == 0 &&
                    c.best_index == -1 && c.drops.difficulty == 1);
    p.allowed_difficulties = ZCL_CONTRIB_DIFF_BITS_ALL;
    job_set(&jobs[0], "card-gh", ZCL_CONTRIB_AREA_WIN32_PORTABILITY,
            ZCL_CONTRIB_DIFF_S, ".github/workflows/ci.yml", NULL);
    job_set(&jobs[1], "card-cl", ZCL_CONTRIB_AREA_CRYPTO_TESTS,
            ZCL_CONTRIB_DIFF_S, ".claude/skills/x.md", NULL);
    CK("dot drop", zcl_contrib_router_pick(&p, H64A, jobs, 2, NULL, 0, k_now, &c) == 0 &&
                   c.drops.forbidden_path == 2);
    job_set(&jobs[0], "card-rs", ZCL_CONTRIB_AREA_CRYPTO_TESTS,
            ZCL_CONTRIB_DIFF_S, "tools/rs.c", H64B);
    CK("foreign", zcl_contrib_router_pick(&p, H64A, jobs, 1, NULL, 0, k_now, &c) == 0 &&
                  c.drops.reserved_other == 1);
    CK("own reserve", zcl_contrib_router_pick(&p, H64B, jobs, 1, NULL, 0, k_now, &c) == 1 &&
                      c.best_index == 0);
    ev_set(&ev, k_now - k_window, "win32-portability");
    job_set(&jobs[0], "card-edge", ZCL_CONTRIB_AREA_WIN32_PORTABILITY,
            ZCL_CONTRIB_DIFF_S, "tools/edge.c", NULL);
    CK("window edge", zcl_contrib_router_pick(&p, H64A, jobs, 1, &ev, 1, k_now, &c) == 1 &&
                      c.actual_bps == 10000);
    ev_set(&ev, k_now - k_window - 1, "win32-portability");
    CK("window out", zcl_contrib_router_pick(&p, H64A, jobs, 1, &ev, 1, k_now, &c) == 1 &&
                     c.actual_bps == 0);
    CK("no jobs", zcl_contrib_router_pick(&p, H64A, NULL, 0, NULL, 0, k_now, &c) == 0 &&
                  c.best_index == -1 && ascii_text(c.selection_reason));
}

int contrib_area_router_cases(void)
{
    g_fail = 0;
    test_legacy();
    test_round_trip();
    test_rejects();
    test_spec();
    test_drr();
    test_herd();
    test_filters();
    return g_fail;
}
