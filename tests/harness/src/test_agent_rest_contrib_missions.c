/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Live mission progress for Agent REST contribution routes. */
#include "test/test_core.h"
#include "test/contrib_stats_fix.h"

#include "config/boot_agent_rest.h"
#include "command/native_contrib_schema.h"
#include "json/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

static const char cm_url[] = "/api/v1/contrib/missions";
static const char cm_base[] = "0123456789abcdef0123456789abcdef01234567";

struct cm_hit {
    int status;
    char *body;
    size_t len;
    char etag[48];
    const char *extra;
};

struct cm_saved {
    char jobs[4096];
    char verdicts[4096];
};

static const struct cm_expect {
    const char *id;
    const char *title;
    const char *primary;
    const char *join;
    int open_n;
    int landed;
    int bps;
} cm_zero[] = {
    {"windows-exe", "Windows executable", "win32-portability",
     "z23 contrib init --mission=windows-exe", 0, 0, 0},
    {"fresh-sync-2x", "Fresh sync twice as fast", "codecs-parsers",
     "z23 contrib init --mission=fresh-sync-2x", 0, 0, 0},
    {"fortress-node", "Fortress node", "review-audit",
     "z23 contrib init --mission=fortress-node", 0, 0, 0},
    {"volunteer-ux", "Volunteer experience", "cli-ux",
     "z23 contrib init --mission=volunteer-ux", 0, 0, 0},
    {"zero-warnings", "Zero warnings", "commons-packages",
     "z23 contrib init --mission=zero-warnings", 0, 0, 0},
    {"cpu-verifier", "CPU verifier", "",
     "z23 contrib init --mission=cpu-verifier", 0, 0, 0},
    {"independent-reviewer", "Independent reviewer", "",
     "z23 contrib init --mission=independent-reviewer", 0, 0, 0},
};

static const struct cm_expect cm_live[] = {
    {"windows-exe", "Windows executable", "win32-portability",
     "z23 contrib init --mission=windows-exe", 2, 2, 5000},
    {"fresh-sync-2x", "Fresh sync twice as fast", "codecs-parsers",
     "z23 contrib init --mission=fresh-sync-2x", 2, 2, 5000},
    {"fortress-node", "Fortress node", "review-audit",
     "z23 contrib init --mission=fortress-node", 1, 1, 5000},
    {"volunteer-ux", "Volunteer experience", "cli-ux",
     "z23 contrib init --mission=volunteer-ux", 3, 2, 4000},
    {"zero-warnings", "Zero warnings", "commons-packages",
     "z23 contrib init --mission=zero-warnings", 1, 2, 6666},
    {"cpu-verifier", "CPU verifier", "",
     "z23 contrib init --mission=cpu-verifier", 3, 2, 4000},
    {"independent-reviewer", "Independent reviewer", "",
     "z23 contrib init --mission=independent-reviewer", 9, 9, 5000},
};

static void cm_hit_free(struct cm_hit *hit)
{
    free(hit->body);
    hit->body = NULL;
}

static int cm_env_one(char *saved, size_t cap, const char *key)
{
    const char *old = getenv(key);
    saved[0] = '\0';
    if (old && old[0] && snprintf(saved, cap, "%s", old) < 0) return -1;
#if defined(_WIN32)
    return _putenv_s(key, "");
#else
    return unsetenv(key);
#endif
}

static int cm_env_put(const char *key, const char *value)
{
#if defined(_WIN32)
    return _putenv_s(key, value ? value : "");
#else
    if (!value || !value[0]) return unsetenv(key);
    return setenv(key, value, 1);
#endif
}

static int cm_env_push(struct cm_saved *saved)
{
    if (cm_env_one(saved->jobs, sizeof saved->jobs, "Z23_CONTRIB_JOBS_FILE") != 0)
        return -1;
    return cm_env_one(saved->verdicts, sizeof saved->verdicts,
                      "Z23_CONTRIB_VERDICTS_FILE");
}

static int cm_env_pop(const struct cm_saved *saved)
{
    if (cm_env_put("Z23_CONTRIB_JOBS_FILE", saved->jobs) != 0) return -1;
    return cm_env_put("Z23_CONTRIB_VERDICTS_FILE", saved->verdicts);
}

static bool cm_call(const char *method, const char *query, const char *match,
                    const char *datadir, struct cm_hit *hit)
{
    struct rpc_http_rest_request req = {
        .method = method,
        .path = cm_url,
        .query = query ? query : "",
        .datadir = datadir,
        .principal = RPC_REST_PRINCIPAL_PUBLIC,
        .caps = RPC_REST_CAP_PUBLIC_READ,
        .if_none_match = match,
    };
    struct rpc_http_rest_response resp = {0};
    bool handled = boot_agent_rest_handle(&req, &resp, NULL);
    memset(hit, 0, sizeof *hit);
    hit->status = handled ? resp.status_code : 0;
    hit->extra = resp.extra_headers;
    if (resp.etag[0]) memcpy(hit->etag, resp.etag, strlen(resp.etag) + 1);
    if (resp.body) {
        hit->body = resp.body;
        hit->len = resp.body_len;
    }
    return handled;
}

static bool cm_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n;
    bool ok;
    if (!fp) return false;
    n = strlen(text);
    ok = fwrite(text, 1, n, fp) == n;
    if (fclose(fp) != 0) return false;
    return ok;
}

static bool cm_job_line(char *dst, size_t cap, const char *id,
                        enum zcl_contrib_area area, int est_tokens, int64_t expires)
{
    struct zcl_contrib_job job;
    struct json_value doc;
    size_t n;
    bool ok;
    memset(&job, 0, sizeof job);
    memcpy(job.card_id, id, strlen(id) + 1);
    job.area = area;
    job.difficulty = ZCL_CONTRIB_DIFF_S;
    memcpy(job.base_commit, cm_base, sizeof job.base_commit);
    memcpy(job.owned_paths[0], "tests/job.c", 12);
    job.owned_path_count = 1;
    memcpy(job.test_group, "contrib_missions", 17);
    job.offload_ok = true;
    job.lease_ttl_s = 600;
    job.max_attempts = 2;
    job.est_tokens = est_tokens;
    memcpy(job.summary, "Mission card.", 14);
    job.expires_at = expires;
    json_init(&doc);
    ok = zcl_contrib_job_to_json(&job, &doc);
    n = ok ? json_write(&doc, dst, cap) : 0;
    json_free(&doc);
    if (!ok || n == 0 || n + 2 >= cap) return false;
    dst[n] = '\n';
    dst[n + 1] = '\0';
    return true;
}

static bool cm_add_job(char *dst, size_t cap, const char *id,
                       enum zcl_contrib_area area, int est_tokens, int64_t expires)
{
    char line[1024];
    if (!cm_job_line(line, sizeof line, id, area, est_tokens, expires))
        return false;
    return t_add(dst, cap, line);
}

static bool cm_add_verdict(char *dst, size_t cap, const char *area, unsigned sha,
                           long long repros)
{
    struct t_ev ev = t_ev('a', "ada", area, sha, 1700000000LL, 1, 40);
    ev.repros = repros;
    return t_json(dst, cap, &ev);
}

/* Three live Tier-0 cards (cod-a, rst-a, pkg-a: est_tokens 0) among six
 * live AI cards (est_tokens 1..100), plus one expired card of each kind
 * (win-x AI, cpu-x Tier-0). Two of the nine landed events reproduced on
 * pure CPU (commons_repros > 0). */
static bool cm_jobs_text(char *dst, size_t cap)
{
    dst[0] = '\0';
    return cm_add_job(dst, cap, "win-a", ZCL_CONTRIB_AREA_WIN32_PORTABILITY, 100, 2000000000LL) &&
           cm_add_job(dst, cap, "win-b", ZCL_CONTRIB_AREA_WIN32_PORTABILITY, 100, 2000000000LL) &&
           cm_add_job(dst, cap, "win-x", ZCL_CONTRIB_AREA_WIN32_PORTABILITY, 100, 1) &&
           cm_add_job(dst, cap, "cod-a", ZCL_CONTRIB_AREA_CODECS_PARSERS, 0, 2000000000LL) &&
           cm_add_job(dst, cap, "cry-a", ZCL_CONTRIB_AREA_CRYPTO_TESTS, 1, 2000000000LL) &&
           cm_add_job(dst, cap, "cli-a", ZCL_CONTRIB_AREA_CLI_UX, 100, 2000000000LL) &&
           cm_add_job(dst, cap, "rst-a", ZCL_CONTRIB_AREA_REST_API, 0, 2000000000LL) &&
           cm_add_job(dst, cap, "doc-a", ZCL_CONTRIB_AREA_DOCS_CLAIMS, 100, 2000000000LL) &&
           cm_add_job(dst, cap, "pkg-a", ZCL_CONTRIB_AREA_COMMONS_PACKAGES, 0, 2000000000LL) &&
           cm_add_job(dst, cap, "rev-a", ZCL_CONTRIB_AREA_REVIEW_AUDIT, 100, 2000000000LL) &&
           cm_add_job(dst, cap, "cpu-x", ZCL_CONTRIB_AREA_CODECS_PARSERS, 0, 1);
}

static bool cm_verdicts_text(char *dst, size_t cap)
{
    dst[0] = '\0';
    return cm_add_verdict(dst, cap, "win32-portability", 1, 0) &&
           cm_add_verdict(dst, cap, "win32-portability", 2, 0) &&
           cm_add_verdict(dst, cap, "codecs-parsers", 3, 2) &&
           cm_add_verdict(dst, cap, "crypto-tests", 4, 0) &&
           cm_add_verdict(dst, cap, "cli-ux", 5, 0) &&
           cm_add_verdict(dst, cap, "docs-claims", 6, 0) &&
           cm_add_verdict(dst, cap, "commons-packages", 7, 1) &&
           cm_add_verdict(dst, cap, "commons-packages", 8, 0) &&
           cm_add_verdict(dst, cap, "review-audit", 9, 0);
}

static bool cm_etag_ok(const char *etag)
{
    int i;
    if (!etag || strlen(etag) != 18 || etag[0] != '"' || etag[17] != '"')
        return false;
    for (i = 1; i < 17; i++) {
        char c = etag[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static const struct json_value *cm_find(const struct json_value *doc, const char *id)
{
    const struct json_value *arr = json_get(doc, "missions");
    size_t i;
    size_t n;
    if (!arr) return NULL;
    n = json_size(arr);
    for (i = 0; i < n; i++) {
        const struct json_value *one = json_at(arr, i);
        const char *got = json_get_str(json_get(one, "mission_id"));
        if (got && strcmp(got, id) == 0) return one;
    }
    return NULL;
}

static bool cm_str_eq(const char *got, const char *want)
{
    if (!got || !want) return false;
    return strcmp(got, want) == 0;
}

static bool cm_counts(const struct json_value *one, const struct cm_expect *want)
{
    if (json_get_int(json_get(one, "open_cards")) != want->open_n) return false;
    if (json_get_int(json_get(one, "landed_slices")) != want->landed) return false;
    return json_get_int(json_get(one, "progress_bps")) == want->bps;
}

static bool cm_one(const struct json_value *doc, const struct cm_expect *want, size_t index)
{
    const struct json_value *one = json_at(json_get(doc, "missions"), index);
    char expect[80];
    int n;
    if (!one || cm_find(doc, want->id) != one) return false;
    n = snprintf(expect, sizeof expect, "/api/v1/contrib/badge.svg?mission=%s", want->id);
    if (n < 0 || (size_t)n >= sizeof expect) return false;
    if (!cm_str_eq(json_get_str(json_get(one, "mission_id")), want->id)) return false;
    if (!cm_str_eq(json_get_str(json_get(one, "title")), want->title)) return false;
    if (!cm_str_eq(json_get_str(json_get(one, "primary_area")), want->primary))
        return false;
    if (!cm_counts(one, want)) return false;
    if (!cm_str_eq(json_get_str(json_get(one, "badge_url")), expect)) return false;
    return cm_str_eq(json_get_str(json_get(one, "join_cmd")), want->join);
}

static bool cm_doc_head(const struct json_value *doc, int total_open,
                        int tier0_open, int total_landed, size_t nrows)
{
    return json_get_bool(json_get(doc, "ok")) &&
           cm_str_eq(json_get_str(json_get(doc, "schema")),
                     "zcl.contrib_missions_http.v1") &&
           json_get_int(json_get(doc, "total_open")) == total_open &&
           json_get_int(json_get(doc, "tier0_open")) == tier0_open &&
           json_get_int(json_get(doc, "total_landed")) == total_landed &&
           json_size(json_get(doc, "missions")) == nrows;
}

static bool cm_doc(const struct cm_hit *hit, struct json_value *doc,
                   const struct cm_expect *rows, size_t nrows,
                   int total_open, int tier0_open, int total_landed)
{
    size_t i;
    if (hit->status != 200 || !hit->body || hit->len == 0) return false;
    if (!cm_etag_ok(hit->etag)) return false;
    if (!hit->extra || !strstr(hit->extra, "Cache-Control: public, max-age=120"))
        return false;
    json_init(doc);
    if (!json_read(doc, hit->body, hit->len)) return false;
    if (!cm_doc_head(doc, total_open, tier0_open, total_landed, nrows))
        return false;
    for (i = 0; i < nrows; i++)
        if (!cm_one(doc, &rows[i], i)) return false;
    return true;
}

static int cm_absent(const char *dir)
{
    int failures = 0;
    struct cm_hit hit;
    struct json_value doc;
    memset(&hit, 0, sizeof hit);
    json_init(&doc);
    TEST_CASE("absent jobs and verdicts return seven zero missions") {
        ASSERT(cm_call("GET", "", NULL, dir, &hit));
        ASSERT(cm_doc(&hit, &doc, cm_zero, 7, 0, 0, 0));
    } TEST_END
    json_free(&doc);
    cm_hit_free(&hit);
    return failures;
}

static int cm_place(const char *jobs_path, const char *verdicts_path)
{
    char jobs[8192];
    char verdicts[8192];
    if (!cm_jobs_text(jobs, sizeof jobs) || !cm_verdicts_text(verdicts, sizeof verdicts))
        return -1;
    if (!cm_write(jobs_path, jobs) || !cm_write(verdicts_path, verdicts)) return -1;
    if (cm_env_put("Z23_CONTRIB_JOBS_FILE", jobs_path) != 0) return -1;
    return cm_env_put("Z23_CONTRIB_VERDICTS_FILE", verdicts_path);
}

static int cm_populated(const char *dir, const char *jobs_path, const char *verdicts_path)
{
    int failures = 0;
    struct cm_hit hit;
    struct json_value doc;
    memset(&hit, 0, sizeof hit);
    json_init(&doc);
    TEST_CASE("populated jobs and verdicts report exact mission progress") {
        ASSERT_EQ(cm_place(jobs_path, verdicts_path), 0);
        ASSERT(cm_call("GET", NULL, NULL, dir, &hit));
        ASSERT(cm_doc(&hit, &doc, cm_live, 7, 9, 3, 9));
    } TEST_END
    json_free(&doc);
    cm_hit_free(&hit);
    return failures;
}

/* cpu-verifier tracks only Tier-0 cards: live jobs with est_tokens == 0.
 * Expired cards (win-x AI, cpu-x Tier-0) leave both totals, and the
 * independent reviewer still spans every live job. */
static int cm_tier0(const char *dir, const char *jobs_path,
                    const char *verdicts_path)
{
    int failures = 0;
    struct cm_hit hit;
    struct json_value doc;
    const struct json_value *cpu;
    const struct json_value *rev;
    int tier0_open;
    int total_open;
    memset(&hit, 0, sizeof hit);
    json_init(&doc);
    TEST_CASE("cpu-verifier counts only Tier-0 zero-token live jobs") {
        ASSERT_EQ(cm_place(jobs_path, verdicts_path), 0);
        ASSERT(cm_call("GET", NULL, NULL, dir, &hit));
        ASSERT(hit.status == 200 && hit.body && hit.len > 0);
        ASSERT(json_read(&doc, hit.body, hit.len));
        total_open = json_get_int(json_get(&doc, "total_open"));
        tier0_open = json_get_int(json_get(&doc, "tier0_open"));
        ASSERT_EQ(total_open, 9);
        ASSERT_EQ(tier0_open, 3);
        cpu = cm_find(&doc, "cpu-verifier");
        rev = cm_find(&doc, "independent-reviewer");
        ASSERT(cpu && rev);
        ASSERT_EQ(json_get_int(json_get(cpu, "open_cards")), tier0_open);
        ASSERT_EQ(json_get_int(json_get(rev, "open_cards")), total_open);
        ASSERT_EQ(json_get_int(json_get(cpu, "landed_slices")), 2);
        ASSERT_EQ(json_get_int(json_get(rev, "landed_slices")), 9);
    } TEST_END
    json_free(&doc);
    cm_hit_free(&hit);
    return failures;
}

static int cm_etag(const char *dir, const char *jobs_path, const char *verdicts_path)
{
    int failures = 0;
    struct cm_hit first, second, third;
    char etag[48];
    char extra_job[1024];
    char jobs[8192];
    memset(&first, 0, sizeof first);
    memset(&second, 0, sizeof second);
    memset(&third, 0, sizeof third);
    etag[0] = '\0';
    TEST_CASE("matching If-None-Match is 304 and a changed ledger rotates the ETag") {
        ASSERT_EQ(cm_place(jobs_path, verdicts_path), 0);
        ASSERT(cm_call("GET", "", NULL, dir, &first));
        ASSERT(cm_etag_ok(first.etag));
        ASSERT(cm_call("GET", "", first.etag, dir, &second));
        ASSERT_EQ(second.status, 304);
        ASSERT_EQ(second.len, 0);
        ASSERT(strcmp(second.etag, first.etag) == 0);
        ASSERT(second.extra && strstr(second.extra, "max-age=120"));
        memcpy(etag, first.etag, strlen(first.etag) + 1);
        ASSERT(cm_jobs_text(jobs, sizeof jobs));
        ASSERT(cm_job_line(extra_job, sizeof extra_job, "win-c",
                           ZCL_CONTRIB_AREA_WIN32_PORTABILITY, 100,
                           2000000000LL));
        ASSERT(t_add(jobs, sizeof jobs, extra_job));
        ASSERT(cm_write(jobs_path, jobs));
        {
            char verdicts[8192];
            ASSERT(cm_verdicts_text(verdicts, sizeof verdicts));
            ASSERT(cm_add_verdict(verdicts, sizeof verdicts, "win32-portability", 11, 0));
            ASSERT(cm_write(verdicts_path, verdicts));
        }
        ASSERT(cm_call("GET", "", etag, dir, &third));
        ASSERT_EQ(third.status, 200);
        ASSERT(strcmp(third.etag, etag) != 0);
        ASSERT(cm_etag_ok(third.etag));
        cm_hit_free(&third);
        ASSERT(cm_call("GET", "", third.etag, dir, &third));
        ASSERT_EQ(third.status, 304);
        ASSERT_EQ(third.len, 0);
    } TEST_END
    cm_hit_free(&first);
    cm_hit_free(&second);
    cm_hit_free(&third);
    return failures;
}

static int cm_reject(const char *dir)
{
    int failures = 0;
    struct cm_hit hit;
    memset(&hit, 0, sizeof hit);
    TEST_CASE("a query string is 400 and POST is 405") {
        ASSERT(cm_call("GET", "foo=bar", NULL, dir, &hit));
        ASSERT_EQ(hit.status, 400);
        ASSERT(hit.body && strstr(hit.body, "INVALID_QUERY"));
        cm_hit_free(&hit);
        ASSERT(cm_call("POST", "", NULL, dir, &hit));
        ASSERT_EQ(hit.status, 405);
        ASSERT(hit.body && strstr(hit.body, "METHOD_NOT_ALLOWED"));
    } TEST_END
    cm_hit_free(&hit);
    return failures;
}

int test_agent_rest_contrib_missions(void)
{
    int failures;
    struct cm_saved saved;
    char absent_dir[512];
    char live_dir[512];
    char etag_dir[512];
    char jobs_path[640];
    char verdicts_path[640];
    char etag_jobs[640];
    char etag_verdicts[640];
    if (cm_env_push(&saved) != 0) return 1;
    failures = 0;
    if (!test_mkdtemp(absent_dir, sizeof absent_dir, "contrib_missions_absent") ||
        !test_mkdtemp(live_dir, sizeof live_dir, "contrib_missions_live") ||
        !test_mkdtemp(etag_dir, sizeof etag_dir, "contrib_missions_etag"))
        failures += 1;
    else if (snprintf(jobs_path, sizeof jobs_path, "%s/jobs.jsonl", live_dir) < 0 ||
             snprintf(verdicts_path, sizeof verdicts_path, "%s/verdicts.jsonl",
                      live_dir) < 0 ||
             snprintf(etag_jobs, sizeof etag_jobs, "%s/jobs.jsonl", etag_dir) < 0 ||
             snprintf(etag_verdicts, sizeof etag_verdicts, "%s/verdicts.jsonl",
                      etag_dir) < 0)
        failures += 1;
    else {
        failures += cm_absent(absent_dir);
        failures += cm_populated(live_dir, jobs_path, verdicts_path);
        failures += cm_tier0(live_dir, jobs_path, verdicts_path);
        failures += cm_etag(etag_dir, etag_jobs, etag_verdicts);
        failures += cm_reject(absent_dir);
    }
    if (cm_env_pop(&saved) != 0) failures += 1;
    return failures;
}
