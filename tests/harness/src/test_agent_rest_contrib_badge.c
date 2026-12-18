/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Pure-ASCII SVG badge for Agent REST contribution stats. */
#include "test/test_core.h"
#include "test/contrib_stats_fix.h"

#include "config/boot_agent_rest.h"
#include "platform/directory_compat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

static const char cb_url[] = "/api/v1/contrib/badge.svg";

struct cb_hit {
    int status;
    char *body;
    size_t len;
    char etag[48];
    const char *type;
    const char *extra;
};

static void cb_hit_free(struct cb_hit *hit)
{
    free(hit->body);
    hit->body = NULL;
}

static bool cb_call(const char *method, const char *query, const char *match,
                    const char *datadir, struct cb_hit *hit)
{
    struct rpc_http_rest_request req = {
        .method = method,
        .path = cb_url,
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
    hit->type = resp.content_type;
    hit->extra = resp.extra_headers;
    if (resp.etag[0]) memcpy(hit->etag, resp.etag, strlen(resp.etag) + 1);
    if (resp.body) {
        hit->body = resp.body;
        hit->len = resp.body_len;
    }
    return handled;
}

static bool cb_write(const char *path, const char *text)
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

static bool cb_place(char *dir, size_t cap, char *file, size_t fcap)
{
    char parent[576];
    int n;
    if (!test_mkdtemp(dir, cap, "contrib_badge")) return false;
    n = snprintf(parent, sizeof parent, "%s/contrib", dir);
    if (n < 0 || (size_t)n >= sizeof parent) return false;
    if (!platform_directory_ensure(parent, 0700)) return false;
    n = snprintf(file, fcap, "%s/verdicts.jsonl", parent);
    return n > 0 && (size_t)n < fcap;
}

static void cb_fill(char *dst, char c)
{
    memset(dst, c, 64);
    dst[64] = '\0';
}

static bool cb_verdict(char *dst, size_t cap, char keyc, unsigned sha, long long assertions)
{
    struct t_ev ev = t_ev(keyc, "ada", "cli-ux", sha, 1700000000LL, 1, 40);
    ev.assertions = assertions;
    dst[0] = '\0';
    return t_json(dst, cap, &ev);
}

static int cb_env_push(char *saved, size_t cap)
{
    const char *old = getenv("Z23_CONTRIB_VERDICTS_FILE");
    saved[0] = '\0';
    if (old && old[0] && snprintf(saved, cap, "%s", old) < 0) return -1;
#if defined(_WIN32)
    return _putenv_s("Z23_CONTRIB_VERDICTS_FILE", "");
#else
    return unsetenv("Z23_CONTRIB_VERDICTS_FILE");
#endif
}

static int cb_env_pop(const char *saved)
{
#if defined(_WIN32)
    return _putenv_s("Z23_CONTRIB_VERDICTS_FILE", saved ? saved : "");
#else
    if (!saved || !saved[0]) return unsetenv("Z23_CONTRIB_VERDICTS_FILE");
    return setenv("Z23_CONTRIB_VERDICTS_FILE", saved, 1);
#endif
}

static bool cb_head_ok(const struct cb_hit *hit)
{
    if (hit->status != 200 || hit->len == 0 || !hit->body) return false;
    if (!hit->type || strcmp(hit->type, "image/svg+xml; charset=utf-8") != 0) return false;
    if (!hit->extra || !strstr(hit->extra, "nosniff")) return false;
    if (!strstr(hit->extra, "default-src 'none'")) return false;
    return strstr(hit->extra, "max-age=300") != NULL;
}

static bool cb_tag_ok(const struct cb_hit *hit)
{
    if (hit->etag[0] != '"' || strlen(hit->etag) != 18) return false;
    return hit->etag[17] == '"';
}

static bool cb_svg_ok(const struct cb_hit *hit, const char *needle)
{
    if (!cb_head_ok(hit) || !cb_tag_ok(hit)) return false;
    if (!strstr(hit->body, "<svg ") || !strstr(hit->body, "xmlns=\"http://www.w3.org/2000/svg\""))
        return false;
    if (!strstr(hit->body, "</svg>")) return false;
    if (!needle) return true;
    return strstr(hit->body, needle) != NULL;
}

static int cb_known(const char *dir, const char *file)
{
    int failures = 0;
    struct cb_hit hit;
    char text[2048];
    char key[65];
    char query[80];
    char etag[48];
    memset(&hit, 0, sizeof hit);
    TEST_CASE("known key renders landed count, nosniff, CSP and ETag") {
        ASSERT(cb_verdict(text, sizeof text, 'a', 1, 7));
        ASSERT(cb_write(file, text));
        cb_fill(key, 'a');
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        ASSERT(cb_call("GET", query, NULL, dir, &hit));
        ASSERT(cb_svg_ok(&hit, "1 landed &#183; 7 assertions"));
        ASSERT(strstr(hit.body, "Z23 Verified"));
        ASSERT(!strstr(hit.body, key));
        memcpy(etag, hit.etag, sizeof etag);
        cb_hit_free(&hit);
        ASSERT(cb_call("GET", query, etag, dir, &hit));
        ASSERT_EQ(hit.status, 304);
        ASSERT_EQ(hit.len, 0);
        ASSERT(hit.body && hit.body[0] == '\0');
        ASSERT_STR_EQ(hit.etag, etag);
        cb_hit_free(&hit);
        ASSERT(cb_verdict(text, sizeof text, 'a', 1, 7));
        {
            struct t_ev extra = t_ev('a', "ada", "cli-ux", 2, 1700001000LL, 1, 12);
            extra.assertions = 3;
            ASSERT(t_json(text, sizeof text, &extra));
        }
        ASSERT(cb_write(file, text));
        ASSERT(cb_call("GET", query, etag, dir, &hit));
        ASSERT(cb_svg_ok(&hit, "2 landed &#183; 10 assertions"));
        ASSERT(strcmp(hit.etag, etag) != 0);
    } TEST_END
    cb_hit_free(&hit);
    return failures;
}

static int cb_neutral(const char *dir)
{
    int failures = 0;
    struct cb_hit hit;
    char key[65];
    char query[80];
    memset(&hit, 0, sizeof hit);
    TEST_CASE("unknown key renders the neutral ready badge") {
        cb_fill(key, 'e');
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        ASSERT(cb_call("GET", query, NULL, dir, &hit));
        ASSERT(cb_svg_ok(&hit, "ready to contribute"));
        ASSERT(strstr(hit.body, "Z23 Verified"));
        ASSERT(!strstr(hit.body, key));
    } TEST_END
    cb_hit_free(&hit);
    return failures;
}

static int cb_mission(const char *dir)
{
    int failures = 0;
    struct cb_hit hit;
    memset(&hit, 0, sizeof hit);
    TEST_CASE("catalog mission slug renders a static mission badge") {
        ASSERT(cb_call("GET", "mission=windows-exe", NULL, dir, &hit));
        ASSERT(cb_svg_ok(&hit, "Z23 Mission: windows-exe"));
        ASSERT(strstr(hit.body, "2 landed slices"));
    } TEST_END
    cb_hit_free(&hit);
    return failures;
}

static int cb_mission_idle(void)
{
    int failures = 0;
    struct cb_hit hit;
    char empty_dir[512];
    memset(&hit, 0, sizeof hit);
    TEST_CASE("a mission with no landed slices says active") {
        ASSERT(test_mkdtemp(empty_dir, sizeof empty_dir, "contrib_badge_empty"));
        ASSERT(cb_call("GET", "mission=fortress-node", NULL, empty_dir, &hit));
        ASSERT(cb_svg_ok(&hit, "Z23 Mission: fortress-node"));
        ASSERT(strstr(hit.body, "active"));
    } TEST_END
    cb_hit_free(&hit);
    return failures;
}

static bool cb_reflected(const char *body, const char *needle)
{
    return body && needle && strstr(body, needle) != NULL;
}

static int cb_reject_one(const char *method, const char *query, int want, const char *dir)
{
    struct cb_hit hit;
    int bad = 0;
    memset(&hit, 0, sizeof hit);
    if (!cb_call(method, query, NULL, dir, &hit)) bad = 1;
    if (hit.status != want) bad = 1;
    if (cb_reflected(hit.body, "<script")) bad = 1;
    if (cb_reflected(hit.body, "windows-exe")) bad = 1;
    if (cb_reflected(hit.body, "not-a-mission")) bad = 1;
    if (cb_reflected(hit.body, "%00")) bad = 1;
    if (cb_reflected(hit.body, "ZZZ")) bad = 1;
    if (cb_reflected(hit.body, "aaaaaaaa")) bad = 1;
    cb_hit_free(&hit);
    return bad;
}

static int cb_reject(const char *dir)
{
    int failures = 0;
    char key[65];
    char both[160];
    char extra[160];
    char upper[80];
    char longer[80];
    cb_fill(key, 'a');
    memcpy(upper, "key=", 4);
    memset(upper + 4, 'A', 64);
    upper[68] = '\0';
    memcpy(longer, "key=", 4);
    memset(longer + 4, 'a', 65);
    longer[69] = '\0';
    TEST_CASE("malformed, duplicate and non-GET badge queries fail closed") {
        ASSERT(snprintf(both, sizeof both, "key=%s&mission=windows-exe", key) > 0);
        ASSERT(snprintf(extra, sizeof extra, "key=%s&extra=1", key) > 0);
        ASSERT_EQ(cb_reject_one("GET", "", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", "key=short", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", upper, 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", longer, 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", "mission=not-a-mission", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", "mission=windows-exe&mission=windows-exe", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", both, 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", extra, 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", "key=<script>alert(1)</script>", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", "mission=windows-exe\"ZZZ", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", "mission=windows-exe'ZZZ", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", "mission=windows-exe&ZZZ", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", "mission=%00ZZZ", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", "mission=windows-exe\r\nX-ZZZ: 1", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("GET", "mission=windows-exe\xff", 400, dir), 0);
        ASSERT_EQ(cb_reject_one("POST", "mission=windows-exe", 405, dir), 0);
    } TEST_END
    return failures;
}

int test_agent_rest_contrib_badge(void)
{
    int failures;
    char dir[512];
    char file[640];
    char saved[4096];
    if (cb_env_push(saved, sizeof saved) != 0) return 1;
    failures = 0;
    if (!cb_place(dir, sizeof dir, file, sizeof file)) failures += 1;
    else {
        failures += cb_known(dir, file);
        failures += cb_neutral(dir);
        failures += cb_mission(dir);
        failures += cb_mission_idle();
        failures += cb_reject(dir);
    }
    if (cb_env_pop(saved) != 0) failures += 1;
    return failures;
}
