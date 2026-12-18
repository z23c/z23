/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * code.guide lessons: the wiki entries that concern the paths, not the words
 * in their top-level directory. Ranking (exact applies_to, directory prefix,
 * file stem), trust (a public page from a key with no role is dropped),
 * staleness and the 1500-byte section cap are proven on the collector with
 * fixtures; the path match runs the real guide over a real board store. */
#include "test/test_core.h"
#include "base/hex.h"
#include "config/boot_fleet_board.h"
#include "config/boot_internal.h"
#include "config/runtime.h"
#include "controllers/rpc_client.h"
#include "command/native_command.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "models/fleet_board_post.h"
#include "rpc/server.h"
#include "services/experience_compilation_service.h"
#include "session/fleet_board_proto.h"
#include "util/fleet_role_check.h"
#include "util/spawn.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_dht_identity.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

bool zcl_code_brief_test_collect_lessons(const struct json_value *entries,
                                          const char *prior_error, int64_t now,
                                          struct json_value *data);
bool zcl_code_brief_test_collect_lessons_in_root(
    const char *root, const char *revision, const struct json_value *entries,
    const char *prior_error, int64_t now, struct json_value *data);
const char *zcl_code_brief_test_freshness(const char *root, const char *revision,
                                          const char *path, int64_t deadline);

#define CGL_NOW 1795392000 /* 2026-11-23T00:00:00Z */

static bool cgl_collect(const char *entries_json, int64_t now, struct json_value *data)
{
    struct json_value entries;
    json_init(&entries);
    bool ok = json_read(&entries, entries_json, strlen(entries_json));
    json_init(data);
    json_set_object(data);
    ok = ok && zcl_code_brief_test_collect_lessons(&entries, NULL, now, data);
    json_free(&entries);
    return ok;
}

static const char *cgl_slug(const struct json_value *data, size_t i)
{
    return json_get_str(json_get(json_at(json_get(data, "lessons"), i), "slug"));
}

static int cgl_unavailable_history_cases(void)
{
    int failures = 0;
    struct json_value data;
    TEST("code.guide path history unknown does not mark a topic stale") {
        ASSERT(cgl_collect("["
            "{\"slug\":\"a-path\",\"summary\":\"P\",\"author_role\":true,\"updated\":\"2026-11-22T00:00:00Z\",\"applies_to\":[\"engine/missing.c\"]},"
            "{\"slug\":\"b-topic\",\"summary\":\"T\",\"author_role\":true,\"updated\":\"2026-11-22T00:00:00Z\",\"applies_to\":[\"landing\"]},"
            "{\"slug\":\"c-stem\",\"summary\":\"S\",\"author_role\":true,\"updated\":\"2026-11-22T00:00:00Z\",\"applies_to\":[\"boot_fleet_board\"]}]",
            CGL_NOW, &data));
        const struct json_value *lessons = json_get(&data, "lessons");
        ASSERT_EQ(json_size(lessons), 3u);
        const struct json_value *path = json_at(lessons, 0);
        ASSERT_STR_EQ(json_get_str(json_get(path, "slug")), "a-path");
        ASSERT(json_get_bool(json_get(path, "stale")));
        ASSERT_STR_EQ(json_get_str(json_get(path, "stale_reason")), "applies_to_unchecked");
        ASSERT(!json_get_bool(json_get(json_at(lessons, 1), "stale")));
        ASSERT(!json_get_bool(json_get(json_at(lessons, 2), "stale")));
        json_free(&data);
        const char *rev = "0000000000000000000000000000000000000000";
        ASSERT_STR_EQ(zcl_code_brief_test_freshness("/nonexistent/z23-fixture", rev,
                                                   "engine/missing.c", 0),
                      "applies_to_unchecked");
        ASSERT_STR_EQ(zcl_code_brief_test_freshness("/nonexistent/z23-fixture", rev,
                                                   "engine/missing.c", 1),
                      "applies_to_unchecked");
        ASSERT(zcl_code_brief_test_freshness("/nonexistent/z23-fixture", rev,
                                             "landing", 1) == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int cgl_ranking_cases(void)
{
    int failures = 0;
    struct json_value data;
    TEST("code.guide lessons rank exact, then prefix, then stem; at most 3") {
        ASSERT(cgl_collect("["
            "{\"slug\":\"d-stem\",\"summary\":\"S\",\"author_role\":true,\"test_rank\":2,\"updated\":\"2026-11-22T00:00:00Z\"},"
            "{\"slug\":\"c-prefix\",\"summary\":\"P\",\"author_role\":true,\"test_rank\":1,\"updated\":\"2026-11-22T00:00:00Z\"},"
            "{\"slug\":\"b-exact-old\",\"summary\":\"E\",\"author_role\":true,\"test_rank\":0,\"updated\":\"2026-11-01T00:00:00Z\"},"
            "{\"slug\":\"a-exact-new\",\"summary\":\"E\",\"author_role\":true,\"test_rank\":0,\"updated\":\"2026-11-22T00:00:00Z\"}]",
            CGL_NOW, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 3u);
        ASSERT_STR_EQ(cgl_slug(&data, 0), "a-exact-new");
        ASSERT_STR_EQ(cgl_slug(&data, 1), "b-exact-old");
        ASSERT_STR_EQ(cgl_slug(&data, 2), "c-prefix");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(json_get(&data, "lessons"), 0), "match")), "exact");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(json_get(&data, "lessons"), 2), "match")), "prefix");
        ASSERT(json_get_bool(json_get(&data, "lessons_capped")));
        json_free(&data);
        /* A fleet page whose author holds no role is dropped like a public one. */
        ASSERT(cgl_collect("["
            "{\"slug\":\"norole\",\"summary\":\"N\",\"test_rank\":0,\"updated\":\"2026-11-22T00:00:00Z\"},"
            "{\"slug\":\"role\",\"summary\":\"R\",\"author_role\":true,\"test_rank\":0,\"updated\":\"2026-11-01T00:00:00Z\"}]",
            CGL_NOW, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 1u);
        ASSERT_STR_EQ(cgl_slug(&data, 0), "role");
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_untrusted_dropped")), 1);
        json_free(&data);
        PASS();
    } _test_next:;
    return failures;
}

static int cgl_trust_stale_cases(void)
{
    int failures = 0;
    struct json_value data;
    TEST("code.guide drops a public page from a key with no role and marks stale lessons") {
        ASSERT(cgl_collect("["
            "{\"slug\":\"public-norole\",\"summary\":\"Untrusted\",\"test_scope\":\"public\"},"
            "{\"slug\":\"public-role\",\"summary\":\"Trusted\",\"test_scope\":\"public\",\"author_role\":true,"
            "\"updated\":\"2026-11-21T00:00:00Z\"},"
            "{\"slug\":\"fleet-old\",\"author_role\":true,\"summary\":\"Old\",\"updated\":\"2026-01-01T00:00:00Z\"},"
            "{\"slug\":\"fleet-undated\",\"author_role\":true,\"summary\":\"Undated\",\"updated\":\"soon\"}]",
            CGL_NOW, &data));
        const struct json_value *l = json_get(&data, "lessons");
        ASSERT_EQ(json_size(l), 3u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_untrusted_dropped")), 1);
        for (size_t i = 0; i < json_size(l); i++)
            ASSERT(strcmp(cgl_slug(&data, i), "public-norole") != 0);
        for (size_t i = 0; i < json_size(l); i++) {
            const struct json_value *e = json_at(l, i);
            const char *slug = json_get_str(json_get(e, "slug"));
            if (!strcmp(slug, "public-role")) {
                ASSERT(!json_get_bool(json_get(e, "stale")));
                ASSERT_EQ(json_get_int(json_get(e, "age_days")), 2);
                ASSERT_STR_EQ(json_get_str(json_get(e, "scope")), "public");
            } else if (!strcmp(slug, "fleet-old")) {
                ASSERT(json_get_bool(json_get(e, "stale")));
                ASSERT_STR_EQ(json_get_str(json_get(e, "stale_reason")), "age");
                ASSERT_EQ(json_get_int(json_get(e, "age_days")), 326);
            } else {
                ASSERT(json_get_bool(json_get(e, "stale")));
                ASSERT_STR_EQ(json_get_str(json_get(e, "stale_reason")), "undated");
            }
        }
        json_free(&data);
        PASS();
    } _test_next:;
    return failures;
}

static int cgl_plain_page_cases(void)
{
    int failures = 0;
    struct json_value data;
    TEST("code.guide keeps a plain page its node vouches for and counts an unvouched one once") {
        ASSERT(cgl_collect("["
            "{\"kind\":\"page\",\"slug\":\"page-scribe\",\"title\":\"T\",\"author_role\":true,"
            "\"summary\":\"From a scribe\"},"
            "{\"kind\":\"page\",\"slug\":\"page-rogue\",\"title\":\"T\",\"author_role\":false,"
            "\"summary\":\"From a key with no wiki role\"},"
            "{\"kind\":\"page\",\"slug\":\"page-old-node\",\"title\":\"T\","
            "\"summary\":\"A node that sends no field\"}]",
            CGL_NOW, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 1u);
        ASSERT_STR_EQ(cgl_slug(&data, 0), "page-scribe");
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_untrusted_dropped")), 2);
        json_free(&data);
        PASS();
    } _test_next:;
    return failures;
}

static int cgl_drop_overflow_case(void)
{
    int failures = 0;
    char entries[16384];
    size_t len = 0;
    entries[len++] = '[';
    for (size_t i = 0; i < 66; i++) {
        size_t slug = i == 65 ? 64 : i;
        len += (size_t)snprintf(entries + len, sizeof(entries) - len,
            "%s{\"slug\":\"drop-%02zu\",\"summary\":\"X\",\"test_scope\":\"public\"}",
            i ? "," : "", slug);
    }
    entries[len++] = ']';
    entries[len] = '\0';
    struct json_value data;
    TEST("code.guide marks dropped-page counts incomplete past 64 without double counting") {
        ASSERT(cgl_collect(entries, CGL_NOW, &data));
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_untrusted_dropped")), 64);
        ASSERT(json_get_bool(json_get(&data, "lessons_untrusted_incomplete")));
        json_free(&data);
        PASS();
    } _test_next:;
    return failures;
}

static int cgl_cap_cases(void)
{
    int failures = 0;
    struct json_value data;
    TEST("code.guide lessons section never exceeds 1500 bytes and says it was cut") {
        char rules[401], entries[4096];
        /* A quote escapes to two bytes, so three 200-byte rules overflow. */
        for (size_t i = 0; i < 200; i++)
            memcpy(rules + 2 * i, "\\\"", 2);
        rules[400] = '\0';
        const char *slugs[3] = {
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"};
        size_t len = 0;
        entries[len++] = '[';
        for (size_t i = 0; i < 3; i++)
            len += (size_t)snprintf(entries + len, sizeof(entries) - len,
                "%s{\"slug\":\"%s\",\"rules\":[\"%s\"],\"author_role\":true,"
                "\"updated\":\"2026-11-2%zuT00:00:00Z\"}",
                i ? "," : "", slugs[i], rules, 2 - i);
        entries[len++] = ']';
        entries[len] = '\0';
        ASSERT(cgl_collect(entries, CGL_NOW, &data));
        size_t n = json_write(json_get(&data, "lessons"), NULL, 0);
        ASSERT(n <= 1500);
        ASSERT(json_size(json_get(&data, "lessons")) < 3u);
        ASSERT(json_get_bool(json_get(&data, "lessons_truncated")));
        json_free(&data);
        PASS();
    } _test_next:;
    return failures;
}

/* ── the real guide over a real board store ───────────────────────────── */

static struct rpc_table *cgl_table;
static bool cgl_role_ok;
static bool cgl_role_worker; /* a worker-only key: every kind but wiki */

static bool cgl_role(const uint8_t key[32], const char *leaf, const char *kind,
                     char *why, size_t why_cap, void *ctx)
{
    (void)key; (void)leaf; (void)ctx;
    bool allowed = cgl_role_ok && !(cgl_role_worker && kind && !strcmp(kind, "wiki"));
    if (!allowed && why && why_cap)
        (void)snprintf(why, why_cap, "no role in this fixture");
    return allowed;
}

static char *cgl_rpc(const char *method, const char *params)
{
    struct json_value p, result;
    char *out = NULL;
    (void)method;
    json_init(&p);
    json_init(&result);
    if (json_read(&p, params, strlen(params)) && json_at(&p, 0)) {
        struct json_value args;
        json_init(&args);
        json_set_array(&args);
        if (json_push_back(&args, json_at(&p, 0)) &&
            rpc_table_execute(cgl_table, "fleet_board", &args, &result)) {
            size_t n = json_write(&result, NULL, 0);
            out = malloc(n + 1);
            if (out && json_write(&result, out, n + 1) == 0) { free(out); out = NULL; }
        }
        json_free(&args);
    }
    json_free(&p);
    json_free(&result);
    return out;
}

static bool cgl_write(const char *slug, const char *scope, const char *applies,
                      const char *updated, const char *rule)
{
    char entry[1024];
    struct zcl_command_reply reply;
    struct json_value in;
    (void)snprintf(entry, sizeof(entry),
        "{\"schema\":\"zcl.fleet_wiki_entry.v1\",\"topic\":\"%s\","
        "\"summary\":\"%s\","
        "\"lessons\":[{\"rule\":\"%s\",\"why\":\"fixture\",\"evidence\":\"docs/agent/WIKI.md\"}],"
        "\"applies_to\":[\"%s\"],\"updated\":\"%s\"}", slug, rule, rule, applies, updated);
    json_init(&in);
    json_set_object(&in);
    bool ok = json_push_kv_str(&in, "slug", slug) && json_push_kv_str(&in, "title", "Lesson") &&
              json_push_kv_str(&in, "text", entry) && json_push_kv_str(&in, "format", "entry") &&
              json_push_kv_str(&in, "scope", scope);
    struct zcl_command_request request = {.input = &in, .budget_bytes = 8192};
    zcl_command_reply_init(&reply, "zcl.fleet_board_post_id.v1");
    if (ok)
        zcl_native_handle_fleet_wiki_write(&request, &reply);
    ok = ok && reply.status == ZCL_COMMAND_STATUS_PASSED;
    zcl_command_reply_free(&reply);
    json_free(&in);
    return ok;
}

/* The brief for one path in an isolated source root. */
static bool cgl_guide_budget(const char *root, const char *path, int budget,
                             struct zcl_command_reply *reply)
{
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    bool ok = json_push_kv_str(&in, "paths", path) &&
              (!budget || json_push_kv_int(&in, "budget", budget));
    struct zcl_command_context ctx = {.source_root = root, .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    struct zcl_command_request request = {.input = &in, .context = &ctx};
    zcl_command_reply_init(reply, "zcl.test.code_guide.v1");
    if (ok)
        zcl_native_handle_code_guide(&request, reply);
    json_free(&in);
    return ok;
}

static bool cgl_guide(const char *root, const char *path, struct zcl_command_reply *reply)
{
    return cgl_guide_budget(root, path, 8192, reply);
}

static bool cgl_has(const struct zcl_command_reply *reply, const char *slug, const char *match)
{
    const struct json_value *l = json_get(&reply->data, "lessons");
    for (size_t i = 0; i < json_size(l); i++) {
        const struct json_value *e = json_at(l, i);
        if (!strcmp(json_get_str(json_get(e, "slug")), slug))
            return !match || !strcmp(json_get_str(json_get(e, "match")), match);
    }
    return false;
}

/* Commit one file into a fresh repository at root. */
static bool cgl_commit_file(const char *root, const char *rel)
{
    char path[640], out[128];
    const char *init[] = {"git", "init", "-q", NULL};
    const char *add[] = {"git", "add", "-A", NULL};
    const char *commit[] = {"git", "-c", "user.email=t@example.com", "-c",
                            "user.name=t", "commit", "-q", "-m", "fixture", NULL};
    static const char *const dirs[] = {"engine", "engine/composition", "engine/composition/src"};
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        (void)snprintf(path, sizeof(path), "%s/%s", root, dirs[i]);
        (void)mkdir(path, 0700);
    }
    (void)snprintf(path, sizeof(path), "%s/%s", root, rel);
    FILE *f = fopen(path, "w");
    if (!f) return false;
    (void)fputs("int x;\n", f);
    (void)fclose(f);
    return zcl_spawn_capture_in_dir_observed(init, root, out, sizeof(out), 5000, NULL) == 0 &&
           zcl_spawn_capture_in_dir_observed(add, root, out, sizeof(out), 5000, NULL) == 0 &&
           zcl_spawn_capture_in_dir_observed(commit, root, out, sizeof(out), 5000, NULL) == 0;
}

static int cgl_guide_cases(void)
{
    int failures = 0;
    char root[512], fresh[32];
    struct zcl_command_reply r;
    time_t t = CGL_NOW - 2 * 86400;
    struct tm tmv;
    TEST("code.guide returns the lessons that apply to the path, by exact and prefix rank") {
        ASSERT(gmtime_r(&t, &tmv) != NULL);
        (void)strftime(fresh, sizeof(fresh), "%Y-%m-%dT%H:%M:%SZ", &tmv);
        ASSERT(test_mkdtemp(root, sizeof root, "guide_lessons"));
        cgl_role_ok = true;
        ASSERT(cgl_write("board-boot-lesson", "fleet", "engine/composition/src/boot_fleet_board.c",
                         fresh, "Gossip waits for the roster."));
        ASSERT(cgl_write("board-rpc-lesson", "fleet", "engine/composition/src/boot_fleet_board_rpc.c",
                         "2020-01-01T00:00:00Z", "The find op verifies at most 256 revisions."));
        ASSERT(cgl_write("wallet-lesson", "fleet", "contexts/wallet",
                         fresh, "Run custody-check."));
        ASSERT(cgl_write("public-board-lesson", "public", "engine/composition/src/boot_fleet_board.c",
                         fresh, "A public note about the board boot."));
        /* The exact path, and a sibling file by directory prefix. */
        ASSERT(cgl_guide(root, "engine/composition/src/boot_fleet_board.c", &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(cgl_has(&r, "board-boot-lesson", "exact"));
        ASSERT(cgl_has(&r, "board-rpc-lesson", "prefix"));
        ASSERT(cgl_has(&r, "public-board-lesson", "exact"));
        ASSERT(!cgl_has(&r, "wallet-lesson", NULL));
        ASSERT(json_get(&r.data, "lessons_unavailable") == NULL);
        zcl_command_reply_free(&r);
        /* The default call (no budget key) returns at most two lessons, says
         * how many more exist and names the exact command that returns them;
         * owners and tests stay. The explicit-budget call above returns all
         * three and carries no more-marker. */
        ASSERT(cgl_guide_budget(root, "engine/composition/src/boot_fleet_board.c", 0, &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_size(json_get(&r.data, "lessons")), 2u);
        ASSERT_EQ(json_get_int(json_get(&r.data, "lessons_more")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "lessons_more_command")),
                      "build/bin/z23 code guide engine/composition/src/boot_fleet_board.c --budget=4096");
        ASSERT(json_get(&r.data, "tests") != NULL);
        ASSERT(json_size(json_get(&r.data, "lessons")) == 2u &&
               json_write(json_get(&r.data, "lessons"), NULL, 0) < 700);
        /* The default call stays inside the default budget. */
        ASSERT(json_write(&r.data, NULL, 0) <= 4096);
        zcl_command_reply_free(&r);
        ASSERT(cgl_guide(root, "engine/composition/src/boot_fleet_board.c", &r));
        ASSERT_EQ(json_size(json_get(&r.data, "lessons")), 3u);
        ASSERT(json_get(&r.data, "lessons_more") == NULL);
        zcl_command_reply_free(&r);
        ASSERT(cgl_guide(root, "engine/composition/src/boot_fleet_board_ingest.c", &r));
        ASSERT(cgl_has(&r, "board-boot-lesson", "prefix"));
        ASSERT(cgl_has(&r, "board-rpc-lesson", "prefix"));
        ASSERT(!cgl_has(&r, "wallet-lesson", NULL));
        zcl_command_reply_free(&r);
        /* An exact hit marks its own staleness. */
        ASSERT(cgl_guide(root, "engine/composition/src/boot_fleet_board_rpc.c", &r));
        ASSERT(cgl_has(&r, "board-rpc-lesson", "exact"));
        const struct json_value *l = json_get(&r.data, "lessons");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(l, 0), "slug")), "board-rpc-lesson");
        ASSERT(json_get_bool(json_get(json_at(l, 0), "stale")));
        ASSERT(json_size(l) <= 3u);
        zcl_command_reply_free(&r);
        /* The wallet path sees the wallet lesson and no board lesson. */
        ASSERT(cgl_guide(root, "contexts/wallet/src/wallet.c", &r));
        ASSERT(cgl_has(&r, "wallet-lesson", "prefix"));
        ASSERT(!cgl_has(&r, "board-boot-lesson", NULL));
        zcl_command_reply_free(&r);
        /* The node no longer vouches for any author (a revoked scribe): the
         * fleet and the public page both go, so no revoked key steers an agent. */
        cgl_role_ok = false;
        ASSERT(cgl_guide(root, "engine/composition/src/boot_fleet_board.c", &r));
        ASSERT(!cgl_has(&r, "board-boot-lesson", NULL));
        ASSERT(!cgl_has(&r, "public-board-lesson", NULL));
        ASSERT_EQ(json_get_int(json_get(&r.data, "lessons_untrusted_dropped")), 3);
        zcl_command_reply_free(&r);
        /* A worker-only key may post a note but never a wiki page: a wiki page
         * of its in either scope is dropped. */
        cgl_role_ok = true;
        cgl_role_worker = true;
        ASSERT(cgl_guide(root, "engine/composition/src/boot_fleet_board.c", &r));
        ASSERT(!cgl_has(&r, "public-board-lesson", NULL));
        ASSERT_EQ(json_get_int(json_get(&r.data, "lessons_untrusted_dropped")), 3);
        zcl_command_reply_free(&r);
        cgl_role_worker = false;
        ASSERT(cgl_guide(root, "engine/composition/src/boot_fleet_board.c", &r));
        ASSERT(cgl_has(&r, "public-board-lesson", "exact"));
        zcl_command_reply_free(&r);
        /* A file changed after the lesson was written marks it stale, even
         * when the lesson is only two days old. */
        ASSERT(cgl_commit_file(root, "engine/composition/src/boot_fleet_board.c"));
        ASSERT(cgl_write("bare-directory", "fleet", "engine", fresh,
                         "Directory changes matter."));
        ASSERT(cgl_guide(root, "engine", &r));
        const struct json_value *bare_lessons = json_get(&r.data, "lessons");
        bool bare_seen = false;
        for (size_t i = 0; i < json_size(bare_lessons); i++) {
            const struct json_value *entry = json_at(bare_lessons, i);
            if (strcmp(json_get_str(json_get(entry, "slug")), "bare-directory")) continue;
            ASSERT_STR_EQ(json_get_str(json_get(entry, "stale_reason")), "applies_to_changed");
            bare_seen = true;
        }
        ASSERT(bare_seen);
        zcl_command_reply_free(&r);
        /* A literal filename containing pathspec metacharacters must not be
         * mistaken for a pattern or reported as having no history. */
        ASSERT(cgl_commit_file(root, "engine/[wild].c"));
        const char *head_args[] = {"git", "rev-parse", "HEAD", NULL};
        char head[64];
        ASSERT_EQ(zcl_spawn_capture_in_dir_observed(head_args, root, head,
                                                   sizeof(head), 5000, NULL), 0);
        head[strcspn(head, "\r\n")] = '\0';
        ASSERT_STR_EQ(zcl_code_brief_test_freshness(root, head, "engine/[wild].c", 0),
                      "applies_to_changed");
        char removed[640];
        (void)snprintf(removed, sizeof(removed), "%s/engine/[wild].c", root);
        ASSERT_EQ(unlink(removed), 0);
        ASSERT(cgl_commit_file(root, "engine/keep.c"));
        ASSERT_EQ(zcl_spawn_capture_in_dir_observed(head_args, root, head,
                                                   sizeof(head), 5000, NULL), 0);
        head[strcspn(head, "\r\n")] = '\0';
        ASSERT_STR_EQ(zcl_code_brief_test_freshness(root, head, "engine/[wild].c", 0),
                      "applies_to_unchecked");
        /* A real repository with no history for a path is unknown, even
         * though Git itself exits successfully with an empty result. */
        ASSERT(cgl_write("missing-source", "fleet", "tools/absent.c",
                         fresh, "No source history."));
        ASSERT(cgl_guide(root, "tools/absent.c", &r));
        const struct json_value *missing_lessons = json_get(&r.data, "lessons");
        ASSERT_EQ(json_size(missing_lessons), 1u);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(missing_lessons, 0), "slug")), "missing-source");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(missing_lessons, 0), "stale_reason")),
                      "applies_to_unchecked");
        zcl_command_reply_free(&r);
        ASSERT(cgl_guide(root, "engine/composition/src/boot_fleet_board.c", &r));
        l = json_get(&r.data, "lessons");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(l, 0), "slug")), "board-boot-lesson");
        ASSERT(json_get_bool(json_get(json_at(l, 0), "stale")));
        ASSERT_STR_EQ(json_get_str(json_get(json_at(l, 0), "stale_reason")), "applies_to_changed");
        zcl_command_reply_free(&r);
        /* The same lesson reached by directory prefix is checked against its own
         * applies_to, not reported fresh. */
        ASSERT(cgl_guide(root, "engine/composition/src/boot_fleet_board_ingest.c", &r));
        l = json_get(&r.data, "lessons");
        for (size_t i = 0; i < json_size(l); i++)
            if (!strcmp(json_get_str(json_get(json_at(l, i), "slug")), "board-boot-lesson")) {
                ASSERT_STR_EQ(json_get_str(json_get(json_at(l, i), "match")), "prefix");
                ASSERT_STR_EQ(json_get_str(json_get(json_at(l, i), "stale_reason")), "applies_to_changed");
            }
        ASSERT(cgl_has(&r, "board-boot-lesson", "prefix"));
        zcl_command_reply_free(&r);
        /* Six pages match one path: the default shows two and promises only the
         * one more that the printed follow-up can return (three in all); the
         * explicit-budget call returns three and no more-marker. */
        static const char *const six[] = {"six-a", "six-b", "six-c", "six-d", "six-e", "six-f"};
        for (size_t i = 0; i < sizeof(six) / sizeof(six[0]); i++)
            ASSERT(cgl_write(six[i], "fleet", "contexts/market/six.c", fresh, "Six pages apply here."));
        ASSERT(cgl_guide_budget(root, "contexts/market/six.c", 0, &r));
        ASSERT_EQ(json_size(json_get(&r.data, "lessons")), 2u);
        ASSERT_EQ(json_get_int(json_get(&r.data, "lessons_more")), 1);
        ASSERT(json_get_bool(json_get(&r.data, "lessons_capped")));
        zcl_command_reply_free(&r);
        ASSERT(cgl_guide(root, "contexts/market/six.c", &r));
        ASSERT_EQ(json_size(json_get(&r.data, "lessons")), 3u);
        ASSERT(json_get(&r.data, "lessons_more") == NULL);
        ASSERT(json_get_bool(json_get(&r.data, "lessons_capped")));
        zcl_command_reply_free(&r);
        ASSERT_EQ(test_rm_rf_recursive(root), 0);
        PASS();
    } _test_next:;
    return failures;
}

static unsigned cgl_unexpected_calls;

static char *cgl_unexpected_rpc(const char *method, const char *params)
{
    (void)method;
    (void)params;
    cgl_unexpected_calls++;
    return NULL;
}

static bool cgl_invalid_find(const char *key, const char *value_json)
{
    char wire[96];
    struct json_value input;
    struct zcl_command_reply reply;
    int n = snprintf(wire, sizeof(wire), "{\"%s\":%s}", key, value_json);
    json_init(&input);
    zcl_command_reply_init(&reply, "zcl.fleet_wiki_find.v1");
    bool ok = n > 0 && (size_t)n < sizeof(wire) &&
              json_read(&input, wire, (size_t)n);
    struct zcl_command_request request = {.input = &input};
    cgl_unexpected_calls = 0;
    node_rpc_client_set_test_hook(cgl_unexpected_rpc);
    if (ok)
        zcl_native_handle_fleet_wiki_find(&request, &reply);
    node_rpc_client_set_test_hook(cgl_rpc);
    ok = ok && cgl_unexpected_calls == 0 &&
         reply.exit_code == ZCL_COMMAND_EXIT_INVALID &&
         !strcmp(reply.error.code, "BAD_QUERY");
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static int cgl_find_filter_cases(void)
{
    int failures = 0;
    static const char *const values[] = {
        "\"\"", "null", "false", "0", "1.5", "[]", "{}"
    };
    TEST("fleet.wiki.find rejects each supplied invalid filter before RPC") {
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
            ASSERT(cgl_invalid_find("applies_to", values[i]));
            ASSERT(cgl_invalid_find("topic", values[i]));
        }
        PASS();
    } _test_next:;
    return failures;
}

/* In this fixture each lookup below has either zero or one expected hit. */
static bool cgl_public_find(const char *filter, const char *expected_slug)
{
    struct json_value input;
    struct zcl_command_reply reply;
    json_init(&input);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "applies_to", filter);
    struct zcl_command_request request = {.input = &input, .view = "normal"};
    zcl_command_reply_init(&reply, "zcl.fleet_wiki_find.v1");
    if (ok)
        zcl_native_handle_fleet_wiki_find(&request, &reply);
    const struct json_value *entries = json_get(&reply.data, "entries");
    ok = ok && reply.exit_code == ZCL_COMMAND_EXIT_OK &&
         entries && entries->type == JSON_ARR;
    if (expected_slug) {
        const struct json_value *row = json_at(entries, 0);
        ok = ok && json_size(entries) == 1 &&
             !strcmp(json_get_str(json_get(row, "slug")), expected_slug);
    } else {
        ok = ok && json_size(entries) == 0;
    }
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static int cgl_literal_label_cases(void)
{
    int failures = 0;
    const char *updated = "2026-10-12T09:00:00Z";
    TEST("fleet.wiki.find confines directory matching and preserves literal labels") {
        ASSERT(cgl_write("s98-child", "public", "s98/tree/sub/ok.c",
                         updated, "Read the child."));
        ASSERT(cgl_write("s98-dotdot", "public", "s98/tree/../outside.c",
                         updated, "Read the literal label."));
        ASSERT(cgl_write("s98-private", "fleet", "s98/tree/sub/private.c",
                         updated, "Read the fleet child."));
        ASSERT(cgl_public_find("s98/tree/", "s98-child"));
        ASSERT(cgl_public_find("s98/tree/../", NULL));
        ASSERT(cgl_public_find("s98/tree/../outside.c", "s98-dotdot"));
        ASSERT(cgl_public_find("s98/outside.c", NULL));
        PASS();
    } _test_next:;
    return failures;
}

static bool cgl_scoped_prefix(const struct zcl_command_reply *reply,
                              const char *slug, const char *scope)
{
    const struct json_value *lessons = json_get(&reply->data, "lessons");
    for (size_t i = 0; i < json_size(lessons); i++) {
        const struct json_value *row = json_at(lessons, i);
        if (!strcmp(json_get_str(json_get(row, "slug")), slug))
            return !strcmp(json_get_str(json_get(row, "scope")), scope) &&
                   !strcmp(json_get_str(json_get(row, "match")), "prefix");
    }
    return false;
}

static bool cgl_wiki_denied(const struct zcl_command_context *context)
{
    struct json_value input;
    struct zcl_command_reply reply;
    json_init(&input);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "paths", "tools/command/s98_probe.c");
    struct zcl_command_request request = {.context = context, .input = &input};
    zcl_command_reply_init(&reply, "zcl.test.code_guide.v1");
    cgl_unexpected_calls = 0;
    node_rpc_client_set_test_hook(cgl_unexpected_rpc);
    if (ok)
        zcl_native_handle_code_guide(&request, &reply);
    node_rpc_client_set_test_hook(cgl_rpc);
    ok = ok && cgl_unexpected_calls == 0 &&
         reply.exit_code == ZCL_COMMAND_EXIT_OK &&
         json_size(json_get(&reply.data, "lessons")) == 0 &&
         !strcmp(json_get_str(json_get(&reply.data, "lessons_unavailable")),
                 "AUTHORITY_DENIED");
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static int cgl_directory_scope_cases(const char *root)
{
    int failures = 0;
    struct zcl_command_reply reply;
    const char *updated = "2026-10-12T09:00:00Z";
    struct zcl_command_context public_ctx = {
        .source_root = root, .authority_ceiling = ZCL_COMMAND_AUTH_PUBLIC
    };

    TEST("code.guide finds signed directory lessons within caller authority") {
        ASSERT(cgl_write("s98-command-fleet", "fleet", "tools/command",
                         updated, "Check the command receipt."));
        ASSERT(cgl_write("s98-command-public", "public", "tools/command",
                         updated, "Check the command schema."));
        ASSERT(cgl_write("s98-near-name", "fleet", "tools/commandish",
                         updated, "Check the separate directory."));
        ASSERT(cgl_write("s98-module", "fleet", "platform/modules",
                         updated, "Check the module interface."));

        ASSERT(cgl_guide_budget(root, "tools/command/s98_probe.c", 0, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(cgl_scoped_prefix(&reply, "s98-command-fleet", "fleet"));
        ASSERT(cgl_scoped_prefix(&reply, "s98-command-public", "public"));
        zcl_command_reply_free(&reply);

        ASSERT(cgl_guide(root, "tools/command/s98_probe.c", &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_size(json_get(&reply.data, "lessons")), 2u);
        ASSERT(!cgl_has(&reply, "s98-near-name", NULL));
        zcl_command_reply_free(&reply);

        ASSERT(cgl_guide(root, "platform/modules/example/src/s98_probe.c", &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(cgl_scoped_prefix(&reply, "s98-module", "fleet"));
        zcl_command_reply_free(&reply);

        ASSERT(cgl_wiki_denied(&public_ctx));
        ASSERT(cgl_wiki_denied(NULL));
        PASS();
    } _test_next:;
    return failures;
}

/* ── P6 verified collective knowledge end-to-end & mutation tests ──────── */

struct cgl_v2_fixture {
    struct vcs_zcode_study_spec_v1 study;
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    struct vcs_build_action_v1 action;
    struct vcs_zcode_heuristic_v1 heuristic;
    struct vcs_zcode_focus_v1 focus;
    struct vcs_zcode_attention_bid_v1 bid;
    struct vcs_zcode_benchmark_result_v1 original;
    struct vcs_zcode_science_statement_v1 anchor;
    uint8_t eval_seed[32], eval_pk[32];
    uint8_t rep_seed[3][32], rep_pk[3][32];
    uint8_t study_root[32], task_root[32], candidate_root[32];
    uint8_t heuristic_root[32], bid_root[32], focus_root[32];
    uint8_t original_root[32], anchor_root[32];
    uint8_t rep_stmt_root[3][32]; /* 0,1 REPLICATED; 2 CONTRADICTED */
    uint8_t retract_root[32];
    uint8_t fork_root[2][32];
    uint8_t lc_policy[32], rep_policy[32];
};

static void cgl_v2_fill_root(uint8_t out[32], uint8_t tag)
{
    for (size_t i = 0; i < 32; i++) out[i] = (uint8_t)(tag + i);
}

static void cgl_v2_sort_roots(uint8_t roots[][32], size_t count)
{
    for (size_t i = 1; i < count; i++) {
        uint8_t cur[32];
        memcpy(cur, roots[i], 32);
        size_t j = i;
        while (j > 0 && memcmp(roots[j - 1u], cur, 32) > 0) {
            memcpy(roots[j], roots[j - 1u], 32);
            j--;
        }
        memcpy(roots[j], cur, 32);
    }
}

static bool cgl_v2_store_stmt(const char *ws,
                              const struct vcs_zcode_science_statement_v1 *st,
                              const struct vcs_zcode_science_relation_set_v1 *rel,
                              uint8_t root_out[32])
{
    uint8_t rwire[VCS_ZCODE_SCIENCE_RELATION_SET_MAX_WIRE_BYTES];
    uint8_t swire[VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES];
    uint8_t rroot[32];
    size_t rlen = 0;
    return vcs_zcode_science_relation_set_serialize(rel, rwire, &rlen) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_relation_set_root(rel, rroot) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_object_put_addressed(ws, rroot, rwire, rlen) &&
        vcs_zcode_science_statement_serialize(st, swire) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_statement_root(st, root_out) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_object_put_addressed(ws, root_out, swire, sizeof(swire));
}

static bool cgl_v2_make_keypair(const char *key_base, const char *sub,
                                uint8_t seed[32], uint8_t pk[32])
{
    char d[512];
    (void)snprintf(d, sizeof(d), "%s/%s", key_base, sub);
    (void)mkdir(d, 0700);
    enum vcs_zcode_dht_key_create r =
        vcs_zcode_dht_online_key_create_if_absent(d, seed, pk, NULL, 0);
    return r == VCS_DHT_IDENTITY_CREATED || r == VCS_DHT_IDENTITY_PREEXISTING;
}

static void cgl_v2_stmt_base(
    struct vcs_zcode_science_statement_v1 *st, uint8_t profile,
    const uint8_t subject[32],
    const struct vcs_zcode_science_relation_set_v1 *rel, uint8_t tag)
{
    memset(st, 0, sizeof(*st));
    st->schema_version = VCS_ZCODE_SCIENCE_STATEMENT_VERSION;
    st->profile = profile;
    st->access = VCS_ZCODE_SCIENCE_ACCESS_PUBLIC;
    st->privacy = VCS_ZCODE_SCIENCE_PRIVACY_PUBLIC;
    st->redistribution = VCS_ZCODE_SCIENCE_REDISTRIBUTION_PERMITTED;
    st->authorship = VCS_ZCODE_SCIENCE_AUTHORSHIP_SIGNED;
    st->relation_count = rel->row_count;
    st->relation_types = rel->row_count == 0 ? 0
        : VCS_ZCODE_SCIENCE_RELATION_MASK(rel->rows[0].type);
    memcpy(st->subject_root, subject, 32);
    cgl_v2_fill_root(st->predicate_body_root, tag);
    cgl_v2_fill_root(st->profile_schema_root, (uint8_t)(tag + 1u));
    cgl_v2_fill_root(st->provenance_root, (uint8_t)(tag + 2u));
    cgl_v2_fill_root(st->activity_root, (uint8_t)(tag + 3u));
    cgl_v2_fill_root(st->input_root, (uint8_t)(tag + 4u));
    cgl_v2_fill_root(st->authorship_assertion_root, (uint8_t)(tag + 5u));
    cgl_v2_fill_root(st->license_root, (uint8_t)(tag + 6u));
    cgl_v2_fill_root(st->access_policy_root, (uint8_t)(tag + 7u));
    cgl_v2_fill_root(st->privacy_policy_root, (uint8_t)(tag + 8u));
    cgl_v2_fill_root(st->external_identifiers_root, (uint8_t)(tag + 9u));
    cgl_v2_fill_root(st->citations_root, (uint8_t)(tag + 10u));
    (void)vcs_zcode_science_relation_set_root(rel, st->relations_root);
}

static bool cgl_v2_store_study_task_cand(const char *ws,
                                         struct cgl_v2_fixture *f)
{
    f->study.schema_version = VCS_ZCODE_SCIENCE_VERSION;
    cgl_v2_fill_root(f->study.hypothesis_root, 1);
    cgl_v2_fill_root(f->study.null_hypothesis_root, 2);
    cgl_v2_fill_root(f->study.source_root, 3);
    cgl_v2_fill_root(f->study.dependency_lock_root, 4);
    cgl_v2_fill_root(f->study.toolchain_capsule_root, 5);
    cgl_v2_fill_root(f->study.protocol_root, 6);
    cgl_v2_fill_root(f->study.workloads_root, 7);
    cgl_v2_fill_root(f->study.metrics_root, 8);
    cgl_v2_fill_root(f->study.estimator_tolerance_root, 9);
    cgl_v2_fill_root(f->study.environment_policy_root, 10);
    cgl_v2_fill_root(f->study.citations_root, 11);
    cgl_v2_fill_root(f->study.preregistration_policy_root, 12);
    f->study.required_reproductions = 2;
    f->study.required_reviews = 1;
    f->study.sequence = 1;
    f->study.created_unix = 1000;
    f->study.expires_unix = INT64_C(4102444800);
    uint8_t sw[VCS_ZCODE_STUDY_SPEC_WIRE_BYTES];
    if (vcs_zcode_study_spec_serialize(&f->study, sw) != VCS_ZCODE_SCIENCE_OK ||
        vcs_zcode_study_spec_root(&f->study, f->study_root) != VCS_ZCODE_SCIENCE_OK ||
        !vcs_object_put_addressed(ws, f->study_root, sw, sizeof(sw)))
        return false;

    f->task.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(f->task.goal_root, f->study_root, 32);
    memcpy(f->task.source_root, f->study.source_root, 32);
    memcpy(f->task.dependency_lock_root, f->study.dependency_lock_root, 32);
    memcpy(f->task.toolchain_capsule_root, f->study.toolchain_capsule_root, 32);
    cgl_v2_fill_root(f->task.write_scope_root, 20);
    cgl_v2_fill_root(f->task.acceptance_tests_root, 21);
    cgl_v2_fill_root(f->task.proof_policy_root, 22);
    cgl_v2_fill_root(f->task.model_policy_root, 23);
    f->task.capabilities = VCS_ZCODE_TASK_CAP_V1_MASK;
    f->task.max_changed_files = 8;
    f->task.max_patch_bytes = 65536;
    f->task.max_context_bytes = 65536;
    f->task.max_cpu_seconds = 60;
    f->task.max_memory_bytes = 16u * 1024u * 1024u;
    f->task.max_output_bytes = 1024u * 1024u;
    f->task.expires_unix = INT64_C(4102444800);
    uint8_t tw[VCS_ZCODE_TASK_WIRE_BYTES];
    if (vcs_zcode_task_serialize(&f->task, tw) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_task_root(&f->task, f->task_root) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(ws, f->task_root, tw, sizeof(tw)))
        return false;

    f->candidate.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(f->candidate.task_root, f->task_root, 32);
    memcpy(f->candidate.base_source_root, f->task.source_root, 32);
    cgl_v2_fill_root(f->candidate.patch_root, 24);
    cgl_v2_fill_root(f->candidate.candidate_source_root, 25);
    cgl_v2_fill_root(f->candidate.adapter_policy_root, 26);
    cgl_v2_fill_root(f->candidate.author_pubkey, 27);
    f->candidate.sequence = 1;
    f->candidate.created_unix = 1100;
    uint8_t cw[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    return vcs_zcode_candidate_serialize(&f->candidate, cw) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_root(&f->candidate, f->candidate_root) == VCS_ZCODE_DEV_OK &&
        vcs_object_put_addressed(ws, f->candidate_root, cw, sizeof(cw));
}

static bool cgl_v2_store_action_and_original(const char *ws,
                                             struct cgl_v2_fixture *f)
{
    const char *workdir = NULL, *output = NULL, *resource = NULL;
    cgl_v2_fill_root(f->action.source_sha256, 40);
    cgl_v2_fill_root(f->action.source_cas_sha3, 41);
    cgl_v2_fill_root(f->action.input_root_sha3, 42);
    cgl_v2_fill_root(f->action.toolchain_capsule_sha3, 43);
    (void)vcs_build_action_v1_fixed_flags_root_for_kind(
        VCS_BUILD_ACTION_KIND_BENCHMARK_V1, f->action.flags_sha3);
    (void)vcs_build_action_v1_fixed_environment_root_for_kind(
        VCS_BUILD_ACTION_KIND_BENCHMARK_V1, f->action.environment_sha3);
    (void)vcs_build_action_v1_descriptors(
        VCS_BUILD_ACTION_KIND_BENCHMARK_V1, &workdir, &output, &resource);
    (void)snprintf(f->action.target, sizeof(f->action.target), "%s", VCS_BUILD_TARGET_V1);
    (void)snprintf(f->action.profile, sizeof(f->action.profile), "science");
    (void)snprintf(f->action.virtual_workdir, sizeof(f->action.virtual_workdir), "%s", workdir);
    (void)snprintf(f->action.declared_outputs, sizeof(f->action.declared_outputs), "%s", output);
    (void)snprintf(f->action.resource_policy, sizeof(f->action.resource_policy), "%s", resource);
    f->action.sequence = 1;

    uint8_t act_root[32];
    if (!vcs_build_action_v1_root_for_kind(VCS_BUILD_ACTION_KIND_BENCHMARK_V1,
                                           &f->action, act_root))
        return false;

    f->original.schema_version = VCS_ZCODE_SCIENCE_VERSION;
    memcpy(f->original.study_root, f->study_root, 32);
    memcpy(f->original.task_root, f->task_root, 32);
    memcpy(f->original.candidate_root, f->candidate_root, 32);
    memcpy(f->original.action_root, act_root, 32);
    cgl_v2_fill_root(f->original.achieved_environment_root, 60);
    cgl_v2_fill_root(f->original.raw_sample_root, 61);
    cgl_v2_fill_root(f->original.evidence_root, 62);
    f->original.status = VCS_ZCODE_BENCHMARK_OBSERVED;
    f->original.challenge_block_height = 1;
    cgl_v2_fill_root(f->original.challenge_block_hash, 52);
    f->original.sequence = 60;
    f->original.started_unix = 1290;
    f->original.finished_unix = 1300;
    uint8_t rw[VCS_ZCODE_BENCHMARK_RESULT_WIRE_BYTES];
    return vcs_zcode_benchmark_result_serialize(&f->original, rw) == VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_benchmark_result_root(&f->original, f->original_root) == VCS_ZCODE_SCIENCE_OK &&
        vcs_object_put_addressed(ws, f->original_root, rw, sizeof(rw));
}

static bool cgl_v2_store_heuristic_focus_bid(const char *ws, const char *rule,
                                             const char *applies_path,
                                             struct cgl_v2_fixture *f)
{
    const char *applies[1] = {applies_path};
    vcs_zcode_heuristic_init(&f->heuristic);
    f->heuristic.evaluator_count = 2;
    memcpy(f->heuristic.task_root, f->task_root, 32);
    memcpy(f->heuristic.source_root, f->study.source_root, 32);
    cgl_v2_fill_root(f->heuristic.agent_context_root, 30);
    cgl_v2_fill_root(f->heuristic.ontology_context_root, 31);
    if (!zcl_experience_applicability_root(applies, 1, f->heuristic.applicability_root) ||
        !zcl_experience_rule_root(rule, strlen(rule), f->heuristic.proposed_rule_root))
        return false;
    cgl_v2_fill_root(f->heuristic.observed_features_root, 33);
    cgl_v2_fill_root(f->heuristic.expected_effect_root, 35);
    cgl_v2_fill_root(f->heuristic.proposal_input_root, 36);
    memcpy(f->heuristic.study_root, f->study_root, 32);
    memcpy(f->heuristic.preregistration_root, f->study.preregistration_policy_root, 32);
    cgl_v2_fill_root(f->heuristic.provenance_root, 37);
    cgl_v2_fill_root(f->heuristic.evaluator_roots[0], 38);
    cgl_v2_fill_root(f->heuristic.evaluator_roots[1], 39);
    f->heuristic.requested_cpu_seconds = 30;
    f->heuristic.requested_processes = 1;
    f->heuristic.requested_memory_bytes = 1024u * 1024u;
    f->heuristic.requested_context_bytes = 4096;
    f->heuristic.requested_output_bytes = 4096;
    if (vcs_zcode_heuristic_root(&f->heuristic, f->heuristic_root) != VCS_ZCODE_ATTENTION_OK)
        return false;

    f->focus.schema_version = VCS_ZCODE_FOCUS_VERSION;
    f->focus.status = ZCL_ONTOLOGY_PROVED;
    f->focus.capabilities = VCS_ZCODE_TASK_CAP_SOURCE_READ |
                            VCS_ZCODE_TASK_CAP_CANDIDATE_WRITE;
    f->focus.max_changed_files = 8;
    f->focus.max_patch_bytes = 65536;
    f->focus.max_context_bytes = 65536;
    f->focus.max_cpu_seconds = 60;
    f->focus.max_memory_bytes = 16u * 1024u * 1024u;
    f->focus.max_output_bytes = 1024u * 1024u;
    memcpy(f->focus.task_root, f->task_root, 32);
    memcpy(f->focus.goal_root, f->study_root, 32);
    memcpy(f->focus.source_universe_root, f->study.source_root, 32);
    memcpy(f->focus.context_root, f->heuristic.agent_context_root, 32);
    memcpy(f->focus.story_graph_root, f->heuristic.ontology_context_root, 32);
    if (vcs_zcode_focus_claim_set_root(NULL, 0, f->focus.claim_set_root) != VCS_ZCODE_FOCUS_OK)
        return false;
    memcpy(f->focus.required_evidence_root, f->heuristic.preregistration_root, 32);
    cgl_v2_fill_root(f->focus.authority_limits_root, 199);
    uint8_t fw[VCS_ZCODE_FOCUS_WIRE_BYTES];
    if (vcs_zcode_focus_serialize(&f->focus, fw) != VCS_ZCODE_FOCUS_OK ||
        vcs_zcode_focus_root(&f->focus, f->focus_root) != VCS_ZCODE_FOCUS_OK ||
        !vcs_object_put_addressed(ws, f->focus_root, fw, sizeof(fw)))
        return false;

    vcs_zcode_attention_bid_init(&f->bid);
    f->bid.priority_class = VCS_ZCODE_ATTENTION_P2_PRODUCTIVITY;
    memcpy(f->bid.focus_root, f->focus_root, 32);
    memcpy(f->bid.task_root, f->task_root, 32);
    memcpy(f->bid.source_root, f->study.source_root, 32);
    memcpy(f->bid.heuristic_root, f->heuristic_root, 32);
    cgl_v2_fill_root(f->bid.priority_policy_root, 198);
    memcpy(f->bid.bid_evaluator_root, f->heuristic.evaluator_roots[0], 32);
    memcpy(f->bid.evidence_root, f->original_root, 32);
    f->bid.expected_user_value_bp = 7000;
    f->bid.information_gain_bp = 8000;
    f->bid.blocker_relief_bp = 6000;
    f->bid.reuse_potential_bp = 7000;
    f->bid.evidence_strength_bp = 9000;
    f->bid.risk_bp = 1000;
    f->bid.overlap_bp = 500;
    f->bid.observed_metrics = VCS_ZCODE_ATTENTION_METRIC_REQUIRED;
    f->bid.expected_latency_us = UINT64_C(1000000);
    f->bid.expected_cost_milliunits = 10;
    return vcs_zcode_attention_store_pair(ws, &f->heuristic, &f->bid,
                                          f->heuristic_root, f->bid_root) ==
        VCS_ZCODE_ATTENTION_OK;
}

static bool cgl_v2_store_replications(const char *ws, struct cgl_v2_fixture *f)
{
    uint8_t rw[VCS_ZCODE_BENCHMARK_RESULT_WIRE_BYTES];
    for (size_t i = 0; i < 3; i++) {
        struct vcs_zcode_benchmark_result_v1 rep_res = f->original;
        cgl_v2_fill_root(rep_res.achieved_environment_root, (uint8_t)(100u + i * 3u));
        cgl_v2_fill_root(rep_res.raw_sample_root, (uint8_t)(101u + i * 3u));
        cgl_v2_fill_root(rep_res.evidence_root, (uint8_t)(102u + i * 3u));
        rep_res.sequence = 100u + i;
        rep_res.started_unix = 1390 + (int64_t)i;
        rep_res.finished_unix = 1400 + (int64_t)i;
        uint8_t rep_res_root[32];
        if (vcs_zcode_benchmark_result_serialize(&rep_res, rw) != VCS_ZCODE_SCIENCE_OK ||
            vcs_zcode_benchmark_result_root(&rep_res, rep_res_root) != VCS_ZCODE_SCIENCE_OK ||
            !vcs_object_put_addressed(ws, rep_res_root, rw, sizeof(rw)))
            return false;

        struct vcs_zcode_reproduction_v1 r = {0};
        r.schema_version = VCS_ZCODE_SCIENCE_VERSION;
        memcpy(r.study_root, f->study_root, 32);
        memcpy(r.original_result_root, f->original_root, 32);
        memcpy(r.reproduced_result_root, rep_res_root, 32);
        memcpy(r.comparison_policy_root, f->study.preregistration_policy_root, 32);
        memcpy(r.original_environment_root, f->original.achieved_environment_root, 32);
        memcpy(r.reproduced_environment_root, rep_res.achieved_environment_root, 32);
        memcpy(r.reproducer_pubkey, f->rep_pk[i], 32);
        r.verdict = i < 2 ? VCS_ZCODE_REPRODUCTION_REPLICATED
                          : VCS_ZCODE_REPRODUCTION_CONTRADICTED;
        r.sequence = i + 1u;
        r.created_unix = 1500 + (int64_t)i;
        uint8_t rep_wire[VCS_ZCODE_REPRODUCTION_WIRE_BYTES], rep_root[32];
        if (vcs_zcode_reproduction_serialize(&r, rep_wire) != VCS_ZCODE_SCIENCE_OK ||
            vcs_zcode_reproduction_root(&r, rep_root) != VCS_ZCODE_SCIENCE_OK ||
            !vcs_object_put_addressed(ws, rep_root, rep_wire, sizeof(rep_wire)))
            return false;

        struct vcs_zcode_science_relation_set_v1 sup = {
            .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
            .row_count = 1,
            .rows = {{.type = VCS_ZCODE_SCIENCE_RELATION_SUPPORT}},
        };
        memcpy(sup.rows[0].statement_root, f->anchor_root, 32);
        struct vcs_zcode_science_statement_v1 st;
        cgl_v2_stmt_base(&st, VCS_ZCODE_SCIENCE_PROFILE_REPLICATION,
                         f->heuristic_root, &sup, (uint8_t)(130u + i * 11u));
        memcpy(st.predicate_body_root, rep_root, 32);
        memcpy(st.provenance_root, rep_res_root, 32);
        memcpy(st.activity_root, r.comparison_policy_root, 32);
        memcpy(st.input_root, f->original_root, 32);
        st.observed_unix = r.created_unix;
        if (vcs_zcode_science_statement_seal(&st, f->rep_seed[i], f->rep_pk[i]) !=
                VCS_ZCODE_SCIENCE_OK ||
            !cgl_v2_store_stmt(ws, &st, &sup, f->rep_stmt_root[i]))
            return false;
    }
    return true;
}

static bool cgl_v2_store_lifecycle_muts(const char *ws, struct cgl_v2_fixture *f)
{
    struct vcs_zcode_science_relation_set_v1 empty = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
    };
    cgl_v2_stmt_base(&f->anchor, VCS_ZCODE_SCIENCE_PROFILE_RESULT,
                     f->heuristic_root, &empty, 90);
    memcpy(f->anchor.predicate_body_root, f->bid_root, 32);
    memcpy(f->anchor.provenance_root, f->original_root, 32);
    memcpy(f->anchor.activity_root, f->bid.bid_evaluator_root, 32);
    memcpy(f->anchor.input_root, f->focus_root, 32);
    f->anchor.observed_unix = f->original.finished_unix;
    if (vcs_zcode_science_statement_seal(&f->anchor, f->eval_seed, f->eval_pk) !=
            VCS_ZCODE_SCIENCE_OK ||
        !cgl_v2_store_stmt(ws, &f->anchor, &empty, f->anchor_root))
        return false;

    struct vcs_zcode_science_relation_set_v1 ret_rel = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
        .row_count = 1,
        .rows = {{.type = VCS_ZCODE_SCIENCE_RELATION_RETRACTION}},
    };
    memcpy(ret_rel.rows[0].statement_root, f->anchor_root, 32);
    struct vcs_zcode_science_statement_v1 ret = f->anchor;
    ret.profile = VCS_ZCODE_SCIENCE_PROFILE_RETRACTION;
    ret.relation_count = 1;
    ret.relation_types = VCS_ZCODE_SCIENCE_RELATION_MASK(VCS_ZCODE_SCIENCE_RELATION_RETRACTION);
    (void)vcs_zcode_science_relation_set_root(&ret_rel, ret.relations_root);
    ret.observed_unix = 1600;
    memset(ret.signature, 0, sizeof(ret.signature));
    if (vcs_zcode_science_statement_seal(&ret, f->eval_seed, f->eval_pk) != VCS_ZCODE_SCIENCE_OK ||
        !cgl_v2_store_stmt(ws, &ret, &ret_rel, f->retract_root))
        return false;

    for (size_t i = 0; i < 2; i++) {
        struct vcs_zcode_science_relation_set_v1 srel = {
            .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
            .row_count = 1,
            .rows = {{.type = VCS_ZCODE_SCIENCE_RELATION_SUPERSESSION}},
        };
        memcpy(srel.rows[0].statement_root, f->anchor_root, 32);
        struct vcs_zcode_science_statement_v1 ss = f->anchor;
        ss.profile = VCS_ZCODE_SCIENCE_PROFILE_SUPERSESSION;
        ss.relation_count = 1;
        ss.relation_types = VCS_ZCODE_SCIENCE_RELATION_MASK(VCS_ZCODE_SCIENCE_RELATION_SUPERSESSION);
        (void)vcs_zcode_science_relation_set_root(&srel, ss.relations_root);
        ss.observed_unix = 1700 + (int64_t)i;
        memset(ss.signature, 0, sizeof(ss.signature));
        if (vcs_zcode_science_statement_seal(&ss, f->eval_seed, f->eval_pk) != VCS_ZCODE_SCIENCE_OK ||
            !cgl_v2_store_stmt(ws, &ss, &srel, f->fork_root[i]))
            return false;
    }
    return true;
}

static bool cgl_v2_build_fixture(const char *ws, const char *key_base,
                                 const char *rule, const char *applies_path,
                                 struct cgl_v2_fixture *f)
{
    memset(f, 0, sizeof(*f));
    char why[128] = "";
    if (!boot_fleet_board_identity_test(f->eval_seed, f->eval_pk, why,
                                        sizeof(why), NULL, NULL) ||
        !cgl_v2_make_keypair(key_base, "r0", f->rep_seed[0], f->rep_pk[0]) ||
        !cgl_v2_make_keypair(key_base, "r1", f->rep_seed[1], f->rep_pk[1]) ||
        !cgl_v2_make_keypair(key_base, "r2", f->rep_seed[2], f->rep_pk[2]) ||
        !vcs_object_store_init(ws))
        return false;
    if (!cgl_v2_store_study_task_cand(ws, f) ||
        !cgl_v2_store_action_and_original(ws, f) ||
        !cgl_v2_store_heuristic_focus_bid(ws, rule, applies_path, f) ||
        !cgl_v2_store_lifecycle_muts(ws, f) ||
        !cgl_v2_store_replications(ws, f))
        return false;
    cgl_v2_fill_root(f->lc_policy, 210);
    cgl_v2_fill_root(f->rep_policy, 211);
    return true;
}

static size_t cgl_v2_format_roots_array(char *out, size_t cap,
                                        uint8_t roots[][32], size_t count)
{
    cgl_v2_sort_roots(roots, count);
    size_t pos = (size_t)snprintf(out, cap, "[");
    for (size_t i = 0; i < count; i++) {
        char hx[65];
        fleet_board_id_to_hex(roots[i], hx);
        pos += (size_t)snprintf(out + pos, cap - pos, "%s\"%s\"",
                                i ? "," : "", hx);
    }
    pos += (size_t)snprintf(out + pos, cap - pos, "]");
    return pos;
}

static size_t cgl_v2_format_qualification(char *out, size_t cap,
                                          const struct cgl_v2_fixture *f,
                                          uint8_t lc_roots[][32], size_t nlc,
                                          uint8_t rep_roots[][32], size_t nrep,
                                          const char *extra_kv,
                                          bool omit_bid, bool oversize_parents)
{
    char h[65], b[65], fo[65], r[65], lp[65], rp[65], sg[65];
    char a1[65], a2[65], a3[65], a4[65], a5[65], a6[65];
    char lc_arr[512], rep_arr[512], par_arr[512];
    fleet_board_id_to_hex(f->heuristic_root, h);
    fleet_board_id_to_hex(f->bid_root, b);
    fleet_board_id_to_hex(f->focus_root, fo);
    fleet_board_id_to_hex(f->anchor_root, r);
    fleet_board_id_to_hex(f->lc_policy, lp);
    fleet_board_id_to_hex(f->rep_policy, rp);
    fleet_board_id_to_hex(f->eval_pk, sg);
    fleet_board_id_to_hex(f->action.source_sha256, a1);
    fleet_board_id_to_hex(f->action.source_cas_sha3, a2);
    fleet_board_id_to_hex(f->action.input_root_sha3, a3);
    fleet_board_id_to_hex(f->action.toolchain_capsule_sha3, a4);
    fleet_board_id_to_hex(f->action.flags_sha3, a5);
    fleet_board_id_to_hex(f->action.environment_sha3, a6);
    cgl_v2_format_roots_array(lc_arr, sizeof(lc_arr), lc_roots, nlc);
    cgl_v2_format_roots_array(rep_arr, sizeof(rep_arr), rep_roots, nrep);
    if (oversize_parents) {
        uint8_t ps[5][32];
        for (size_t i = 0; i < 5; i++) cgl_v2_fill_root(ps[i], (uint8_t)(220 + i));
        cgl_v2_format_roots_array(par_arr, sizeof(par_arr), ps, 5);
    } else {
        (void)snprintf(par_arr, sizeof(par_arr), "[]");
    }
    char bid_kv[96] = "";
    if (!omit_bid) (void)snprintf(bid_kv, sizeof(bid_kv), "\"bid_root\":\"%s\",", b);
    return (size_t)snprintf(out, cap,
        "{\"heuristic_root\":\"%s\",%s\"focus_root\":\"%s\",\"result_root\":\"%s\","
        "\"parent_roots\":%s,"
        "\"benchmark_action\":{\"source_sha256\":\"%s\",\"source_cas_sha3\":\"%s\","
        "\"input_root_sha3\":\"%s\",\"toolchain_capsule_sha3\":\"%s\","
        "\"flags_sha3\":\"%s\",\"environment_sha3\":\"%s\","
        "\"target\":\"%s\",\"profile\":\"%s\",\"virtual_workdir\":\"%s\","
        "\"declared_outputs\":\"%s\",\"resource_policy\":\"%s\",\"sequence\":%llu},"
        "\"lifecycle_snapshot\":{\"local_policy_root\":\"%s\",\"expected_signer\":\"%s\","
        "\"heuristic_root\":\"%s\",\"anchor_statement_root\":\"%s\",\"statement_roots\":%s},"
        "\"replication_snapshot\":{\"local_policy_root\":\"%s\",\"expected_evaluator_signer\":\"%s\","
        "\"heuristic_root\":\"%s\",\"anchor_statement_root\":\"%s\",\"statement_roots\":%s}%s}",
        h, bid_kv, fo, r, par_arr, a1, a2, a3, a4, a5, a6,
        f->action.target, f->action.profile, f->action.virtual_workdir,
        f->action.declared_outputs, f->action.resource_policy,
        (unsigned long long)f->action.sequence,
        lp, sg, h, r, lc_arr, rp, sg, h, r, rep_arr, extra_kv ? extra_kv : "");
}

static bool cgl_v2_write_entry(const char *slug, const char *scope,
                               const char *applies, const char *updated,
                               const char *rule, const char *qual_json)
{
    char entry[8192];
    struct zcl_command_reply reply;
    struct json_value in;
    (void)snprintf(entry, sizeof(entry),
        "{\"schema\":\"zcl.fleet_wiki_entry.v2\",\"topic\":\"%s\","
        "\"summary\":\"%s\",\"lessons\":[{\"rule\":\"%s\",\"why\":\"verified\","
        "\"evidence\":\"cas\",\"qualification\":%s}],\"applies_to\":[\"%s\"],"
        "\"updated\":\"%s\"}", slug, rule, rule, qual_json, applies, updated);
    json_init(&in);
    json_set_object(&in);
    bool ok = json_push_kv_str(&in, "slug", slug) &&
              json_push_kv_str(&in, "title", "Verified Lesson") &&
              json_push_kv_str(&in, "text", entry) &&
              json_push_kv_str(&in, "format", "entry") &&
              json_push_kv_str(&in, "scope", scope);
    struct zcl_command_request request = {.input = &in, .budget_bytes = 8192};
    zcl_command_reply_init(&reply, "zcl.fleet_board_post_id.v1");
    if (ok) zcl_native_handle_fleet_wiki_write(&request, &reply);
    ok = ok && reply.status == ZCL_COMMAND_STATUS_PASSED;
    zcl_command_reply_free(&reply);
    json_free(&in);
    return ok;
}

static int cgl_cmp_str(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static bool cgl_dir_digest_file(const char *full, struct sha3_256_ctx *sha)
{
    FILE *fp = fopen(full, "rb");
    if (!fp) return false;
    uint8_t buf[4096];
    size_t got;
    while ((got = fread(buf, 1, sizeof(buf), fp)) > 0)
        sha3_256_write(sha, buf, got);
    bool ok = !ferror(fp);
    (void)fclose(fp);
    return ok;
}

/* Recursively hash names, file types, sizes, nlink, mtimes and bytes so any
 * write, mkdir, unlink or mtime bump anywhere under `dir` changes the digest. */
static bool cgl_dir_digest_walk(const char *dir, const char *rel,
                                struct sha3_256_ctx *sha)
{
    DIR *dp = opendir(dir);
    if (!dp) return false;
    char *names[512];
    size_t n = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (n >= 512) { closedir(dp); return false; }
        names[n] = strdup(de->d_name);
        if (!names[n]) { closedir(dp); return false; }
        n++;
    }
    closedir(dp);
    qsort(names, n, sizeof(names[0]), cgl_cmp_str);
    bool ok = true;
    for (size_t i = 0; ok && i < n; i++) {
        char full[1024], subrel[1024];
        (void)snprintf(full, sizeof(full), "%s/%s", dir, names[i]);
        (void)snprintf(subrel, sizeof(subrel), "%s/%s", rel, names[i]);
        struct stat st;
        if (lstat(full, &st) != 0) { ok = false; break; }
        char meta[1200];
        int mn = snprintf(meta, sizeof(meta), "%s|%u|%lld|%llu|%lld.%09ld\n",
            subrel, (unsigned)(st.st_mode & 0170000), (long long)st.st_size,
            (unsigned long long)st.st_nlink, (long long)st.st_mtim.tv_sec,
            (long)st.st_mtim.tv_nsec);
        sha3_256_write(sha, (const uint8_t *)meta, (size_t)mn);
        if (S_ISDIR(st.st_mode)) ok = cgl_dir_digest_walk(full, subrel, sha);
        else if (S_ISREG(st.st_mode)) ok = cgl_dir_digest_file(full, sha);
    }
    for (size_t i = 0; i < n; i++) free(names[i]);
    return ok;
}

static bool cgl_dir_digest(const char *dir, uint8_t out[32])
{
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    if (!cgl_dir_digest_walk(dir, "", &sha)) return false;
    sha3_256_finalize(&sha, out);
    return true;
}

static bool cgl_collect_v2_one(const char *root, const char *rev,
                               const char *slug, const char *host_hex,
                               bool author_role, const char *updated,
                               const char *rule, const char *applies,
                               const char *qual_json, int64_t now,
                               struct json_value *data)
{
    char arr[8192];
    (void)snprintf(arr, sizeof(arr),
        "[{\"schema\":\"zcl.fleet_wiki_entry.v2\",\"slug\":\"%s\","
        "\"host\":\"%s\",\"author_role\":%s,\"updated\":\"%s\","
        "\"rules\":[\"%s\"],\"applies_to\":[\"%s\"],\"qualification\":%s}]",
        slug, host_hex, author_role ? "true" : "false", updated, rule, applies,
        qual_json);
    struct json_value entries;
    json_init(&entries);
    bool ok = json_read(&entries, arr, strlen(arr));
    json_init(data);
    json_set_object(data);
    ok = ok && zcl_code_brief_test_collect_lessons_in_root(
        root, rev, &entries, NULL, now, data);
    json_free(&entries);
    return ok;
}

static int cgl_verified_knowledge_cases(const char *key_base)
{
    int failures = 0;
    const char *path = "engine/composition/src/boot_fleet_board.c";
    const char *rule = "Verify collective heuristic evidence read-only before surfacing.";
    char root[512], empty_root[512], rev[64] = "";
    char fresh[32], stale_path_ts[32], stale_age_ts[32];
    struct cgl_v2_fixture f;

    TEST("code.guide auto-injects verified RETAINED/SUPPORT v2 knowledge deterministically with zero datadir writes and v1 compatibility") {
        ASSERT(test_mkdtemp(root, sizeof(root), "guide_v2_ok"));
        ASSERT(test_mkdtemp(empty_root, sizeof(empty_root), "guide_v2_empty"));
        ASSERT(cgl_commit_file(root, path));
        const char *head_argv[] = {"git", "rev-parse", "HEAD", NULL};
        ASSERT_EQ(zcl_spawn_capture_in_dir_observed(head_argv, root, rev,
                                                    sizeof(rev), 5000, NULL), 0);
        rev[strcspn(rev, "\r\n")] = '\0';
        ASSERT(cgl_v2_build_fixture(root, key_base, rule, path, &f));

        const char *ct_argv[] = {"git", "log", "-1", "--format=%ct", NULL};
        char ct_buf[64] = "";
        ASSERT_EQ(zcl_spawn_capture_in_dir_observed(ct_argv, root, ct_buf,
                                                    sizeof(ct_buf), 5000, NULL), 0);
        time_t commit_t = (time_t)strtoll(ct_buf, NULL, 10);
        ASSERT(commit_t > 0);
        time_t now_t = commit_t;
        time_t t_fresh = commit_t + 60;
        time_t t_stale_path = commit_t - 600;
        time_t t_stale_age = commit_t - 40 * 86400;
        struct tm tmv;
        ASSERT(gmtime_r(&t_fresh, &tmv) != NULL);
        (void)strftime(fresh, sizeof(fresh), "%Y-%m-%dT%H:%M:%SZ", &tmv);
        ASSERT(gmtime_r(&t_stale_path, &tmv) != NULL);
        (void)strftime(stale_path_ts, sizeof(stale_path_ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);
        ASSERT(gmtime_r(&t_stale_age, &tmv) != NULL);
        (void)strftime(stale_age_ts, sizeof(stale_age_ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);

        char qual_ok[4096];
        uint8_t lc_ok[1][32];
        memcpy(lc_ok[0], f.anchor_root, 32);
        uint8_t rep_ok[2][32];
        memcpy(rep_ok[0], f.rep_stmt_root[0], 32);
        memcpy(rep_ok[1], f.rep_stmt_root[1], 32);
        (void)cgl_v2_format_qualification(qual_ok, sizeof(qual_ok), &f,
                                          lc_ok, 1, rep_ok, 2, NULL, false, false);

        cgl_role_ok = true;
        cgl_role_worker = false;
        ASSERT(cgl_v2_write_entry("p6-verified-v2", "fleet", path, fresh, rule, qual_ok));

        uint8_t digest_before[32], digest_after[32];
        ASSERT(cgl_dir_digest(root, digest_before));

        struct zcl_command_reply r1, r2;
        ASSERT(cgl_guide_budget(root, path, 0, &r1));
        ASSERT(cgl_guide_budget(root, path, 0, &r2));
        ASSERT_EQ(r1.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(r2.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_write(&r1.data, NULL, 0) <= 4096);
        ASSERT(json_write(json_get(&r1.data, "lessons"), NULL, 0) <= 1500);

        char expected_app[65], expected_ev[65];
        fleet_board_id_to_hex(f.heuristic.applicability_root, expected_app);
        fleet_board_id_to_hex(f.bid.evidence_root, expected_ev);

        const struct json_value *l1 = json_get(&r1.data, "lessons");
        const struct json_value *l2 = json_get(&r2.data, "lessons");
        const struct json_value *v2_a = NULL, *v2_b = NULL;
        for (size_t i = 0; i < json_size(l1); i++)
            if (!strcmp(json_get_str(json_get(json_at(l1, i), "slug")), "p6-verified-v2"))
                v2_a = json_at(l1, i);
        for (size_t i = 0; i < json_size(l2); i++)
            if (!strcmp(json_get_str(json_get(json_at(l2, i), "slug")), "p6-verified-v2"))
                v2_b = json_at(l2, i);
        ASSERT(v2_a != NULL && v2_b != NULL);
        ASSERT(json_get_bool(json_get(v2_a, "qualified_knowledge")));
        ASSERT_STR_EQ(json_get_str(json_get(v2_a, "applicability_root")), expected_app);
        ASSERT_STR_EQ(json_get_str(json_get(v2_a, "supporting_evidence_root")), expected_ev);
        ASSERT_STR_EQ(json_get_str(json_get(v2_a, "lifecycle_status")), "RETAINED");
        ASSERT_STR_EQ(json_get_str(json_get(v2_a, "support_relation")), "SUPPORT");
        ASSERT_STR_EQ(json_get_str(json_get(v2_a, "invalidation_status")), "not_invalidated");
        ASSERT_STR_EQ(json_get_str(json_get(v2_a, "acceptance_basis")), "fleet_role+evaluator_binding");
        ASSERT(!json_get_bool(json_get(v2_a, "stale")));
        /* Both fresh code.guide invocations yield identical bound metadata. */
        ASSERT_STR_EQ(json_get_str(json_get(v2_b, "applicability_root")), expected_app);
        ASSERT_STR_EQ(json_get_str(json_get(v2_b, "supporting_evidence_root")), expected_ev);
        ASSERT_STR_EQ(json_get_str(json_get(v2_b, "lifecycle_status")), "RETAINED");
        ASSERT_STR_EQ(json_get_str(json_get(v2_b, "support_relation")), "SUPPORT");
        ASSERT_STR_EQ(json_get_str(json_get(v2_b, "invalidation_status")), "not_invalidated");
        /* Backward compatibility: existing v1 lesson still surfaces alongside v2. */
        ASSERT(cgl_has(&r1, "board-boot-lesson", "exact"));
        zcl_command_reply_free(&r1);
        zcl_command_reply_free(&r2);

        /* Zero writes: recursive digest of fixture tree is identical. */
        ASSERT(cgl_dir_digest(root, digest_after));
        ASSERT(memcmp(digest_before, digest_after, 32) == 0);

        /* Comprehensive negative mutation table on collector against real CAS/git. */
        char host_hex[65], wrong_host_hex[65], qual_mut[4096];
        fleet_board_id_to_hex(f.eval_pk, host_hex);
        fleet_board_id_to_hex(f.rep_pk[0], wrong_host_hex);
        struct json_value data;

        /* Control: positive passes through collector. */
        ASSERT(cgl_collect_v2_one(root, rev, "ok", host_hex, true, fresh, rule,
                                  path, qual_ok, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 1u);
        ASSERT(json_get_bool(json_get(json_at(json_get(&data, "lessons"), 0),
                                      "qualified_knowledge")));
        json_free(&data);

        /* 1. Remove one SUPPORT. */
        uint8_t rep_one[1][32];
        memcpy(rep_one[0], f.rep_stmt_root[0], 32);
        (void)cgl_v2_format_qualification(qual_mut, sizeof(qual_mut), &f,
                                          lc_ok, 1, rep_one, 1, NULL, false, false);
        ASSERT(cgl_collect_v2_one(root, rev, "one-sup", host_hex, true, fresh,
                                  rule, path, qual_mut, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        /* 2. Add CONTRADICTED. */
        uint8_t rep_contra[3][32];
        memcpy(rep_contra[0], f.rep_stmt_root[0], 32);
        memcpy(rep_contra[1], f.rep_stmt_root[1], 32);
        memcpy(rep_contra[2], f.rep_stmt_root[2], 32);
        (void)cgl_v2_format_qualification(qual_mut, sizeof(qual_mut), &f,
                                          lc_ok, 1, rep_contra, 3, NULL, false, false);
        ASSERT(cgl_collect_v2_one(root, rev, "contra", host_hex, true, fresh,
                                  rule, path, qual_mut, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        /* 3. Retract / RETIRE. */
        uint8_t lc_ret[2][32];
        memcpy(lc_ret[0], f.anchor_root, 32);
        memcpy(lc_ret[1], f.retract_root, 32);
        (void)cgl_v2_format_qualification(qual_mut, sizeof(qual_mut), &f,
                                          lc_ret, 2, rep_ok, 2, NULL, false, false);
        ASSERT(cgl_collect_v2_one(root, rev, "retired", host_hex, true, fresh,
                                  rule, path, qual_mut, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        /* 4. Forked lifecycle. */
        uint8_t lc_fork[3][32];
        memcpy(lc_fork[0], f.anchor_root, 32);
        memcpy(lc_fork[1], f.fork_root[0], 32);
        memcpy(lc_fork[2], f.fork_root[1], 32);
        (void)cgl_v2_format_qualification(qual_mut, sizeof(qual_mut), &f,
                                          lc_fork, 3, rep_ok, 2, NULL, false, false);
        ASSERT(cgl_collect_v2_one(root, rev, "forked", host_hex, true, fresh,
                                  rule, path, qual_mut, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        /* 5. Wrong signer, 6. Wrong role, 7. Rule mismatch, 8. Applicability mismatch. */
        ASSERT(cgl_collect_v2_one(root, rev, "wrong-signer", wrong_host_hex, true,
                                  fresh, rule, path, qual_ok, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        ASSERT(cgl_collect_v2_one(root, rev, "wrong-role", host_hex, false,
                                  fresh, rule, path, qual_ok, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_untrusted_dropped")), 1);
        json_free(&data);

        ASSERT(cgl_collect_v2_one(root, rev, "bad-rule", host_hex, true, fresh,
                                  "Mutated rule text.", path, qual_ok, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        ASSERT(cgl_collect_v2_one(root, rev, "bad-applies", host_hex, true, fresh,
                                  rule, "engine/composition/src/boot.c", qual_ok,
                                  (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        /* 9. Stale path (updated before commit) & 10. Stale age (>30 days). */
        ASSERT(cgl_collect_v2_one(root, rev, "stale-path", host_hex, true,
                                  stale_path_ts, rule, path, qual_ok, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        ASSERT(cgl_collect_v2_one(root, rev, "stale-age", host_hex, true,
                                  stale_age_ts, rule, path, qual_ok, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        /* 11. Claimed status, 12. Partial descriptor, 13. Oversized parents. */
        (void)cgl_v2_format_qualification(qual_mut, sizeof(qual_mut), &f,
            lc_ok, 1, rep_ok, 2, ",\"lifecycle_status\":\"RETAINED\"", false, false);
        ASSERT(cgl_collect_v2_one(root, rev, "claimed", host_hex, true, fresh,
                                  rule, path, qual_mut, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        (void)cgl_v2_format_qualification(qual_mut, sizeof(qual_mut), &f,
            lc_ok, 1, rep_ok, 2, NULL, true, false);
        ASSERT(cgl_collect_v2_one(root, rev, "partial", host_hex, true, fresh,
                                  rule, path, qual_mut, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        (void)cgl_v2_format_qualification(qual_mut, sizeof(qual_mut), &f,
            lc_ok, 1, rep_ok, 2, NULL, false, true);
        ASSERT(cgl_collect_v2_one(root, rev, "oversized", host_hex, true, fresh,
                                  rule, path, qual_mut, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        /* 14. Missing CAS workspace -> incomplete + zero writes to empty_root. */
        ASSERT(cgl_commit_file(empty_root, path));
        char empty_rev[64] = "";
        ASSERT_EQ(zcl_spawn_capture_in_dir_observed(head_argv, empty_root,
                      empty_rev, sizeof(empty_rev), 5000, NULL), 0);
        empty_rev[strcspn(empty_rev, "\r\n")] = '\0';
        uint8_t empty_before[32], empty_after[32];
        ASSERT(cgl_dir_digest(empty_root, empty_before));
        ASSERT(cgl_collect_v2_one(empty_root, empty_rev, "no-cas", host_hex,
                                  true, fresh, rule, path, qual_ok,
                                  (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT(json_get_bool(json_get(&data, "lessons_qualification_incomplete")));
        json_free(&data);
        ASSERT(cgl_dir_digest(empty_root, empty_after));
        ASSERT(memcmp(empty_before, empty_after, 32) == 0);

        /* 15. 9th qualification attempt hits 8-attempt cap. */
        char *nine = calloc(1, 65536);
        ASSERT(nine != NULL);
        size_t pos = (size_t)snprintf(nine, 65536, "[");
        (void)cgl_v2_format_qualification(qual_mut, sizeof(qual_mut), &f,
                                          lc_ok, 1, rep_one, 1, NULL, false, false);
        for (size_t i = 0; i < 8; i++) {
            pos += (size_t)snprintf(nine + pos, 65536 - pos,
                "%s{\"schema\":\"zcl.fleet_wiki_entry.v2\",\"slug\":\"fail-%zu\","
                "\"host\":\"%s\",\"author_role\":true,\"updated\":\"%s\","
                "\"rules\":[\"%s\"],\"applies_to\":[\"%s\"],\"qualification\":%s}",
                i ? "," : "", i, host_hex, fresh, rule, path, qual_mut);
        }
        pos += (size_t)snprintf(nine + pos, 65536 - pos,
            ",{\"schema\":\"zcl.fleet_wiki_entry.v2\",\"slug\":\"ninth-valid\","
            "\"host\":\"%s\",\"author_role\":true,\"updated\":\"%s\","
            "\"rules\":[\"%s\"],\"applies_to\":[\"%s\"],\"qualification\":%s}]",
            host_hex, fresh, rule, path, qual_ok);
        struct json_value entries9;
        json_init(&entries9);
        ASSERT(json_read(&entries9, nine, pos));
        free(nine);
        json_init(&data);
        json_set_object(&data);
        ASSERT(zcl_code_brief_test_collect_lessons_in_root(
            root, rev, &entries9, NULL, (int64_t)now_t, &data));
        json_free(&entries9);
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT(json_get_bool(json_get(&data, "lessons_qualification_incomplete")));
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 8);
        json_free(&data);

        /* 16. Corrupt CAS object -> INELIGIBLE + 0 rows. */
        char h_hex[65], h_obj[640];
        zcl_hex_encode(f.heuristic_root, 32, h_hex);
        (void)snprintf(h_obj, sizeof(h_obj), "%s/.zvcs/objects/%c%c/%s",
                       root, h_hex[0], h_hex[1], h_hex + 2);
        FILE *cfp = fopen(h_obj, "r+b");
        ASSERT(cfp != NULL);
        uint8_t byte = 0;
        ASSERT_EQ(fread(&byte, 1, 1, cfp), 1u);
        byte ^= 0xffu;
        ASSERT_EQ(fseek(cfp, 0, SEEK_SET), 0);
        ASSERT_EQ(fwrite(&byte, 1, 1, cfp), 1u);
        ASSERT_EQ(fclose(cfp), 0);
        ASSERT(cgl_collect_v2_one(root, rev, "corrupt", host_hex, true, fresh,
                                  rule, path, qual_ok, (int64_t)now_t, &data));
        ASSERT_EQ(json_size(json_get(&data, "lessons")), 0u);
        ASSERT_EQ(json_get_int(json_get(&data, "lessons_unqualified_dropped")), 1);
        json_free(&data);

        test_rm_rf(root);
        test_rm_rf(empty_root);
        PASS();
    } _test_next:;
    return failures;
}

int cgl_run_cases(void)
{
    int failures = cgl_unavailable_history_cases() + cgl_ranking_cases() + cgl_trust_stale_cases() + cgl_plain_page_cases() + cgl_drop_overflow_case() + cgl_cap_cases();
    struct node_db db = {0};
    char dir[256] = {0}, warmup[256];
    bool was_warming = rpc_is_in_warmup(warmup, sizeof(warmup));
    struct zcl_fleet_role_checker checker = {.allow = cgl_role, .name = "code_guide_lessons"};
    bool opened = node_db_open(&db, ":memory:");
    struct db_service service = {.node_db = &db, .started = true};
    struct app_runtime_context runtime = {.db_service = &service};
    struct boot_svc_ctx svc = {.node_db = &db, .datadir = dir};
    struct rpc_table table;
    zcl_fleet_role_checker_install(&checker);
    if (opened) {
        test_make_tmpdir(dir, sizeof(dir), "fleetboard", "guidelessons");
        boot_fleet_board_shutdown();
        boot_fleet_board_wire(&svc);
        app_runtime_set_current(&runtime);
        rpc_table_init(&table);
        boot_fleet_board_register_rpc(&table);
        set_rpc_warmup_finished();
        cgl_table = &table;
        node_rpc_client_set_test_hook(cgl_rpc);
        failures += cgl_guide_cases();
        cgl_role_ok = true;
        cgl_role_worker = false;
        failures += cgl_find_filter_cases();
        failures += cgl_literal_label_cases();
        failures += cgl_directory_scope_cases(dir);
        failures += cgl_verified_knowledge_cases(dir);
    } else {
        TEST("code.guide lessons: the in-memory store opens") { ASSERT(opened); PASS(); }
        _test_next:;
    }
    node_rpc_client_set_test_hook(NULL);
    app_runtime_set_current(NULL);
    if (was_warming) set_rpc_warmup_started(warmup);
    boot_fleet_board_shutdown();
    zcl_fleet_role_checker_install(NULL);
    if (db.open) node_db_close(&db);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}
