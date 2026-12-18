/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: contrib autopilot from_node reads the node, never board.json. */
#include "test/test_core.h"

#include "command/native_contrib_init.h"
#include "command/native_contrib_next_priv.h"
#include "command/native_contrib_schema.h"
#include "config/command_catalog.h"
#include "controllers/rpc_client.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FN_PIN "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define FN_ME "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define FN_BASE "0123456789abcdef0123456789abcdef01234567"
#define FN_NOW 1700000000LL

enum { FN_TEXT = 4096 };

static char g_body[16384];
static char g_params[512];
static int g_calls;

static void fn_hid(char *dst, int n)
{
    size_t i;
    for (i = 0; i < 64; i++) dst[i] = 'e';
    dst[62] = "0123456789abcdef"[(n >> 4) & 15];
    dst[63] = "0123456789abcdef"[n & 15];
    dst[64] = '\0';
}

static char *fn_rpc(const char *method, const char *params)
{
    size_t len;
    char *out;
    g_calls++;
    g_params[0] = '\0';
    if (params)
        snprintf(g_params, sizeof g_params, "%s", params);
    if (!method || strcmp(method, "fleet_board") != 0) return NULL;
    if (!g_body[0]) return NULL;
    len = strlen(g_body);
    out = malloc(len + 1);
    if (!out) return NULL;
    memcpy(out, g_body, len + 1);
    return out;
}

static char *fn_down(const char *method, const char *params)
{
    (void)method;
    (void)params;
    g_calls++;
    g_params[0] = '\0';
    return NULL;
}

static int fn_exec_cmd(const char *cmd, const char *raw,
                       struct json_value *answer)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(catalog, cmd, NULL);
    struct zcl_command_context context = {
        .registry = catalog,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    struct json_value input;
    char wire[32768];
    enum zcl_command_exit exit_code;
    size_t len;
    if (!spec) return 0;
    json_init(&input);
    json_free(answer);
    json_init(answer);
    if (!json_read(&input, raw, strlen(raw))) {
        json_free(&input);
        return 0;
    }
    len = zcl_command_registry_execute_json(
        catalog, spec, &context, &input, false, cmd, "normal",
        0, 0, NULL, wire, sizeof wire, &exit_code);
    json_free(&input);
    if (len == 0 || len >= sizeof wire) return 0;
    return json_read(answer, wire, len);
}

static int fn_exec(const char *raw, struct json_value *answer)
{
    return fn_exec_cmd("contrib.autopilot", raw, answer);
}

static int fn_ok(const struct json_value *answer)
{
    const struct json_value *ok = json_get(answer, "ok");
    return ok && ok->type == JSON_BOOL && ok->val.b;
}

static const char *fn_err(const struct json_value *answer, const char *key)
{
    return json_get_str(json_get(json_get(answer, "error"), key));
}

static const char *fn_data(const struct json_value *answer, const char *key)
{
    return json_get_str(json_get(json_get(answer, "data"), key));
}

static int fn_put(const char *path, const char *text, size_t n)
{
    char resolved[4096];
    bool occupied = false;
    return zcl_contrib_init_write(path, text, n, true, &occupied, resolved,
                                  sizeof resolved);
}

static int fn_absent(const char *path)
{
    char buf[8];
    size_t n = 0;
    return !zcl_contrib_init_read(path, buf, sizeof buf, &n, false);
}

static int fn_job(struct zcl_contrib_job *job, const char *card,
                  enum zcl_contrib_difficulty diff)
{
    memset(job, 0, sizeof *job);
    memcpy(job->card_id, card, strlen(card) + 1);
    job->area = ZCL_CONTRIB_AREA_CRYPTO_TESTS;
    job->difficulty = diff;
    memcpy(job->base_commit, FN_BASE, sizeof job->base_commit);
    memcpy(job->owned_paths[0], "tests/job.c", 12);
    job->owned_path_count = 1;
    memcpy(job->test_group, "contrib_init", 13);
    job->offload_ok = true;
    job->lease_ttl_s = 600;
    job->max_attempts = 2;
    job->est_tokens = diff == ZCL_CONTRIB_DIFF_S ? 4000 : 100;
    memcpy(job->summary, "Node board job.", 16);
    memcpy(job->focus_ranges[0], "job.c:1-4", 10);
    job->focus_count = 1;
    job->expires_at = 2000000000LL;
    return 1;
}

static int fn_job_text(char *buf, size_t cap, const char *card,
                       enum zcl_contrib_difficulty diff)
{
    struct zcl_contrib_job job;
    struct json_value doc;
    size_t n;
    int ok;
    if (!fn_job(&job, card, diff)) return 0;
    json_init(&doc);
    ok = zcl_contrib_job_to_json(&job, &doc);
    n = ok ? json_write(&doc, buf, cap) : 0;
    json_free(&doc);
    return ok && n > 0 && n < cap;
}

static int fn_live_post(struct json_value *posts, const char *id,
                        const char *text, long long created)
{
    struct json_value post;
    int ok;
    json_init(&post);
    json_set_object(&post);
    ok = json_push_kv_str(&post, "id", id);
    if (ok) ok = json_push_kv_str(&post, "kind", "need");
    if (ok) ok = json_push_kv_str(&post, "host", FN_PIN);
    if (ok) ok = json_push_kv_int(&post, "created_at", created);
    if (ok) ok = json_push_kv_str(&post, "text", text);
    if (ok) ok = json_push_back(posts, &post);
    json_free(&post);
    return ok;
}

static int fn_seal_live(char *buf, size_t cap, const char *slow,
                        const char *fast, const char *slow_text,
                        const char *fast_text)
{
    struct json_value body;
    struct json_value posts;
    size_t n;
    int ok;
    json_init(&body);
    json_init(&posts);
    json_set_object(&body);
    json_set_array(&posts);
    ok = fn_live_post(&posts, slow, slow_text, 1100);
    if (ok) ok = fn_live_post(&posts, fast, fast_text, 1200);
    if (ok) ok = json_push_kv_bool(&body, "ok", true);
    if (ok) ok = json_push_kv(&body, "posts", &posts);
    if (ok) ok = json_push_kv_bool(&body, "has_more", false);
    n = ok ? json_write(&body, buf, cap) : 0;
    json_free(&posts);
    json_free(&body);
    return ok && n > 0 && n < cap;
}

static int fn_exec_init(const char *raw, struct json_value *answer);

static int fn_policy(const char *cfg, struct json_value *answer)
{
    char raw[512];
    int n = snprintf(raw, sizeof raw,
                     "{\"handle\":\"ada\",\"pinned_maintainer\":\"" FN_PIN
                     "\",\"out\":\"%s\",\"mode\":\"patch-only-offload\"}",
                     cfg);
    if (n <= 0 || (size_t)n >= sizeof raw) return 0;
    return fn_exec_init(raw, answer);
}

static int fn_exec_init(const char *raw, struct json_value *answer)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(catalog, "contrib.init", NULL);
    struct zcl_command_context context = {
        .registry = catalog,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    struct json_value input;
    char wire[8192];
    enum zcl_command_exit exit_code;
    size_t len;
    if (!spec) return 0;
    json_init(&input);
    json_free(answer);
    json_init(answer);
    if (!json_read(&input, raw, strlen(raw))) {
        json_free(&input);
        return 0;
    }
    len = zcl_command_registry_execute_json(
        catalog, spec, &context, &input, false, "contrib.init", "normal", 0, 0,
        NULL, wire, sizeof wire, &exit_code);
    json_free(&input);
    if (len == 0 || len >= sizeof wire) return 0;
    return json_read(answer, wire, len) && fn_ok(answer);
}

struct fn_fix {
    char dir[4096];
    char cfg[4200];
    char board[4200];
    char bin[4200];
    char slow[65];
    char fast[65];
    char decoy[65];
    struct json_value answer;
};

static int fn_open(struct fn_fix *f)
{
    memset(f, 0, sizeof *f);
    if (!test_mkdtemp(f->dir, sizeof f->dir, "contrib_node")) return 0;
    snprintf(f->cfg, sizeof f->cfg, "%s/worker.json", f->dir);
    snprintf(f->board, sizeof f->board, "%s/board.json", f->dir);
    snprintf(f->bin, sizeof f->bin, "%s/grok", f->dir);
    json_init(&f->answer);
    fn_hid(f->slow, 1);
    fn_hid(f->fast, 2);
    fn_hid(f->decoy, 3);
    g_body[0] = '\0';
    g_calls = 0;
    return fn_policy(f->cfg, &f->answer) && fn_put(f->bin, "probe\n", 6);
}

static int fn_auto(const struct fn_fix *f, const char *extra,
                   struct json_value *answer)
{
    char raw[5000];
    int n = snprintf(raw, sizeof raw,
                     "{\"config\":\"%s\",\"repo_root\":\"%s\","
                     "\"claimant_pubkey\":\"" FN_ME "\",\"state_dir\":\"%s\","
                     "\"driver\":\"grok\",\"driver_bin\":\"%s\",\"dry_run\":true,"
                     "\"now\":%lld%s}",
                     f->cfg, f->dir, f->dir, f->bin, FN_NOW, extra ? extra : "");
    if (n <= 0 || (size_t)n >= sizeof raw) return 0;
    return fn_exec(raw, answer);
}

static int fn_bad_board(const struct json_value *answer)
{
    const char *code = fn_err(answer, "code");
    return !fn_ok(answer) && code && strcmp(code, "BAD_BOARD") == 0;
}

static int fn_page_ok(void)
{
    char needle[32];
    int n = snprintf(needle, sizeof needle, "\"limit\":%d",
                     ZCL_CONTRIB_NEXT_POSTS_MAX);
    if (n <= 0 || (size_t)n >= sizeof needle) return 0;
    if (!strstr(g_params, "\"op\":\"list\"")) return 0;
    if (!strstr(g_params, "\"scope\":\"public\"")) return 0;
    if (!strstr(g_params, "\"room\":\"contrib\"")) return 0;
    return strstr(g_params, needle) != NULL;
}

static int fn_decoy(const struct fn_fix *f)
{
    struct zcl_contrib_job job;
    struct json_value root;
    struct json_value post;
    struct json_value body;
    struct json_value posts;
    char text[8192];
    size_t n;
    int ok;
    if (!fn_job(&job, "card-decoy", ZCL_CONTRIB_DIFF_S)) return 0;
    json_init(&root);
    json_init(&post);
    json_init(&body);
    json_init(&posts);
    json_set_object(&root);
    json_set_object(&post);
    json_set_array(&posts);
    ok = zcl_contrib_job_to_json(&job, &body);
    if (ok) ok = json_push_kv_str(&post, "id", f->decoy);
    if (ok) ok = json_push_kv_str(&post, "kind", "need");
    if (ok) ok = json_push_kv_str(&post, "author_pubkey", FN_PIN);
    if (ok) ok = json_push_kv_int(&post, "created_at", 1300);
    if (ok) ok = json_push_kv(&post, "body", &body);
    if (ok) ok = json_push_back(&posts, &post);
    if (ok) ok = json_push_kv_int(&root, "now", FN_NOW);
    if (ok) ok = json_push_kv(&root, "posts", &posts);
    n = ok ? json_write(&root, text, sizeof text) : 0;
    if (ok) ok = n > 0 && n < sizeof text && fn_put(f->board, text, n);
    json_free(&posts);
    json_free(&body);
    json_free(&post);
    json_free(&root);
    return ok;
}

static int fn_case_excl(struct fn_fix *f)
{
    const char *empty = "{\"now\":1,\"posts\":[]}";
    char extra[4300];
    int failures = 0;
    int n = snprintf(extra, sizeof extra, ",\"from_node\":true,\"board_file\":\"%s\"",
                     f->board);
    TEST_CASE("from_node with an explicit board_file fails closed") {
        ASSERT(n > 0 && (size_t)n < sizeof extra);
        ASSERT(fn_put(f->board, empty, strlen(empty)));
        g_calls = 0;
        node_rpc_client_set_test_hook(fn_rpc);
        ASSERT(fn_auto(f, extra, &f->answer));
        ASSERT(fn_bad_board(&f->answer));
        ASSERT(g_calls == 0);
        ASSERT(strstr(fn_err(&f->answer, "message"), "cannot both") != NULL);
    } TEST_END
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int fn_case_type(struct fn_fix *f)
{
    int failures = 0;
    TEST_CASE("a non-boolean from_node fails closed") {
        ASSERT(fn_auto(f, ",\"from_node\":\"yes\"", &f->answer));
        ASSERT(!fn_ok(&f->answer));
        ASSERT(fn_err(&f->answer, "message") &&
               strstr(fn_err(&f->answer, "message"), "from_node") != NULL);
    } TEST_END
    return failures;
}

static int fn_case_down(struct fn_fix *f)
{
    int failures = 0;
    TEST_CASE("from_node with no local node fails closed and ignores board.json") {
        ASSERT(fn_decoy(f));
        g_calls = 0;
        g_body[0] = '\0';
        node_rpc_client_set_test_hook(fn_down);
        ASSERT(fn_auto(f, ",\"from_node\":true", &f->answer));
        ASSERT(fn_bad_board(&f->answer));
        ASSERT(g_calls == 1);
        ASSERT(json_get(json_get(&f->answer, "data"), "card_id") == NULL);
        ASSERT(strstr(fn_err(&f->answer, "message"), "local node") != NULL);
    } TEST_END
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int fn_case_pick(struct fn_fix *f)
{
    char slow[FN_TEXT];
    char fast[FN_TEXT];
    int failures = 0;
    TEST_CASE("from_node selects the highest-priority pinned job with no board.json") {
        if (!fn_absent(f->board)) ASSERT(remove(f->board) == 0);
        ASSERT(fn_absent(f->board));
        ASSERT(fn_job_text(slow, sizeof slow, "card-m", ZCL_CONTRIB_DIFF_M));
        ASSERT(fn_job_text(fast, sizeof fast, "card-s", ZCL_CONTRIB_DIFF_S));
        ASSERT(fn_seal_live(g_body, sizeof g_body, f->slow, f->fast, slow, fast));
        g_calls = 0;
        node_rpc_client_set_test_hook(fn_rpc);
        ASSERT(fn_auto(f, ",\"from_node\":true", &f->answer));
        ASSERT(fn_ok(&f->answer));
        ASSERT(fn_data(&f->answer, "card_id") &&
               strcmp(fn_data(&f->answer, "card_id"), "card-s") == 0);
        ASSERT(fn_data(&f->answer, "outcome") &&
               strcmp(fn_data(&f->answer, "outcome"), "submitted") == 0);
        ASSERT(fn_data(&f->answer, "reason") &&
               strcmp(fn_data(&f->answer, "reason"), "dry_run") == 0);
        ASSERT(fn_page_ok());
        ASSERT(fn_absent(f->board));
        {
            char nraw[4400];
            int n = snprintf(nraw, sizeof nraw,
                             "{\"config\":\"%s\",\"from_node\":true}",
                             f->cfg);
            ASSERT(n > 0 && (size_t)n < sizeof nraw);
            ASSERT(fn_exec_cmd("contrib.next", nraw, &f->answer));
            ASSERT(fn_ok(&f->answer));
            ASSERT(fn_data(&f->answer, "card_id") &&
                   strcmp(fn_data(&f->answer, "card_id"), "card-s") == 0);
        }
    } TEST_END
    node_rpc_client_set_test_hook(NULL);
    g_body[0] = '\0';
    return failures;
}

int contrib_from_node_cases(void)
{
    struct fn_fix fix;
    int failures;
    if (!fn_open(&fix)) return 1;
    failures = fn_case_excl(&fix) + fn_case_type(&fix) + fn_case_down(&fix) +
               fn_case_pick(&fix);
    json_free(&fix.answer);
    node_rpc_client_set_test_hook(NULL);
    test_rm_rf(fix.dir);
    return failures;
}

