/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: z23 contrib next follows area weights, denied areas and anti-herd. */
#include "test/test_core.h"

#include "command/native_contrib_init.h"
#include "config/command_catalog.h"
#include "kernel/command_registry.h"

#include <string.h>

#define PIN "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define ME "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define BASE "0123456789abcdef0123456789abcdef01234567"
#define GRANT "2222222222222222222222222222222222222222222222222222222222222222"

static const char k_landed_body[] = "{}";

#include "contrib_init_board.h"
#include "json/json.h"

static bool exec_raw(const char *command, const char *raw,
                     struct json_value *answer)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(catalog, command, NULL);
    struct zcl_command_context context = {
        .registry = catalog,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    struct json_value input;
    char wire[32768];
    enum zcl_command_exit exit_code;
    size_t len;
    if (!spec) return false;
    json_init(&input);
    json_free(answer);
    json_init(answer);
    if (!json_read(&input, raw, strlen(raw))) {
        json_free(&input);
        return false;
    }
    len = zcl_command_registry_execute_json(
        catalog, spec, &context, &input, false, command, "normal", 0, 0, NULL,
        wire, sizeof wire, &exit_code);
    json_free(&input);
    if (len == 0 || len >= sizeof wire) return false;
    return json_read(answer, wire, len);
}

static bool put_file(const char *path, const char *text)
{
    char resolved[4096];
    bool occupied = false;
    return zcl_contrib_init_write(path, text, strlen(text), true, &occupied,
                                  resolved, sizeof resolved);
}

static const struct json_value *nx_data(const struct json_value *answer)
{
    return json_get(answer, "data");
}

static const char *nx_str(const struct json_value *answer, const char *key)
{
    return json_get_str(json_get(nx_data(answer), key));
}

static const struct json_value *nx_routing(const struct json_value *answer)
{
    return json_get(nx_data(answer), "routing");
}

static int64_t nx_route(const struct json_value *answer, const char *key)
{
    return json_get_int(json_get(nx_routing(answer), key));
}

static int64_t nx_drop(const struct json_value *answer, const char *key)
{
    const struct json_value *drops = json_get(nx_routing(answer), "drops");
    return json_get_int(json_get(drops, key));
}

static bool write_policy(const char *path, const char *extra)
{
    char raw[2400];
    int n = snprintf(raw, sizeof raw,
                     "{\"pinned_maintainers\":[\"" PIN "\"],"
                     "\"allowed_areas\":[\"win32-portability\",\"cli-ux\"],"
                     "\"allowed_path_globs\":[\"tools/**\"],"
                     "\"denied_path_globs\":[],"
                     "\"execution_mode\":\"patch-only-offload\","
                     "\"max_concurrency\":1,\"max_est_tokens_per_job\":100000,"
                     "\"max_walltime_s\":1800,\"daily_jobs_max\":10,"
                     "\"handle\":\"ada\",\"include_coauthored_email\":false%s}",
                     extra ? extra : "");
    if (n <= 0 || (size_t)n >= sizeof raw) return false;
    return put_file(path, raw);
}

static bool run_as(const char *cfg, const char *board_path, const char *text,
                   const char *claimant, struct json_value *answer)
{
    char req[4600];
    int n;
    if (!put_file(board_path, text)) return false;
    n = snprintf(req, sizeof req,
                 "{\"config\":\"%s\",\"board_file\":\"%s\","
                 "\"claimant_pubkey\":\"%s\",\"active_leases\":0}",
                 cfg, board_path, claimant);
    if (n <= 0 || (size_t)n >= sizeof req) return false;
    return exec_raw("contrib.next", req, answer);
}

static bool selected(const struct json_value *answer, const char *card)
{
    const struct json_value *data = nx_data(answer);
    const char *got = nx_str(answer, "card_id");
    const struct json_value *routing = nx_routing(answer);
    if (!data || !json_get_bool(json_get(data, "selected"))) return false;
    if (!got || strcmp(got, card) != 0) return false;
    if (!routing || routing->type != JSON_OBJ) return false;
    return json_get(routing, "drops") &&
           json_get(routing, "drops")->type == JSON_OBJ;
}

static void two_areas(struct cboard *b)
{
    board_begin(b, 8000);
    add_need(b, 1, PIN, 1000, "card-cli", "cli-ux", "S", "tools/cli.c", "true",
             1000, "", 2000000000LL, "CLI work.", "cli.c:1-2");
    add_need(b, 2, PIN, 1100, "card-win", "win32-portability", "S",
             "tools/win.c", "true", 1000, "", 2000000000LL, "Win32 work.",
             "win.c:1-2");
    board_end(b);
}

static int next_weights(const char *dir)
{
    char cfg[4200], board_path[4200];
    struct cboard board;
    struct json_value answer = {0};
    const char *reason;
    int failures = 0;
    snprintf(cfg, sizeof cfg, "%s/weight.json", dir);
    snprintf(board_path, sizeof board_path, "%s/weight-board.json", dir);
    two_areas(&board);
    TEST_CASE("area weights steer contrib next to the heavier area") {
        ASSERT(board.ok);
        ASSERT(write_policy(cfg,
                            ",\"area_weights\":["
                            "{\"area\":\"win32-portability\",\"weight_bps\":8000},"
                            "{\"area\":\"cli-ux\",\"weight_bps\":2000}]"));
        ASSERT(run_as(cfg, board_path, board.text, ME, &answer));
        ASSERT(selected(&answer, "card-win"));
        reason = nx_str(&answer, "selection_reason");
        ASSERT(reason && strstr(reason, "win32-portability") != NULL);
        ASSERT_EQ(nx_route(&answer, "target_bps"), 8000);
        ASSERT_EQ(nx_drop(&answer, "denied_area"), 0);
    } TEST_END
    json_free(&answer);
    return failures;
}

static int next_denied(const char *dir)
{
    char cfg[4200], board_path[4200];
    struct cboard board;
    struct json_value answer = {0};
    int failures = 0;
    snprintf(cfg, sizeof cfg, "%s/deny.json", dir);
    snprintf(board_path, sizeof board_path, "%s/deny-board.json", dir);
    two_areas(&board);
    TEST_CASE("denied_areas skip that card and count the drop") {
        ASSERT(board.ok);
        ASSERT(write_policy(cfg, ",\"denied_areas\":[\"cli-ux\"]"));
        ASSERT(run_as(cfg, board_path, board.text, ME, &answer));
        ASSERT(selected(&answer, "card-win"));
        ASSERT(nx_str(&answer, "selection_reason") &&
               nx_str(&answer, "selection_reason")[0] != '\0');
        ASSERT_EQ(nx_drop(&answer, "denied_area"), 1);
        ASSERT_EQ(nx_drop(&answer, "not_allowed_area"), 0);
    } TEST_END
    json_free(&answer);
    return failures;
}

static int next_herd(const char *dir)
{
    char cfg[4200], board_path[4200];
    struct cboard board;
    struct json_value answer = {0};
    const char *again;
    int failures = 0;
    snprintf(cfg, sizeof cfg, "%s/herd.json", dir);
    snprintf(board_path, sizeof board_path, "%s/herd-board.json", dir);
    board_begin(&board, 8000);
    add_need(&board, 1, PIN, 1000, "w32-b", "win32-portability", "S",
             "tools/b.c", "true", 1000, "", 2000000000LL, "Port B.", "b.c:1-2");
    add_need(&board, 2, PIN, 1100, "w32-c", "win32-portability", "S",
             "tools/c.c", "true", 1000, "", 2000000000LL, "Port C.", "c.c:1-2");
    board_end(&board);
    TEST_CASE("two claimants get deterministic anti-herd picks") {
        ASSERT(board.ok);
        ASSERT(write_policy(cfg,
                            ",\"area_weights\":["
                            "{\"area\":\"win32-portability\",\"weight_bps\":10000}]"));
        ASSERT(run_as(cfg, board_path, board.text, ME, &answer));
        ASSERT(selected(&answer, "w32-c"));
        ASSERT(nx_str(&answer, "selection_reason") &&
               strstr(nx_str(&answer, "selection_reason"),
                      "win32-portability") != NULL);
        again = nx_str(&answer, "card_id");
        ASSERT(again && strcmp(again, "w32-c") == 0);
        ASSERT(run_as(cfg, board_path, board.text, ME, &answer));
        ASSERT(selected(&answer, "w32-c"));
        ASSERT(run_as(cfg, board_path, board.text, PIN, &answer));
        ASSERT(selected(&answer, "w32-b"));
        ASSERT(run_as(cfg, board_path, board.text, PIN, &answer));
        ASSERT(selected(&answer, "w32-b"));
    } TEST_END
    json_free(&answer);
    return failures;
}

int test_contrib_next(void)
{
    char dir[4096];
    int failures;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_route")) return 1;
    failures = next_weights(dir) + next_denied(dir) + next_herd(dir);
    test_rm_rf(dir);
    return failures;
}
