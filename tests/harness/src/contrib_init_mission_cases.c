/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove contrib init applies one mission or preset before it writes. */
#include "test/test_core.h"

#include "command/native_contrib_init.h"
#include "command/native_contrib_policy_sim.h"
#include "config/command_catalog.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <string.h>

#define PIN "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static bool exec_raw(const char *raw, struct json_value *answer)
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
        catalog, spec, &context, &input, false, "contrib.init", "normal", 0, 0,
        NULL, wire, sizeof wire, &exit_code);
    json_free(&input);
    if (len == 0 || len >= sizeof wire) return false;
    return json_read(answer, wire, len);
}

static bool call_init(const char *out, const char *more, struct json_value *answer)
{
    char raw[4600];
    int n = snprintf(raw, sizeof raw,
                     "{\"handle\":\"ada\",\"pinned_maintainer\":\"" PIN
                     "\",\"mode\":\"patch-only-offload\",\"driver\":\"codex\","
                     "\"out\":\"%s\"%s}",
                     out, more ? more : "");
    if (n <= 0 || (size_t)n >= sizeof raw) return false;
    return exec_raw(raw, answer);
}

static const char *dstr(const struct json_value *answer, const char *key)
{
    return json_get_str(json_get(json_get(answer, "data"), key));
}

static int64_t dint(const struct json_value *answer, const char *key)
{
    return json_get_int(json_get(json_get(answer, "data"), key));
}

static const char *err_code(const struct json_value *answer)
{
    return json_get_str(json_get(json_get(answer, "error"), "code"));
}

static bool absent(const char *path)
{
    char raw[8];
    size_t n = 0;
    return !zcl_contrib_init_read(path, raw, sizeof raw, &n, false);
}

static bool load_doc(const char *path, struct zcl_contrib_policy_doc *doc)
{
    char raw[2048], err[64];
    size_t n = 0;
    if (!zcl_contrib_init_read(path, raw, sizeof raw, &n, true)) return false;
    err[0] = '\0';
    if (!zcl_contrib_policy_parse_doc(raw, n, doc, err, sizeof err)) return false;
    return zcl_contrib_policy_doc_check(doc, err, sizeof err);
}

static bool load_worker(const char *path)
{
    char raw[8192], err[64];
    struct json_value doc;
    struct zcl_contrib_worker_policy policy;
    size_t n = 0;
    bool ok;
    if (!zcl_contrib_init_read(path, raw, sizeof raw, &n, true)) return false;
    json_init(&doc);
    ok = json_read(&doc, raw, n) &&
         zcl_contrib_worker_policy_parse(&doc, &policy, err, sizeof err) &&
         strcmp(policy.handle, "ada") == 0;
    json_free(&doc);
    return ok;
}

static uint32_t weight_sum(const struct zcl_contrib_policy_doc *doc, size_t *lead)
{
    uint32_t sum = 0;
    size_t i;
    *lead = 0;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        sum += doc->weights[i];
        if (doc->weights[i] > doc->weights[*lead]) *lead = i;
    }
    return sum;
}

static int plain_writes_no_policy(const char *dir)
{
    char cfg[4200], pol[4200];
    struct json_value answer = {0};
    int failures = 0;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(pol, sizeof pol, "%s/policy.json", dir);
    TEST_CASE("contrib init without a mission leaves policy.json unwritten") {
        ASSERT(call_init(cfg, NULL, &answer));
        ASSERT(json_get_bool(json_get(&answer, "ok")));
        ASSERT(load_worker(cfg));
        ASSERT(absent(pol));
        ASSERT(json_get(json_get(&answer, "data"), "policy_path") == NULL);
        ASSERT(json_get(json_get(&answer, "data"), "role_mask") == NULL);
    } TEST_END
    json_free(&answer);
    return failures;
}

static int preset_cpu(const char *dir)
{
    char cfg[4200], pol[4200];
    struct json_value answer = {0};
    struct zcl_contrib_policy_doc doc;
    const char *step;
    int failures = 0;
    snprintf(cfg, sizeof cfg, "%s/worker-cpu.json", dir);
    snprintf(pol, sizeof pol, "%s/policy.json", dir);
    memset(&doc, 0, sizeof doc);
    TEST_CASE("contrib init --preset=cpu-only writes a pure-CPU policy.json") {
        ASSERT(call_init(cfg, ",\"from_node\":true,\"preset\":\"cpu-only\"",
                         &answer));
        ASSERT(json_get_bool(json_get(&answer, "ok")));
        ASSERT(json_get_bool(json_get(json_get(&answer, "data"), "from_node")));
        ASSERT(load_worker(cfg));
        ASSERT(load_doc(pol, &doc));
        ASSERT_EQ(doc.role_mask, (int)ZCL_CONTRIB_ROLE_MASK_PURE_CPU);
        ASSERT_EQ(doc.daily_token_budget, 0);
        ASSERT_STR_EQ(doc.preset, "cpu-only");
        ASSERT_STR_EQ(doc.mission, "");
        ASSERT_EQ(dint(&answer, "role_mask"), (int64_t)doc.role_mask);
        ASSERT_EQ(dint(&answer, "daily_token_budget"), 0);
        ASSERT_EQ(dint(&answer, "allowed_difficulties"), (int64_t)doc.difficulty_mask);
        ASSERT_EQ(dint(&answer, "weight_sum"), 10000);
        ASSERT_STR_EQ(dstr(&answer, "policy_path"), pol);
        step = json_get_str(json_at(json_get(json_get(&answer, "data"), "next_steps"), 0));
        ASSERT(step && strstr(step, "--from_node=true") != NULL);
    } TEST_END
    json_free(&answer);
    return failures;
}

static int mission_blend(const char *dir)
{
    char cfg[4200], pol[4200];
    struct json_value answer = {0};
    struct zcl_contrib_policy_doc doc;
    size_t lead = 0;
    int failures = 0;
    snprintf(cfg, sizeof cfg, "%s/worker-mix.json", dir);
    snprintf(pol, sizeof pol, "%s/policy.json", dir);
    memset(&doc, 0, sizeof doc);
    TEST_CASE("contrib init --mission blends area weights to 10000 bps") {
        ASSERT(call_init(cfg,
                         ",\"force\":true,\"mission\":\"windows-exe:60,"
                         "fresh-sync-2x:40\"",
                         &answer));
        ASSERT(json_get_bool(json_get(&answer, "ok")));
        ASSERT(load_worker(cfg));
        ASSERT(load_doc(pol, &doc));
        ASSERT_STR_EQ(doc.preset, "");
        ASSERT_STR_EQ(doc.mission, "windows-exe:60,fresh-sync-2x:40");
        ASSERT_EQ(weight_sum(&doc, &lead), 10000u);
        ASSERT_EQ(lead, (size_t)ZCL_CONTRIB_AREA_WIN32_PORTABILITY);
        ASSERT(doc.weights[lead] > 0);
        ASSERT_EQ(dint(&answer, "weight_sum"), 10000);
        ASSERT_EQ(dint(&answer, "role_mask"), (int64_t)doc.role_mask);
        ASSERT_EQ(dint(&answer, "allowed_difficulties"),
                  (int64_t)doc.difficulty_mask);
        ASSERT_STR_EQ(dstr(&answer, "mission"), doc.mission);
    } TEST_END
    json_free(&answer);
    return failures;
}

static int refuse_closed(const char *dir, const char *more, const char *code)
{
    char cfg[4200], pol[4200], raw_more[320];
    struct json_value answer = {0};
    int failures = 0;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(pol, sizeof pol, "%s/policy.json", dir);
    snprintf(raw_more, sizeof raw_more, "%s", more);
    TEST_CASE("contrib init refuses a bad mission or preset before writing") {
        ASSERT(call_init(cfg, raw_more, &answer));
        ASSERT(!json_get_bool(json_get(&answer, "ok")));
        ASSERT_STR_EQ(err_code(&answer), code);
        ASSERT(absent(cfg));
        ASSERT(absent(pol));
    } TEST_END
    json_free(&answer);
    return failures;
}

int contrib_init_mission_cases(void)
{
    char dir[4096], bad[4096], both[4096], sum[4096];
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_mission")) return 1;
    failures += plain_writes_no_policy(dir);
    failures += preset_cpu(dir);
    failures += mission_blend(dir);
    test_rm_rf(dir);
    if (!test_mkdtemp(both, sizeof both, "contrib_both")) return failures + 1;
    failures += refuse_closed(both,
                              ",\"preset\":\"cpu-only\",\"mission\":\"windows-exe\"",
                              "INVALID_INPUT");
    test_rm_rf(both);
    if (!test_mkdtemp(bad, sizeof bad, "contrib_badpreset")) return failures + 1;
    failures += refuse_closed(bad, ",\"preset\":\"bogus\"", "unknown_preset");
    test_rm_rf(bad);
    if (!test_mkdtemp(sum, sizeof sum, "contrib_badsum")) return failures + 1;
    failures += refuse_closed(sum,
                              ",\"mission\":\"windows-exe:70,fresh-sync-2x:40\"",
                              "share_sum");
    test_rm_rf(sum);
    return failures;
}
