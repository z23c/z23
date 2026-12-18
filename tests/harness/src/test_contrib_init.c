/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove contrib init writes a private policy and next picks safely. */
#include "test/test_core.h"

#include "command/native_contrib_init.h"
#include "command/native_contrib_schema.h"
#include "config/command_catalog.h"
#include "kernel/command_registry.h"
#include "command/native_contrib_probe.h"

#include <string.h>

#define PIN "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define ME "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define OTHER "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
#define BASE "0123456789abcdef0123456789abcdef01234567"
#define GRANT "2222222222222222222222222222222222222222222222222222222222222222"
#define SUB "3333333333333333333333333333333333333333333333333333333333333333"

static const char k_landed_body[] =
    "{\"card_id\":\"card-landed\",\"claimant_pubkey\":\"" OTHER "\","
    "\"submission_sha256\":\"" SUB "\",\"attempt\":1,\"status\":\"landed\","
    "\"build_rc\":0,\"test_rc\":0,\"lint_fast_rc\":0,\"win32_rc\":0,"
    "\"qual_elapsed_s\":1,\"review_verdict\":\"approve\","
    "\"reviewer_model\":\"grok\",\"landed_commit\":\"" BASE "\","
    "\"land_seq\":1,\"turnaround_s\":1,\"assertions_added\":1,"
    "\"defects_resolved\":0,\"commons_repros\":0,\"warnings_delta\":0}";

#include "contrib_init_board.h"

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

static const char *err_code(const struct json_value *answer)
{
    return json_get_str(json_get(json_get(answer, "error"), "code"));
}

static const char *dstr(const struct json_value *answer, const char *key)
{
    return json_get_str(json_get(json_get(answer, "data"), key));
}

static const struct json_value *steps_of(const struct json_value *answer)
{
    return json_get(json_get(answer, "data"), "next_steps");
}

static const char *step_n(const struct json_value *answer, size_t i)
{
    return json_get_str(json_at(steps_of(answer), i));
}

static size_t step_count(const struct json_value *answer)
{
    const struct json_value *steps = steps_of(answer);
    if (!steps) return 0;
    return steps->num_children;
}

static int64_t dint(const struct json_value *answer, const char *key)
{
    return json_get_int(json_get(json_get(answer, "data"), key));
}

static bool put_file(const char *path, const char *text)
{
    char resolved[4096];
    bool occupied = false;
    return zcl_contrib_init_write(path, text, strlen(text), true, &occupied,
                                  resolved, sizeof resolved);
}

static bool load_policy(const char *path, struct zcl_contrib_worker_policy *out)
{
    char raw[8192], err[64];
    size_t n = 0;
    struct json_value doc;
    bool ok;
    if (!zcl_contrib_init_read(path, raw, sizeof raw, &n, true)) return false;
    json_init(&doc);
    ok = json_read(&doc, raw, n) &&
         zcl_contrib_worker_policy_parse(&doc, out, err, sizeof err);
    json_free(&doc);
    return ok;
}

static enum zcl_contrib_exec auto_exec(void)
{
    struct zcl_contrib_probe_result probe;
    zcl_contrib_probe_host(&probe);
    if (probe.recommended_mode == ZCL_COMPUTE_LOCAL_VERIFY)
        return ZCL_CONTRIB_EXEC_FULL_LOCAL;
    return ZCL_CONTRIB_EXEC_OFFLOAD;
}

static const char *expect_driver(void)
{
    struct zcl_contrib_probe_result probe;
    static const char *const names[] = {
        "sol", "codex", "grok", "opencode", "claude", "agy", "ollama", "custom"
    };
    size_t i;
    zcl_contrib_probe_host(&probe);
    for (i = 0; i < sizeof names / sizeof names[0]; i++)
        if (strcmp(names[i], probe.preferred_driver) == 0) return names[i];
    return "codex";
}

static const char *exec_name(enum zcl_contrib_exec mode)
{
    if (mode == ZCL_CONTRIB_EXEC_OFFLOAD) return "patch-only-offload";
    if (mode == ZCL_CONTRIB_EXEC_FULL_LOCAL) return "full-local";
    return "";
}

static bool init_at(const char *out, const char *more, struct json_value *answer)
{
    char raw[4600];
    int n = snprintf(raw, sizeof raw,
                     "{\"handle\":\"ada\",\"pinned_maintainer\":\"" PIN
                     "\",\"out\":\"%s\"%s}",
                     out, more ? more : "");
    if (n <= 0 || (size_t)n >= sizeof raw) return false;
    return exec_raw("contrib.init", raw, answer) &&
           json_get_bool(json_get(answer, "ok"));
}

static bool globs_eq(const char *const *got, size_t n, const char *const *want,
                     size_t wn)
{
    size_t i;
    if (n != wn) return false;
    for (i = 0; i < n; i++)
        if (strcmp(got[i], want[i]) != 0) return false;
    return true;
}

static bool policy_globs(const struct zcl_contrib_worker_policy *p,
                         const char *const *allow, size_t an,
                         const char *const *deny, size_t dn)
{
    size_t i;
    const char *allow_got[8], *deny_got[8];
    if (an > 8 || dn > 8) return false;
    for (i = 0; i < an; i++) allow_got[i] = p->allowed_path_globs[i];
    for (i = 0; i < dn; i++) deny_got[i] = p->denied_path_globs[i];
    return globs_eq(allow_got, p->allowed_glob_count, allow, an) &&
           globs_eq(deny_got, p->denied_glob_count, deny, dn);
}

static bool run_next(const char *cfg, const char *board_path, const char *text,
                     int leases, struct json_value *answer)
{
    char req[4600];
    int n;
    if (!put_file(board_path, text)) return false;
    n = snprintf(req, sizeof req,
                 "{\"config\":\"%s\",\"board_file\":\"%s\","
                 "\"claimant_pubkey\":\"" ME "\",\"active_leases\":%d}",
                 cfg, board_path, leases);
    if (n <= 0 || (size_t)n >= sizeof req) return false;
    return exec_raw("contrib.next", req, answer);
}

static int init_create(void)
{
    char dir[4096], cfg[4200], unit[4200], raw[8192];
    struct json_value answer = {0};
    struct zcl_contrib_worker_policy policy;
    enum zcl_contrib_exec mode = auto_exec();
    static const char *allow[] = {"tests/**", "platform/**", "tools/**", "docs/**"};
    static const char *deny[] = {
        "core/**", "engine/reducer/**", "contexts/wallet/**", "Makefile",
        "tools/lint/**"
    };
    static const char *unit_bits[] = {
        "Nice=15", "Restart=always", "RestartSec=15", "NoNewPrivileges=yes",
        "PrivateTmp=yes", "Type=simple", "WantedBy=default.target",
        "IOSchedulingClass=idle", "MemoryMax=4G",
        "EnvironmentFile=-%h/.config/z23/contrib-env",
        "--board_file=%h/.local/state/z23/contrib/board.json",
        "--repo_root=%h/z23",
        "--claimant_pubkey=${Z23_CONTRIB_PUBKEY}",
        "mode 0600"
    };
    size_t n = 0, i;
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_init")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(unit, sizeof unit, "%s/autopilot.service", dir);
    TEST_CASE("contrib init writes a private policy and a hardened unit") {
        ASSERT(init_at(cfg, NULL, &answer));
        ASSERT_STR_EQ(dstr(&answer, "schema"), "zcl.contrib_init.v1");
        ASSERT_STR_EQ(dstr(&answer, "mode"), exec_name(mode));
        ASSERT_STR_EQ(dstr(&answer, "driver"), expect_driver());
        ASSERT_STR_EQ(dstr(&answer, "handle"), "ada");
        ASSERT_STR_EQ(dstr(&answer, "pinned_maintainer"), PIN);
        ASSERT_STR_EQ(dstr(&answer, "systemd_unit_path"), "");
        ASSERT_EQ(step_count(&answer), 2);
        ASSERT(strstr(step_n(&answer, 0), "z23 contrib autopilot --config=") != NULL);
        ASSERT(strstr(step_n(&answer, 0), cfg) != NULL);
        ASSERT(strstr(step_n(&answer, 0), "--board_file=<board.json>") != NULL);
        ASSERT(strstr(step_n(&answer, 0), "--repo_root=.") != NULL);
        ASSERT(strstr(step_n(&answer, 0), "--claimant_pubkey=<64-hex>") != NULL);
        ASSERT(strstr(step_n(&answer, 0), "--dry_run=true") != NULL);
        ASSERT(strstr(step_n(&answer, 0), "z23 contrib next") == NULL);
        ASSERT_STR_EQ(step_n(&answer, 1), "z23 contrib me");
        ASSERT_STR_EQ(json_get_str(json_at(json_get(json_get(&answer, "data"), "areas"), 0)),
                      "crypto-tests");
        ASSERT(load_policy(cfg, &policy));
        ASSERT(policy.execution_mode == mode);
        ASSERT_EQ(policy.max_concurrency, 1);
        ASSERT_EQ(policy.daily_jobs_max, 24);
        ASSERT_EQ(policy.max_est_tokens_per_job, 45000);
        ASSERT_EQ(policy.max_walltime_s, 1800);
        ASSERT(!policy.include_coauthored_email);
        ASSERT(policy_globs(&policy, allow, 4, deny, 5));
        ASSERT(init_at(cfg, NULL, &answer) == false);
        ASSERT_STR_EQ(err_code(&answer), "EXISTS");
        ASSERT(load_policy(cfg, &policy));
        ASSERT_EQ(policy.daily_jobs_max, 24);
        ASSERT(init_at(cfg, ",\"force\":true,\"daily_jobs_max\":7", &answer));
        ASSERT(load_policy(cfg, &policy));
        ASSERT_EQ(policy.daily_jobs_max, 7);
        snprintf(raw, sizeof raw, ",\"force\":true,\"systemd_unit_out\":\"%s\"", unit);
        ASSERT(init_at(cfg, raw, &answer));
        ASSERT(zcl_contrib_init_read(unit, raw, sizeof raw, &n, true));
        for (i = 0; i < sizeof unit_bits / sizeof unit_bits[0]; i++)
            ASSERT(strstr(raw, unit_bits[i]) != NULL);
        ASSERT(strstr(raw, "z23 contrib autopilot --config=") != NULL);
        ASSERT(strstr(raw, "z23 contrib next") == NULL);
        ASSERT(strstr(raw, "%%") == NULL);
        ASSERT(strstr(raw, dstr(&answer, "config_path")) != NULL);
        ASSERT_EQ(step_count(&answer), 3);
        ASSERT(strstr(step_n(&answer, 2), "systemctl --user link ") != NULL);
        ASSERT(strstr(step_n(&answer, 2), unit) != NULL);
        ASSERT(strstr(step_n(&answer, 2),
                      "systemctl --user enable --now "
                      "z23-contrib-autopilot.service") != NULL);
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static int init_reject(void)
{
    char dir[4096], cfg[4200], raw[4600];
    struct json_value answer = {0};
    int failures = 0;
    int n;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_bad")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    TEST_CASE("contrib init rejects bad input and accepts probed drivers") {
        n = snprintf(raw, sizeof raw,
                     "{\"handle\":\"bad handle\",\"pinned_maintainer\":\"" PIN
                     "\",\"out\":\"%s\"}",
                     cfg);
        ASSERT(n > 0 && exec_raw("contrib.init", raw, &answer));
        ASSERT_STR_EQ(err_code(&answer), "BAD_HANDLE");
        n = snprintf(raw, sizeof raw, "{\"handle\":\"ada\",\"out\":\"%s\"}", cfg);
        ASSERT(n > 0 && exec_raw("contrib.init", raw, &answer));
        ASSERT_STR_EQ(err_code(&answer), "BAD_PIN");
        n = snprintf(raw, sizeof raw,
                     "{\"handle\":\"ada\",\"pinned_maintainer\":\""
                     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                     "\",\"out\":\"%s\"}",
                     cfg);
        ASSERT(n > 0 && exec_raw("contrib.init", raw, &answer));
        ASSERT_STR_EQ(err_code(&answer), "BAD_PIN");
        n = snprintf(raw, sizeof raw,
                     "{\"handle\":\"ada\",\"pinned_maintainer\":\"" PIN
                     "\",\"areas\":\"nope\",\"out\":\"%s\"}",
                     cfg);
        ASSERT(n > 0 && exec_raw("contrib.init", raw, &answer));
        ASSERT_STR_EQ(err_code(&answer), "BAD_AREA");
        ASSERT(init_at(cfg, ",\"mode\":\"patch-only-offload\"", &answer));
        ASSERT_STR_EQ(dstr(&answer, "mode"), "patch-only-offload");
        ASSERT(init_at(cfg, ",\"force\":true,\"driver\":\"agy\"", &answer));
        ASSERT_STR_EQ(dstr(&answer, "driver"), "agy");
        ASSERT(init_at(cfg, ",\"force\":true,\"driver\":\"ollama\"", &answer));
        ASSERT_STR_EQ(dstr(&answer, "driver"), "ollama");
        ASSERT(init_at(cfg,
                       ",\"force\":true,\"driver\":\"auto\",\"mode\":\"auto\"",
                       &answer));
        ASSERT_STR_EQ(dstr(&answer, "driver"), expect_driver());
        ASSERT_STR_EQ(dstr(&answer, "mode"), exec_name(auto_exec()));
        n = snprintf(raw, sizeof raw,
                     "{\"handle\":\"ada\",\"pinned_maintainer\":\"" PIN
                     "\",\"driver\":\"nope\",\"out\":\"%s\"}",
                     cfg);
        ASSERT(n > 0 && exec_raw("contrib.init", raw, &answer));
        ASSERT(!json_get_bool(json_get(&answer, "ok")));
        ASSERT_STR_EQ(err_code(&answer), "BAD_DRIVER");
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&answer, "error"), "message")),
                      "driver must be auto, sol, codex, grok, opencode, "
                      "claude, agy, ollama, or custom");
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static int refuse_unit(const char *out, const char *unit)
{
    char raw[4600];
    struct json_value answer = {0};
    int n = snprintf(raw, sizeof raw,
                     "{\"handle\":\"ada\",\"pinned_maintainer\":\"" PIN
                     "\",\"out\":\"%s\",\"systemd_unit_out\":\"%s\"}",
                     out, unit);
    int bad = 0;
    if (n <= 0 || (size_t)n >= sizeof raw) bad = 1;
    else if (!exec_raw("contrib.init", raw, &answer)) bad = 1;
    else if (json_get_bool(json_get(&answer, "ok"))) bad = 1;
    else if (strcmp(err_code(&answer), "BAD_OUT") != 0) bad = 1;
    json_free(&answer);
    return bad;
}

static int init_token_refuse(void)
{
    char dir[4096], cfg[4200], unit[4200];
    char dollar[4200], semi[4200], pipe[4200], space[4200];
    char apos[4200], tick[4200], quote[4200], scratch[8192];
    size_t got = 0;
    int n;
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_tok")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(unit, sizeof unit, "%s/autopilot.service", dir);
    TEST_CASE("contrib init refuses shell metacharacters in unit paths") {
        n = snprintf(dollar, sizeof dollar, "%s/bad$dir/worker.json", dir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof dollar);
        ASSERT(refuse_unit(dollar, unit) == 0);
        n = snprintf(semi, sizeof semi, "%s/unit;x.service", dir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof semi);
        ASSERT(refuse_unit(cfg, semi) == 0);
        n = snprintf(pipe, sizeof pipe, "%s/unit|x.service", dir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof pipe);
        ASSERT(refuse_unit(cfg, pipe) == 0);
        n = snprintf(space, sizeof space, "%s/unit x.service", dir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof space);
        ASSERT(refuse_unit(cfg, space) == 0);
        n = snprintf(apos, sizeof apos, "%s/unit'x.service", dir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof apos);
        ASSERT(refuse_unit(cfg, apos) == 0);
        n = snprintf(tick, sizeof tick, "%s/unit`x.service", dir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof tick);
        ASSERT(refuse_unit(cfg, tick) == 0);
        n = snprintf(quote, sizeof quote, "%s/unit\\u0022x.service", dir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof quote);
        ASSERT(refuse_unit(cfg, quote) == 0);
        ASSERT(!zcl_contrib_init_read(cfg, scratch, sizeof scratch, &got, true));
    } TEST_END
    test_rm_rf(dir);
    return failures;
}

static void security_board(struct cboard *b)
{
    board_begin(b, 5000);
    add_need(b, 1, OTHER, 2000, "card-inject", "crypto-tests", "S",
             "tests/inject.c", "true", 1, ME, 2000000000LL,
             "INJECT_UNPINNED_SECRET", "inject.c:1-2");
    add_need(b, 2, PIN, 2000, "card-area", "cli-ux", "S", "tools/cli.c", "true",
             1000, "", 2000000000LL, "Area is closed.", "cli.c:1-2");
    add_need(b, 3, PIN, 2000, "card-path", "crypto-tests", "S", "apps/demo.c",
             "true", 1000, "", 2000000000LL, "Path is closed.", "demo.c:1-2");
    add_need(b, 4, PIN, 2000, "card-make", "crypto-tests", "S", "Makefile",
             "true", 1000, "", 2000000000LL, "Restricted path.", "make:1-2");
    add_need(b, 5, PIN, 2000, "card-tokens", "crypto-tests", "S", "tests/tokens.c",
             "true", 50000, "", 2000000000LL, "Too many tokens.", "tokens.c:1-2");
    add_need(b, 6, PIN, 2000, "card-off", "crypto-tests", "S", "tests/off.c",
             "false", 1000, "", 2000000000LL, "Needs a local build.", "off.c:1-2");
    add_need(b, 7, PIN, 2000, "card-old", "crypto-tests", "S", "tests/old.c",
             "true", 1000, "", 1000LL, "Already expired.", "old.c:1-2");
    add_need(b, 8, PIN, 2000, "card-landed", "crypto-tests", "S", "tests/landed.c",
             "true", 1000, "", 2000000000LL, "Already landed.", "landed.c:1-2");
    add_need(b, 9, PIN, 2000, "card-held", "crypto-tests", "S", "tests/held.c",
             "true", 1000, "", 2000000000LL, "Held by someone.", "held.c:1-2");
    add_need(b, 10, PIN, 2000, "card-good", "crypto-tests", "S", "tests/good.c",
             "true", 1000, "", 2000000000LL, "Fix the good range.", "good.c:1-9");
    {
        char landed[65], held[65], good[65];
        hid(landed, 8);
        hid(held, 9);
        hid(good, 10);
        add_landed(b, 18, landed);
        add_landed_by(b, 20, OTHER, good);
        add_claim(b, 19, OTHER, held, "card-held", 2000);
    }
    board_end(b);
}

static int next_filter(void)
{
    char dir[4096], cfg[4200], board_path[4200];
    struct cboard board;
    struct json_value answer = {0};
    const char *brief;
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_next")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(board_path, sizeof board_path, "%s/board.json", dir);
    security_board(&board);
    TEST_CASE("contrib next ignores unpinned, unfit, finished, and taken jobs") {
        ASSERT(board.ok);
        ASSERT(init_at(cfg, ",\"mode\":\"patch-only-offload\"", &answer));
        ASSERT(run_next(cfg, board_path, board.text, 0, &answer));
        ASSERT(json_get_bool(json_get(json_get(&answer, "data"), "selected")));
        ASSERT_STR_EQ(dstr(&answer, "card_id"), "card-good");
        ASSERT_EQ(dint(&answer, "scanned_needs"), 10);
        ASSERT_EQ(dint(&answer, "rejected_unpinned"), 1);
        ASSERT_EQ(dint(&answer, "rejected_policy"), 5);
        ASSERT_EQ(dint(&answer, "skipped_claimed"), 1);
        ASSERT_EQ(dint(&answer, "skipped_completed"), 2);
        brief = dstr(&answer, "brief_prompt");
        ASSERT(strstr(brief, "card_id: card-good") != NULL);
        ASSERT(strstr(brief, "base_commit: " BASE) != NULL);
        ASSERT(strstr(brief, "owned_paths: tests/good.c") != NULL);
        ASSERT(strstr(brief, "focus_ranges: good.c:1-9") != NULL);
        ASSERT(strstr(brief, "INJECT_UNPINNED_SECRET") == NULL);
        ASSERT(strstr(brief, "Produce a patch against base_commit.") != NULL);
        ASSERT(run_next(cfg, board_path, board.text, 1, &answer));
        ASSERT(!json_get_bool(json_get(json_get(&answer, "data"), "selected")));
        ASSERT_STR_EQ(dstr(&answer, "reason"), "at_concurrency_cap");
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static void rank_board(struct cboard *b)
{
    board_begin(b, 8000);
    add_need(b, 1, PIN, 1000, "card-med", "crypto-tests", "M", "tests/med.c",
             "true", 100, "", 2000000000LL, "Medium work.", "med.c:1-2");
    add_need(b, 2, PIN, 1100, "card-hi", "crypto-tests", "S", "tests/hi.c",
             "true", 9000, "", 2000000000LL, "Small but costly.", "hi.c:1-2");
    add_need(b, 3, PIN, 1800, "card-late", "crypto-tests", "S", "tests/late.c",
             "true", 2000, "", 2000000000LL, "Later small work.", "late.c:1-2");
    add_need(b, 4, PIN, 1200, "card-early", "crypto-tests", "S", "tests/early.c",
             "true", 2000, "", 2000000000LL, "Earlier small work.", "early.c:1-2");
    add_need(b, 5, PIN, 3000, "card-rsvp", "crypto-tests", "L", "tests/rsvp.c",
             "true", 40000, ME, 2000000000LL, "Reserved for us.", "rsvp.c:1-2");
    board_end(b);
}

static int next_rank(void)
{
    char dir[4096], cfg[4200], rank_path[4200], plain_path[4200];
    char open_path[4200], mine_path[4200], open_id[65];
    struct cboard rank, one;
    struct json_value answer = {0};
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_rank")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(rank_path, sizeof rank_path, "%s/rank.json", dir);
    snprintf(plain_path, sizeof plain_path, "%s/plain.json", dir);
    snprintf(open_path, sizeof open_path, "%s/open.json", dir);
    snprintf(mine_path, sizeof mine_path, "%s/mine.json", dir);
    rank_board(&rank);
    TEST_CASE("contrib next prefers a reservation, then S, then fewer tokens") {
        ASSERT(rank.ok);
        ASSERT(init_at(cfg, ",\"mode\":\"patch-only-offload\"", &answer));
        ASSERT(run_next(cfg, rank_path, rank.text, 0, &answer));
        ASSERT_STR_EQ(dstr(&answer, "card_id"), "card-rsvp");
        board_begin(&one, 8000);
        add_need(&one, 1, PIN, 1000, "card-med", "crypto-tests", "M",
                 "tests/med.c", "true", 100, "", 2000000000LL, "Medium work.",
                 "med.c:1-2");
        add_need(&one, 2, PIN, 1100, "card-hi", "crypto-tests", "S", "tests/hi.c",
                 "true", 9000, "", 2000000000LL, "Small but costly.", "hi.c:1-2");
        add_need(&one, 3, PIN, 1800, "card-late", "crypto-tests", "S",
                 "tests/late.c", "true", 2000, "", 2000000000LL, "Later small work.",
                 "late.c:1-2");
        add_need(&one, 4, PIN, 1200, "card-early", "crypto-tests", "S",
                 "tests/early.c", "true", 2000, "", 2000000000LL,
                 "Earlier small work.", "early.c:1-2");
        board_end(&one);
        ASSERT(one.ok);
        ASSERT(run_next(cfg, plain_path, one.text, 0, &answer));
        ASSERT_STR_EQ(dstr(&answer, "card_id"), "card-early");
        board_begin(&one, 5010);
        add_need(&one, 6, PIN, 5000, "card-open", "crypto-tests", "S",
                 "tests/open.c", "true", 1000, "", 2000000000LL, "Still open.",
                 "open.c:1-2");
        hid(open_id, 6);
        add_claim(&one, 16, OTHER, open_id, "card-open", 5000);
        board_end(&one);
        ASSERT(one.ok);
        ASSERT(run_next(cfg, open_path, one.text, 0, &answer));
        ASSERT_STR_EQ(dstr(&answer, "card_id"), "card-open");
        board_begin(&one, 6000);
        add_need(&one, 7, PIN, 5000, "card-mine", "crypto-tests", "S",
                 "tests/mine.c", "true", 1000, "", 2000000000LL, "Our lease.",
                 "mine.c:1-2");
        hid(open_id, 7);
        add_claim(&one, 17, ME, open_id, "card-mine", 5000);
        board_end(&one);
        ASSERT(one.ok);
        ASSERT(run_next(cfg, mine_path, one.text, 0, &answer));
        ASSERT_STR_EQ(dstr(&answer, "card_id"), "card-mine");
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

int test_contrib_init(void)
{
    extern int contrib_autopilot_cases(void);
    extern int contrib_autopilot_cli_cases(void);
    extern int contrib_init_timer_cases(void);
    extern int contrib_init_wintask_cases(void);
    extern int contrib_init_mission_cases(void);
    return init_create() + init_reject() + init_token_refuse() +
           next_filter() + next_rank() + contrib_autopilot_cases() +
           contrib_autopilot_cli_cases() + contrib_init_timer_cases() +
           contrib_init_wintask_cases() + contrib_init_mission_cases();
}
