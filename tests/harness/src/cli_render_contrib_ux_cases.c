/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Human cards for the volunteer contrib schemas, including autopilot.
 * make t-fast-exact ONLY=cli_render
 */

#include "test/test_core.h"

#include "command/cli_render.h"
#include "command/cli_render_contrib_ux.h"
#include "json/json.h"

#include <string.h>

static const char k_probe[] =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{"
    "\"schema\":\"zcl.contrib_probe.v1\","
    "\"os\":\"linux\\u001b[31m\",\"arch\":\"x86_64\","
    "\"cpu_logical_cores\":8,\"ram_total_mb\":8192,\"ram_avail_mb\":1024,"
    "\"disk_free_gb\":40,\"c23_compiler_ok\":true,\"git_ok\":false,"
    "\"make_ok\":true,\"recommended_mode\":\"PATCH_ONLY_OFFLOAD\","
    "\"preferred_driver\":\"codex\",\"drivers\":["
    "{\"id\":\"codex\",\"installed\":true,\"auth_ready\":true,"
    "\"auth_source\":\"env\",\"version\":\"1.2.3\"},"
    "{\"id\":\"grok\",\"installed\":true,\"auth_ready\":false,"
    "\"auth_source\":\"none\",\"version\":\"0.9\"},"
    "{\"id\":\"claude\",\"installed\":false,\"auth_ready\":false,"
    "\"auth_source\":\"\",\"version\":\"\"}"
    "]}}";

static const char k_me[] =
    "{\"schema\":\"zcl.contrib_me.v1\","
    "\"scorecard_ascii\":\"Rank 1\\nHandle ada\\u001b[2J\","
    "\"paused\":true,\"pause_reason\":\"lunch\\u001b\","
    "\"cooldown_s\":15,\"reason\":\"jobs_per_day\"}";

static const char k_me_budget[] =
    "{\"schema\":\"zcl.contrib_me.v1\",\"budget\":{\"allowed\":false,"
    "\"cooldown_s\":120,\"reason\":\"jobs_per_day\","
    "\"engage_circuit_breaker\":true}}";

static const char k_me_live[] =
    "{\"schema\":\"zcl.contrib_me.v1\",\"fsm_state\":\"executing\\u001b[2J\","
    "\"driver\":\"grok\\u0001\",\"compute_mode\":\"full-local\","
    "\"active_card_id\":\"hv-abc\"}";

static const char k_me_counts[] =
    "{\"schema\":\"zcl.contrib_me.v1\",\"preflight_caught_total\":2,"
    "\"consecutive_local_fails\":1}";

static const char k_init[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"patch-only-offload\",\"driver\":\"codex\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"systemd_unit_path\":\"/var/z23/unit.service\","
    "\"areas\":[\"wallet\",\"docs\"]}";

static const char k_init_timer[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\",\"mode\":\"auto\","
    "\"driver\":\"grok\",\"config_path\":\"/var/z23/worker.json\","
    "\"systemd_unit_path\":\"/var/z23/unit.service\","
    "\"systemd_timer_path\":\"/var/z23/unit.timer\",\"areas\":[\"engine\"],"
    "\"launchd_plist_path\":\"/Library/Launch\\u0001Agents/z23.plist\\u001b\"}";

static const char k_init_bare[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"systemd_unit_path\":\"\",\"launchd_plist_path\":\"\",\"areas\":[\"engine\"]}";

static const char k_init_steps[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"systemd_unit_path\":\"\",\"areas\":[\"engine\"],"
    "\"next_steps\":[\"z23 contrib autopilot --dry_run=true\\u001b[31m\","
    "\"z23 contrib me\"]}";

static const char k_init_empty_steps[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"systemd_unit_path\":\"\",\"areas\":[\"engine\"],"
    "\"next_steps\":[]}";

static const char k_auto_dry[] =
    "{\"schema\":\"zcl.contrib_autopilot.v1\",\"dry_run\":true,"
    "\"ticks_run\":2,\"outcome\":\"submitted\\u001b[31m\","
    "\"card_id\":\"card-9\\u001b\",\"driver\":\"grok\\u001b[2J\","
    "\"mode\":\"offload\",\"bundle_path\":\"/var/z23/b\\u001b.bin\","
    "\"bundle_sha256\":\"0123456789abcdefDEAD\",\"reason\":\"dry_run\"}";

static const char k_auto_live[] =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{"
    "\"schema\":\"zcl.contrib_autopilot.v1\",\"ticks_run\":1,"
    "\"outcome\":\"submitted\",\"card_id\":\"card-slice\","
    "\"driver_used\":\"grok\",\"final_state\":\"awaiting_verdict\","
    "\"bundle_path\":\"/var/z23/out.bundle\","
    "\"bundle_sha256\":"
    "\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\","
    "\"reason\":\"submitted\"}}";

static const char k_auto_pause[] =
    "{\"schema\":\"zcl.contrib_autopilot.v1\",\"ticks_run\":1,"
    "\"outcome\":\"paused\",\"final_state\":\"paused\","
    "\"reason\":\"operator\\u001b\"}";

static const char k_auto_hold[] =
    "{\"schema\":\"zcl.contrib_autopilot.v1\",\"paused\":true,"
    "\"ticks_run\":4,\"outcome\":\"submitted\"}";

static const char k_auto_err[] =
    "{\"schema\":\"zcl.contrib_autopilot.v1\",\"ticks_run\":3,"
    "\"outcome\":\"exec_failed\\u001b[31m\","
    "\"error_code\":\"EXEC\\u001b\","
    "\"error_message\":\"blew\\u001b[31m up\"}";

static const char k_auto_tip[] =
    "Tip: z23 contrib me | z23 contrib pause | z23 contrib stats\n";

static const char k_next_hit[] =
    "{\"schema\":\"zcl.contrib_next.v1\",\"selected\":true,"
    "\"card_id\":\"card-9\",\"area\":\"wallet\",\"difficulty\":\"easy\","
    "\"est_tokens\":1200,\"summary\":\"fold the receipt\","
    "\"test_group\":\"cli_render\","
    "\"owned_paths\":[\"tools/command/a.c\",\"tools/command/b.c\"],"
    "\"focus_ranges\":[\"a.c:1-4\"]}";

static const char k_next_found[] =
    "{\"schema\":\"zcl.contrib_next.v1\",\"found\":true,"
    "\"card_id\":\"card-3\",\"area\":\"docs\",\"difficulty\":\"hard\","
    "\"est_tokens\":40,\"summary\":\"write the card\","
    "\"test_group\":\"docs\"}";

static const char k_next_miss[] =
    "{\"schema\":\"zcl.contrib_next.v1\",\"selected\":false,"
    "\"reason\":\"none_open\\u001b\"}";

static const char k_pause[] =
    "{\"schema\":\"zcl.contrib_pause.v1\",\"mode\":\"immediate\","
    "\"reason\":\"stop\\u001bnow\","
    "\"pause_path\":\"/var/z23/PAUSE\"}";

static const char k_resume[] =
    "{\"schema\":\"zcl.contrib_resume.v1\","
    "\"pause_path\":\"/var/z23/PAUSE\"}";

static size_t ux_show(const char *doc, int human, char *out, size_t cap)
{
    struct json_value root;
    struct zcl_cli_render_env env;
    size_t n;
    memset(&env, 0, sizeof env);
    env.human = human ? true : false;
    env.width = 80;
    env.max_rows = 24;
    if (!json_read(&root, doc, strlen(doc))) {
        json_free(&root);
        return 0;
    }
    n = zcl_cli_render_contrib_ux(&root, "fleet.contrib.probe", &env, out, cap);
    json_free(&root);
    return n;
}

static int ux_bad_byte(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    if (!p)
        return 1;
    for (; *p; ++p)
        if (*p == 0x1b || *p == '\r' || (*p < 0x20 && *p != '\n') || *p > 0x7e)
            return 1;
    return 0;
}

static int ux_case_probe(void)
{
    int failures = 0;
    TEST_CASE("contrib probe card sanitizes drivers and names the next step") {
        char out[2048];
        char via[2048];
        struct json_value root;
        struct zcl_cli_render_env env;
        size_t n = ux_show(k_probe, 1, out, sizeof out);
        size_t direct;
        ASSERT(n > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT(strstr(out, "Z23 Volunteer Host & AI Readiness\n") == out);
        ASSERT(strstr(out, "Host: linux?[31m/x86_64 | 8 cores | 1024/8192 MB RAM | 40 GB free\n") != NULL);
        ASSERT(strstr(out, "Tools: C23=yes  git=no  make=yes  Mode=PATCH_ONLY_OFFLOAD\n") != NULL);
        ASSERT(strstr(out, "Driver | Status | Auth | Version\n") != NULL);
        ASSERT(strstr(out, "codex* | [READY] | env | 1.2.3\n") != NULL);
        ASSERT(strstr(out, "grok | [AUTH NEEDED] | none | 0.9\n") != NULL);
        ASSERT(strstr(out, "claude | [not installed] | no | \n") != NULL);
        ASSERT(strstr(out, "Next: z23 contrib init --handle=<name> --pinned_maintainer=<key>\n") != NULL);
        memset(&env, 0, sizeof env);
        env.human = true;
        env.width = 80;
        ASSERT(json_read(&root, k_probe, strlen(k_probe)));
        direct = zcl_cli_render_contrib(&root, "fleet.contrib.probe", &env, via, sizeof via);
        json_free(&root);
        ASSERT(direct == n);
        ASSERT_STR_EQ(via, out);
        ASSERT(zcl_cli_render_doc(k_probe, strlen(k_probe), "fleet.contrib.probe",
                                  &env, via, sizeof via) == n);
        ASSERT_STR_EQ(via, out);
    } TEST_END
    return failures;
}

static int ux_case_me(void)
{
    int failures = 0;
    TEST_CASE("contrib me prints the scorecard, pause, cooldown, and tip") {
        char out[1024];
        size_t n = ux_show(k_me, 1, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT(strstr(out, "Rank 1\nHandle ada?[2J\n") == out);
        ASSERT(strstr(out, "Status: PAUSED (lunch?)\n") != NULL);
        ASSERT(strstr(out, "Budget: cooldown 15s (jobs_per_day)\n") != NULL);
        ASSERT(strstr(out, "Tip: z23 contrib pause | z23 contrib resume | z23 contrib stats\n") != NULL);
        ASSERT(strstr(out, "Live:") == NULL);
        ASSERT(strstr(out, "[circuit breaker]") == NULL);
        n = ux_show("{\"schema\":\"zcl.contrib_me.v1\"}", 1, out, sizeof out);
        ASSERT(strstr(out, "Tip: z23 contrib pause | z23 contrib resume | z23 contrib stats\n") == out);
        ASSERT(n == strlen(out));
        ASSERT(ux_show(k_me_budget, 1, out, sizeof out) > 0);
        ASSERT_STR_EQ(out,
            "Budget: cooldown 120s (jobs_per_day) [circuit breaker]\n"
            "Tip: z23 contrib pause | z23 contrib resume | z23 contrib stats\n");
        ASSERT(ux_show(k_me_live, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT_STR_EQ(out,
            "Live: state=executing?[2J  driver=grok?  mode=full-local  card=hv-abc\n"
            "Tip: z23 contrib pause | z23 contrib resume | z23 contrib stats\n");
        ASSERT(ux_show(k_me_counts, 1, out, sizeof out) > 0);
        ASSERT_STR_EQ(out,
            "Live: preflight=2  fails=1\n"
            "Tip: z23 contrib pause | z23 contrib resume | z23 contrib stats\n");
    } TEST_END
    return failures;
}

static int ux_case_init(void)
{
    int failures = 0;
    TEST_CASE("contrib init shows policy, service, and areas") {
        char out[1024];
        ASSERT(ux_show(k_init, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT(strstr(out, "Z23 Volunteer Policy Ready\n") == out);
        ASSERT(strstr(out, "Handle: ada\n") != NULL);
        ASSERT(strstr(out, "Mode: patch-only-offload\n") != NULL);
        ASSERT(strstr(out, "Driver: codex\n") != NULL);
        ASSERT(strstr(out, "Policy: /var/z23/worker.json\n") != NULL);
        ASSERT(strstr(out, "Service: /var/z23/unit.service\n") != NULL);
        ASSERT(strstr(out, "Timer:") == NULL);
        ASSERT(strstr(out, "Areas: wallet, docs\n") != NULL);
        ASSERT(strstr(out, "Next: z23 contrib probe && z23 contrib me\n") != NULL);
        ASSERT(ux_show(k_init_bare, 1, out, sizeof out) > 0);
        ASSERT(strstr(out, "Service:") == NULL);
        ASSERT(strstr(out, "Timer:") == NULL);
        ASSERT(strstr(out, "Launchd:") == NULL);
        ASSERT(strstr(out, "Areas: engine\n") != NULL);
        ASSERT(strstr(out, "Next: z23 contrib probe && z23 contrib me\n") != NULL);
        ASSERT(ux_show(k_init_empty_steps, 1, out, sizeof out) > 0);
        ASSERT(strstr(out, "Next: z23 contrib probe && z23 contrib me\n") != NULL);
        ASSERT(ux_show(k_init_steps, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT(strstr(out, "Next: z23 contrib autopilot --dry_run=true?[31m\n") != NULL);
        ASSERT(strstr(out, "Next: z23 contrib me\n") != NULL);
        ASSERT(strstr(out, "z23 contrib probe && z23 contrib me") == NULL);
        ASSERT(ux_show(k_init_timer, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT(strstr(out, "Service: /var/z23/unit.service\nTimer: /var/z23/unit.timer\n"
                           "Launchd: /Library/Launch?Agents/z23.plist?\n") != NULL);
    } TEST_END
    return failures;
}

static int ux_case_autopilot(void)
{
    int failures = 0;
    TEST_CASE("contrib autopilot cards cover dry-run, bundle, pause, and errors") {
        char out[1024];
        char via[1024];
        struct json_value root;
        struct zcl_cli_render_env env;
        ASSERT(ux_show(k_auto_dry, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT_STR_EQ(out,
            "Z23 Volunteer Autopilot [DRY RUN]\n"
            "Ticks: 2\n"
            "Card: card-9?\n"
            "Driver: grok?[2J\n"
            "Mode: offload\n"
            "Bundle: /var/z23/b?.bin 0123456789abcdef\n"
            "Detail: dry_run\n"
            "Tip: z23 contrib me | z23 contrib pause | z23 contrib stats\n");
        ASSERT(ux_show(k_auto_live, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT_STR_EQ(out,
            "Z23 Volunteer Autopilot [submitted]\n"
            "Ticks: 1\n"
            "Card: card-slice\n"
            "Driver: grok\n"
            "Mode: awaiting_verdict\n"
            "Bundle: /var/z23/out.bundle abcdef0123456789\n"
            "Detail: submitted\n"
            "Tip: z23 contrib me | z23 contrib pause | z23 contrib stats\n");
        memset(&env, 0, sizeof env);
        env.human = true;
        env.width = 80;
        ASSERT(json_read(&root, k_auto_live, strlen(k_auto_live)));
        ASSERT(zcl_cli_render_contrib(&root, "fleet.contrib.autopilot", &env,
                                      via, sizeof via) == strlen(out));
        ASSERT_STR_EQ(via, out);
        ASSERT(zcl_cli_render_doc(k_auto_live, strlen(k_auto_live),
                                  "fleet.contrib.autopilot", &env, via,
                                  sizeof via) == strlen(out));
        ASSERT_STR_EQ(via, out);
        json_free(&root);
        ASSERT(ux_show(k_auto_pause, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT_STR_EQ(out,
            "Z23 Volunteer Autopilot [PAUSED]\n"
            "Ticks: 1\n"
            "Mode: paused\n"
            "Detail: operator?\n"
            "Tip: z23 contrib me | z23 contrib pause | z23 contrib stats\n");
        ASSERT(ux_show(k_auto_hold, 1, out, sizeof out) > 0);
        ASSERT(strstr(out, "Z23 Volunteer Autopilot [PAUSED]\nTicks: 4\n") == out);
        ASSERT(strstr(out, k_auto_tip) != NULL);
        ASSERT(ux_show(k_auto_err, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT_STR_EQ(out,
            "Z23 Volunteer Autopilot [exec_failed?[31m]\n"
            "Ticks: 3\n"
            "Detail: EXEC?: blew?[31m up\n"
            "Tip: z23 contrib me | z23 contrib pause | z23 contrib stats\n");
        ASSERT(ux_show(k_auto_dry, 1, out, 16) == 0);
        ASSERT(out[0] == '\0');
    } TEST_END
    return failures;
}

static int ux_case_next(void)
{
    int failures = 0;
    TEST_CASE("contrib next shows a selected card and an empty reason") {
        char out[1024];
        ASSERT(ux_show(k_next_hit, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT(strstr(out, "Card: card-9 [wallet, easy, ~1200 tok]\n") == out);
        ASSERT(strstr(out, "Summary: fold the receipt\n") != NULL);
        ASSERT(strstr(out, "Test Group: cli_render\n") != NULL);
        ASSERT(strstr(out, "Owned Paths: tools/command/a.c, tools/command/b.c\n") != NULL);
        ASSERT(strstr(out, "Focus Ranges: a.c:1-4\n") != NULL);
        ASSERT(ux_show(k_next_found, 1, out, sizeof out) > 0);
        ASSERT(strstr(out, "Card: card-3 [docs, hard, ~40 tok]\n") == out);
        ASSERT(strstr(out, "Focus Ranges:") == NULL);
        ASSERT(ux_show(k_next_miss, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT_STR_EQ(out, "No matching volunteer card right now (none_open?).\n");
    } TEST_END
    return failures;
}

static int ux_case_pause(void)
{
    int failures = 0;
    TEST_CASE("contrib pause and resume confirm the sentinel") {
        char out[512];
        ASSERT(ux_show(k_pause, 1, out, sizeof out) > 0);
        ASSERT(!ux_bad_byte(out));
        ASSERT_STR_EQ(out,
            "Z23 Volunteer Autopilot PAUSED (immediate) - reason: stop?now\n"
            "Sentinel: /var/z23/PAUSE\n"
            "Resume: z23 contrib resume\n");
        ASSERT(ux_show(k_resume, 1, out, sizeof out) > 0);
        ASSERT_STR_EQ(out,
            "Z23 Volunteer Autopilot RESUMED\n"
            "Sentinel cleared: /var/z23/PAUSE\n");
        ASSERT(ux_show("{\"schema\":\"zcl.contrib_pause.v1\",\"mode\":\"drain\","
                       "\"reason\":\"later\",\"pause_path\":\"/var/z23/DRAIN\"}",
                       1, out, sizeof out) > 0);
        ASSERT(strstr(out, "PAUSED (drain) - reason: later\n") != NULL);
    } TEST_END
    return failures;
}

static int ux_case_guards(void)
{
    int failures = 0;
    TEST_CASE("contrib ux refuses a short buffer, a machine, and an unknown schema") {
        char buf[64];
        char wide[64];
        struct zcl_cli_render_env env;
        struct json_value root;
        size_t i;
        memset(buf, 'Z', sizeof buf);
        ASSERT(ux_show(k_probe, 1, buf, 16) == 0);
        ASSERT(buf[0] == '\0');
        for (i = 16; i < sizeof buf; i++)
            ASSERT_EQ(buf[i], 'Z');
        memset(wide, 'Q', sizeof wide);
        ASSERT(ux_show(k_probe, 0, wide, sizeof wide) == 0);
        ASSERT(wide[0] == '\0');
        ASSERT(wide[1] == 'Q');
        memset(&env, 0, sizeof env);
        env.human = true;
        env.width = 80;
        {
            const char *unknown = "{\"schema\":\"zcl.not_a_card.v1\"}";
            ASSERT(json_read(&root, unknown, strlen(unknown)));
        }
        memset(wide, 'Q', sizeof wide);
        ASSERT(zcl_cli_render_contrib_ux(&root, "fleet.contrib.probe", &env,
                                         wide, sizeof wide) == 0);
        ASSERT(wide[0] == '\0');
        json_free(&root);
        ASSERT(zcl_cli_render_contrib_ux(&root, "fleet.contrib.probe", NULL,
                                         wide, sizeof wide) == 0);
        ASSERT(zcl_cli_render_contrib_ux(NULL, "fleet.contrib.probe", &env,
                                         wide, sizeof wide) == 0);
        env.human = false;
        memset(wide, 'Q', sizeof wide);
        ASSERT(zcl_cli_render_doc(k_probe, strlen(k_probe), "fleet.contrib.probe",
                                  &env, wide, sizeof wide) == 0);
        ASSERT(wide[0] == 'Q');
    } TEST_END
    return failures;
}

int test_cli_render_contrib_ux_cases(void)
{
    int failures = 0;
    extern int test_cli_render_contrib_ux_driver_cases(void);
    failures += ux_case_probe();
    failures += ux_case_me();
    failures += ux_case_init();
    failures += ux_case_autopilot();
    failures += ux_case_next();
    failures += ux_case_pause();
    failures += ux_case_guards();
    failures += test_cli_render_contrib_ux_driver_cases();
    return failures;
}
