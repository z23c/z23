/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove contrib init writes a private timer and a LaunchAgent. */
#include "test/test_core.h"

#include "command/native_contrib_init.h"
#include "config/command_catalog.h"
#include "kernel/command_registry.h"
#include "platform/private_file.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

#define PIN "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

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

static bool refused_at(const char *out, const char *more, const char *code)
{
    struct json_value answer = {0};
    bool refused = !init_at(out, more, &answer);
    if (refused) refused = strcmp(err_code(&answer), code) == 0;
    json_free(&answer);
    return refused;
}

#if !defined(_WIN32)
static bool put_sentinel(const char *path, const char *text)
{
    char resolved[4096];
    bool occupied = false;
    return zcl_contrib_init_write(path, text, strlen(text), true, &occupied,
                                  resolved, sizeof resolved);
}
#endif

static int timer_with_unit(void)
{
    char dir[4096], cfg[4200], unit[4200], timer[4200], raw[8192], more[4600];
    struct json_value answer = {0};
    static const char *timer_bits[] = {
        "[Unit]",
        "Description=Z23 Volunteer Compute Autopilot Timer",
        "[Timer]",
        "OnBootSec=2m",
        "OnUnitActiveSec=5m",
        "RandomizedDelaySec=60s",
        "Persistent=true",
        "Unit=autopilot.service",
        "[Install]",
        "WantedBy=timers.target"
    };
    size_t n = 0, i;
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_timer")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(unit, sizeof unit, "%s/autopilot.service", dir);
    snprintf(timer, sizeof timer, "%s/autopilot.timer", dir);
    TEST_CASE("contrib init writes a hardened private timer beside the unit") {
        snprintf(more, sizeof more,
                 ",\"systemd_unit_out\":\"%s\",\"systemd_timer_out\":\"%s\"",
                 unit, timer);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT_STR_EQ(dstr(&answer, "schema"), "zcl.contrib_init.v1");
        ASSERT_STR_EQ(dstr(&answer, "systemd_unit_path"), unit);
        ASSERT_STR_EQ(dstr(&answer, "systemd_timer_path"), timer);
        ASSERT_STR_EQ(dstr(&answer, "launchd_plist_path"), "");
        ASSERT(zcl_contrib_init_read(timer, raw, sizeof raw, &n, true));
        ASSERT_EQ(n, strlen(raw));
        for (i = 0; i < sizeof timer_bits / sizeof timer_bits[0]; i++)
            ASSERT(strstr(raw, timer_bits[i]) != NULL);
        ASSERT(strstr(raw, "z23 contrib autopilot") == NULL);
        ASSERT(zcl_contrib_init_read(unit, raw, sizeof raw, &n, true));
        ASSERT(strstr(raw, "ExecStart=") != NULL);
        ASSERT_EQ(step_count(&answer), 4);
        ASSERT(strstr(step_n(&answer, 3), "systemctl --user daemon-reload") != NULL);
        ASSERT(strstr(step_n(&answer, 3), "systemctl --user enable --now "
                                         "autopilot.timer") != NULL);
        ASSERT(init_at(cfg, more, &answer) == false);
        ASSERT_STR_EQ(err_code(&answer), "EXISTS");
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static int timer_default_service(void)
{
    char dir[4096], cfg[4200], timer[4200], raw[8192], more[4600];
    struct json_value answer = {0};
    size_t n = 0;
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_timer_only")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(timer, sizeof timer, "%s/autopilot.timer", dir);
    TEST_CASE("a timer without a unit defaults to the autopilot service") {
        snprintf(more, sizeof more, ",\"systemd_timer_out\":\"%s\"", timer);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT_STR_EQ(dstr(&answer, "systemd_unit_path"), "");
        ASSERT_STR_EQ(dstr(&answer, "systemd_timer_path"), timer);
        ASSERT(zcl_contrib_init_read(timer, raw, sizeof raw, &n, true));
        ASSERT(strstr(raw, "Unit=z23-contrib-autopilot.service") != NULL);
        ASSERT(strstr(raw, "Unit=autopilot.service") == NULL);
        ASSERT_EQ(step_count(&answer), 3);
        ASSERT(strstr(step_n(&answer, 2), "systemctl --user daemon-reload") != NULL);
        ASSERT(strstr(step_n(&answer, 2),
                      "systemctl --user enable --now autopilot.timer") != NULL);
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static int timer_service_names(void)
{
    char dir[4096], cfg[4200], cfg3[4200];
    char timer2[4200], timer3[4200], raw[8192], more[4600];
    struct json_value answer = {0};
    size_t n = 0;
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_timer_name")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(cfg3, sizeof cfg3, "%s/worker3.json", dir);
    snprintf(timer2, sizeof timer2, "%s/autopilot2.timer", dir);
    snprintf(timer3, sizeof timer3, "%s/autopilot3.timer", dir);
    TEST_CASE("a unit basename is the timer service name only for .service") {
        snprintf(more, sizeof more,
                 ",\"systemd_unit_out\":\"%s/autopilot.svc\","
                 "\"systemd_timer_out\":\"%s\"",
                 dir, timer2);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT(zcl_contrib_init_read(timer2, raw, sizeof raw, &n, true));
        ASSERT(strstr(raw, "Unit=z23-contrib-autopilot.service") != NULL);
        snprintf(more, sizeof more,
                 ",\"systemd_unit_out\":\"%s/nightly.service\","
                 "\"systemd_timer_out\":\"%s\"",
                 dir, timer3);
        ASSERT(init_at(cfg3, more, &answer));
        ASSERT(zcl_contrib_init_read(timer3, raw, sizeof raw, &n, true));
        ASSERT(strstr(raw, "Unit=nightly.service") != NULL);
        ASSERT(strstr(raw, "Unit=z23-contrib-autopilot.service") == NULL);
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static int timer_unsafe_paths(void)
{
    char dir[4096], cfg[4200], unit[4200], timer[4200], target[4200];
    char link[4200], evil[4200], more[4600];
    struct json_value answer = {0};
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_timer_bad")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(unit, sizeof unit, "%s/autopilot.service", dir);
    snprintf(timer, sizeof timer, "%s/autopilot.timer", dir);
    snprintf(target, sizeof target, "%s/target.json", dir);
    snprintf(link, sizeof link, "%s/link.timer", dir);
    snprintf(evil, sizeof evil, "%s/e.timer", dir);
    TEST_CASE("unsafe timer paths fail closed without writing any file") {
        snprintf(more, sizeof more, ",\"systemd_timer_out\":\"%s/sub/../e.timer\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        ASSERT(platform_private_path_absent(evil));
        snprintf(more, sizeof more, ",\"systemd_timer_out\":\"%s/unit;x.timer\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"systemd_timer_out\":\"%s/unit$x.timer\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"systemd_timer_out\":\"%s/unit x.timer\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"systemd_timer_out\":\"%s\"", cfg);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more,
                 ",\"systemd_unit_out\":\"%s\",\"systemd_timer_out\":\"%s\"",
                 unit, unit);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        ASSERT(platform_private_path_absent(cfg));
        ASSERT(platform_private_path_absent(unit));
#if !defined(_WIN32)
        char raw[8192];
        size_t n = 0;
        ASSERT(put_sentinel(target, "sentinel\n"));
        ASSERT(symlink(target, link) == 0);
        snprintf(more, sizeof more, ",\"systemd_timer_out\":\"%s\"", link);
        ASSERT(refused_at(cfg, more, "EXISTS"));
        snprintf(more, sizeof more,
                 ",\"force\":true,\"systemd_timer_out\":\"%s\"", link);
        ASSERT(refused_at(cfg, more, "WRITE_FAILED"));
        ASSERT(!zcl_contrib_init_read(link, raw, sizeof raw, &n, false));
        ASSERT(zcl_contrib_init_read(target, raw, sizeof raw, &n, true));
        ASSERT_STR_EQ(raw, "sentinel\n");
#endif
        snprintf(more, sizeof more,
                 ",\"systemd_unit_out\":\"%s\",\"systemd_timer_out\":\"%s\"",
                 unit, timer);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT_STR_EQ(dstr(&answer, "systemd_timer_path"), timer);
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static int plist_written(void)
{
    char dir[4096], cfg[4200], plist[4200], raw[8192], more[4600], again[4600];
    char expect[4300];
    struct json_value answer = {0};
    static const char *bits[] = {
        "com.z23.contrib.autopilot", "StartInterval", "<integer>300</integer>",
        "LowPriorityIO", "Nice", "<integer>15</integer>", "RunAtLoad",
        "<true/>", "ProgramArguments"
    };
    size_t n = 0, i;
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_plist")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(plist, sizeof plist, "%s/autopilot.plist", dir);
    snprintf(expect, sizeof expect, "--config=%s", cfg);
    TEST_CASE("contrib init writes a private LaunchAgent plist") {
        ASSERT(init_at(cfg, NULL, &answer));
        ASSERT_STR_EQ(dstr(&answer, "launchd_plist_path"), "");
        ASSERT_EQ(step_count(&answer), 2);
        snprintf(more, sizeof more, ",\"force\":true,\"launchd_plist_out\":\"%s\"",
                 plist);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT_STR_EQ(dstr(&answer, "schema"), "zcl.contrib_init.v1");
        ASSERT_STR_EQ(dstr(&answer, "launchd_plist_path"), plist);
        ASSERT_STR_EQ(dstr(&answer, "systemd_unit_path"), "");
        ASSERT_STR_EQ(dstr(&answer, "systemd_timer_path"), "");
        ASSERT(zcl_contrib_init_read(plist, raw, sizeof raw, &n, true));
        ASSERT_EQ(n, strlen(raw));
        for (i = 0; i < sizeof bits / sizeof bits[0]; i++)
            ASSERT(strstr(raw, bits[i]) != NULL);
        ASSERT(strstr(raw, expect) != NULL);
        ASSERT(strstr(raw, "z23") != NULL);
        ASSERT_EQ(step_count(&answer), 3);
        ASSERT(strstr(step_n(&answer, 2), "launchctl load -w ") != NULL);
        ASSERT(strstr(step_n(&answer, 2), plist) != NULL);
        snprintf(again, sizeof again, ",\"launchd_plist_out\":\"%s\"", plist);
        ASSERT(init_at(cfg, again, &answer) == false);
        ASSERT_STR_EQ(err_code(&answer), "EXISTS");
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static int plist_unsafe(void)
{
    char dir[4096], cfg[4200], unit[4200], timer[4200], plist[4200];
    char badcfg[4200], target[4200], link[4200], evil[4200];
    char more[4600];
    struct json_value answer = {0};
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_plist_bad")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(badcfg, sizeof badcfg, "%s/a<b.json", dir);
    snprintf(unit, sizeof unit, "%s/autopilot.service", dir);
    snprintf(timer, sizeof timer, "%s/autopilot.timer", dir);
    snprintf(plist, sizeof plist, "%s/autopilot.plist", dir);
    snprintf(target, sizeof target, "%s/target.json", dir);
    snprintf(link, sizeof link, "%s/link.plist", dir);
    snprintf(evil, sizeof evil, "%s/e.plist", dir);
    TEST_CASE("unsafe launchd plist paths fail closed without writing") {
        snprintf(more, sizeof more, ",\"launchd_plist_out\":\"%s/sub/../e.plist\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        ASSERT(platform_private_path_absent(evil));
        ASSERT(platform_private_path_absent(cfg));
        snprintf(more, sizeof more, ",\"launchd_plist_out\":\"%s/unit;x.plist\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"launchd_plist_out\":\"%s/unit$x.plist\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"launchd_plist_out\":\"%s/unit x.plist\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"launchd_plist_out\":\"%s/unit<x.plist\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"launchd_plist_out\":\"%s\"", plist);
        ASSERT(refused_at(badcfg, more, "BAD_OUT"));
        ASSERT(platform_private_path_absent(badcfg));
        ASSERT(platform_private_path_absent(plist));
        snprintf(more, sizeof more, ",\"launchd_plist_out\":\"%s\"", cfg);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more,
                 ",\"systemd_unit_out\":\"%s\",\"launchd_plist_out\":\"%s\"",
                 unit, unit);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more,
                 ",\"systemd_timer_out\":\"%s\",\"launchd_plist_out\":\"%s\"",
                 timer, timer);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        ASSERT(platform_private_path_absent(cfg));
        ASSERT(platform_private_path_absent(unit));
        ASSERT(platform_private_path_absent(timer));
#if !defined(_WIN32)
        char raw[8192];
        size_t n = 0;
        ASSERT(put_sentinel(target, "sentinel\n"));
        ASSERT(symlink(target, link) == 0);
        snprintf(more, sizeof more, ",\"launchd_plist_out\":\"%s\"", link);
        ASSERT(refused_at(cfg, more, "EXISTS"));
        snprintf(more, sizeof more,
                 ",\"force\":true,\"launchd_plist_out\":\"%s\"", link);
        ASSERT(refused_at(cfg, more, "WRITE_FAILED"));
        ASSERT(!zcl_contrib_init_read(link, raw, sizeof raw, &n, false));
        ASSERT(zcl_contrib_init_read(target, raw, sizeof raw, &n, true));
        ASSERT_STR_EQ(raw, "sentinel\n");
        ASSERT(platform_private_path_absent(cfg));
#endif
        snprintf(more, sizeof more, ",\"launchd_plist_out\":\"%s\"", plist);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT_STR_EQ(dstr(&answer, "launchd_plist_path"), plist);
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

int contrib_init_timer_cases(void)
{
    return timer_with_unit() + timer_default_service() + timer_service_names() +
           timer_unsafe_paths() + plist_written() + plist_unsafe();
}
