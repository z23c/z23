/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove contrib init writes a private Windows Task Scheduler XML. */
#include "test/test_core.h"

#include "command/native_contrib_init.h"
#include "config/command_catalog.h"
#include "kernel/command_registry.h"
#include "platform/private_file.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <sys/types.h>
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

static int mode0600(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISREG(st.st_mode) && ((unsigned)st.st_mode & 0777u) == 0600u;
}
#endif

static int wintask_written(void)
{
    char dir[4096], cfg[4200], task[4200], raw[8192], more[4600], again[4600];
    char expect[4300], paste[4300];
    struct json_value answer = {0};
    static const char *bits[] = {
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">",
        "Z23 Volunteer Compute Autopilot",
        "<LogonTrigger>",
        "<Enabled>true</Enabled>",
        "<Interval>PT5M</Interval>",
        "<StopAtDurationEnd>false</StopAtDurationEnd>",
        "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
        "<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>",
        "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
        "<Priority>7</Priority>",
        "<Actions Context=\"Author\">",
        "<Command>z23.exe</Command>"
    };
    size_t n = 0, i;
    int paste_n;
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_wintask")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(task, sizeof task, "%s/autopilot.xml", dir);
    snprintf(expect, sizeof expect, "contrib autopilot --config=%s", cfg);
    TEST_CASE("contrib init writes a private Windows Task Scheduler XML") {
        ASSERT(init_at(cfg, NULL, &answer));
        ASSERT_STR_EQ(dstr(&answer, "windows_task_xml_path"), "");
        ASSERT_EQ(step_count(&answer), 2);
        snprintf(more, sizeof more,
                 ",\"force\":true,\"windows_task_xml_out\":\"%s\"", task);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT_STR_EQ(dstr(&answer, "schema"), "zcl.contrib_init.v1");
        ASSERT_STR_EQ(dstr(&answer, "windows_task_xml_path"), task);
        ASSERT_STR_EQ(dstr(&answer, "systemd_unit_path"), "");
        ASSERT_STR_EQ(dstr(&answer, "systemd_timer_path"), "");
        ASSERT_STR_EQ(dstr(&answer, "launchd_plist_path"), "");
        ASSERT(zcl_contrib_init_read(task, raw, sizeof raw, &n, true));
        ASSERT_EQ(n, strlen(raw));
        for (i = 0; i < sizeof bits / sizeof bits[0]; i++)
            ASSERT(strstr(raw, bits[i]) != NULL);
        ASSERT(strstr(raw, expect) != NULL);
#if !defined(_WIN32)
        ASSERT(mode0600(task));
#endif
        ASSERT_EQ(step_count(&answer), 3);
        paste_n = snprintf(paste, sizeof paste,
                           "schtasks /Create /TN Z23ContribAutopilot /XML %s",
                           task);
        ASSERT(paste_n > 0 && (size_t)paste_n < sizeof paste);
        ASSERT(step_n(&answer, 2) != NULL);
        ASSERT_STR_EQ(step_n(&answer, 2), paste);
        snprintf(again, sizeof again, ",\"windows_task_xml_out\":\"%s\"", task);
        ASSERT(init_at(cfg, again, &answer) == false);
        ASSERT_STR_EQ(err_code(&answer), "EXISTS");
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static int wintask_unsafe(void)
{
    char dir[4096], cfg[4200], unit[4200], timer[4200], plist[4200];
    char badcfg[4200], task[4200], target[4200], link[4200], evil[4200];
    char more[4600];
    struct json_value answer = {0};
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_wintask_bad")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(badcfg, sizeof badcfg, "%s/a<b.json", dir);
    snprintf(unit, sizeof unit, "%s/autopilot.service", dir);
    snprintf(timer, sizeof timer, "%s/autopilot.timer", dir);
    snprintf(plist, sizeof plist, "%s/autopilot.plist", dir);
    snprintf(task, sizeof task, "%s/autopilot.xml", dir);
    snprintf(target, sizeof target, "%s/target.json", dir);
    snprintf(link, sizeof link, "%s/link.xml", dir);
    snprintf(evil, sizeof evil, "%s/e.xml", dir);
    TEST_CASE("unsafe windows task paths fail closed without writing") {
        snprintf(more, sizeof more,
                 ",\"windows_task_xml_out\":\"%s/sub/../e.xml\"", dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        ASSERT(platform_private_path_absent(evil));
        ASSERT(platform_private_path_absent(cfg));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s/t;x.xml\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s/t$x.xml\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s/t x.xml\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s/t<x.xml\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s/t>x.xml\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s/t&x.xml\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s/t'x.xml\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s/t|x.xml\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more,
                 ",\"windows_task_xml_out\":\"%s/t\\u0022x.xml\"", dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s\\\\t.xml\"",
                 dir);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s\"", cfg);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s\"", task);
        ASSERT(refused_at(badcfg, more, "BAD_OUT"));
        ASSERT(platform_private_path_absent(badcfg));
        snprintf(more, sizeof more,
                 ",\"systemd_unit_out\":\"%s\",\"windows_task_xml_out\":\"%s\"",
                 unit, unit);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more,
                 ",\"systemd_timer_out\":\"%s\",\"windows_task_xml_out\":\"%s\"",
                 timer, timer);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        snprintf(more, sizeof more,
                 ",\"launchd_plist_out\":\"%s\",\"windows_task_xml_out\":\"%s\"",
                 plist, plist);
        ASSERT(refused_at(cfg, more, "BAD_OUT"));
        ASSERT(platform_private_path_absent(cfg));
        ASSERT(platform_private_path_absent(unit));
        ASSERT(platform_private_path_absent(timer));
        ASSERT(platform_private_path_absent(plist));
        ASSERT(platform_private_path_absent(task));
#if !defined(_WIN32)
        char raw[8192];
        size_t n = 0;
        ASSERT(put_sentinel(target, "sentinel\n"));
        ASSERT(symlink(target, link) == 0);
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s\"", link);
        ASSERT(refused_at(cfg, more, "EXISTS"));
        snprintf(more, sizeof more,
                 ",\"force\":true,\"windows_task_xml_out\":\"%s\"", link);
        ASSERT(refused_at(cfg, more, "WRITE_FAILED"));
        ASSERT(!zcl_contrib_init_read(link, raw, sizeof raw, &n, false));
        ASSERT(zcl_contrib_init_read(target, raw, sizeof raw, &n, true));
        ASSERT_STR_EQ(raw, "sentinel\n");
        ASSERT(platform_private_path_absent(cfg));
#endif
        snprintf(more, sizeof more, ",\"windows_task_xml_out\":\"%s\"", task);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT_STR_EQ(dstr(&answer, "windows_task_xml_path"), task);
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static bool data_flag(const struct json_value *answer, bool *out)
{
    const struct json_value *v = json_get(json_get(answer, "data"), "from_node");
    if (!v || v->type != JSON_BOOL) return false;
    *out = v->val.b;
    return true;
}

static bool loaded(const char *path, char *raw, size_t cap)
{
    size_t n = 0;
    if (!zcl_contrib_init_read(path, raw, cap, &n, true)) return false;
    return n == strlen(raw);
}

static int from_node_templates(void)
{
    char dir[4096], cfg[4200], unit[4200], plist[4200], task[4200];
    char raw[8192], more[4600], expect[4600];
    struct json_value answer = {0};
    bool flag = true;
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_from_node")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(unit, sizeof unit, "%s/autopilot.service", dir);
    snprintf(plist, sizeof plist, "%s/autopilot.plist", dir);
    snprintf(task, sizeof task, "%s/autopilot.xml", dir);
    TEST_CASE("omitted and false from_node leave every template unchanged") {
        snprintf(more, sizeof more,
                 ",\"systemd_unit_out\":\"%s\",\"launchd_plist_out\":\"%s\","
                 "\"windows_task_xml_out\":\"%s\"",
                 unit, plist, task);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT(data_flag(&answer, &flag));
        ASSERT(flag == false);
        ASSERT(strstr(step_n(&answer, 0), "--from_node=true") == NULL);
        ASSERT(strstr(step_n(&answer, 0), "--board_file=<board.json>") != NULL);
        ASSERT(loaded(unit, raw, sizeof raw));
        ASSERT(strstr(raw, "--from_node=true") == NULL);
        ASSERT(strstr(raw, "--board_file=%h/.local/state/z23/contrib/board.json") != NULL);
        ASSERT(loaded(plist, raw, sizeof raw));
        ASSERT(strstr(raw, "--from_node=true") == NULL);
        ASSERT(strstr(raw, "<string>--config=") != NULL);
        ASSERT(loaded(task, raw, sizeof raw));
        ASSERT(strstr(raw, "--from_node=true") == NULL);
        snprintf(expect, sizeof expect, "contrib autopilot --config=%s", cfg);
        ASSERT(strstr(raw, expect) != NULL);
        snprintf(more, sizeof more,
                 ",\"force\":true,\"from_node\":false,"
                 "\"systemd_unit_out\":\"%s\",\"launchd_plist_out\":\"%s\","
                 "\"windows_task_xml_out\":\"%s\"",
                 unit, plist, task);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT(data_flag(&answer, &flag));
        ASSERT(flag == false);
        ASSERT(loaded(unit, raw, sizeof raw));
        ASSERT(strstr(raw, "--from_node=true") == NULL);
        ASSERT(loaded(plist, raw, sizeof raw));
        ASSERT(strstr(raw, "--from_node=true") == NULL);
        ASSERT(loaded(task, raw, sizeof raw));
        ASSERT(strstr(raw, "--from_node=true") == NULL);
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static int from_node_on(void)
{
    char dir[4096], cfg[4200], unit[4200], plist[4200], task[4200];
    char raw[8192], more[4600], expect[4600];
    struct json_value answer = {0};
    bool flag = false;
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_from_node_on")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(unit, sizeof unit, "%s/autopilot.service", dir);
    snprintf(plist, sizeof plist, "%s/autopilot.plist", dir);
    snprintf(task, sizeof task, "%s/autopilot.xml", dir);
    TEST_CASE("from_node=true stamps every autopilot command") {
        snprintf(more, sizeof more,
                 ",\"from_node\":true,"
                 "\"systemd_unit_out\":\"%s\",\"launchd_plist_out\":\"%s\","
                 "\"windows_task_xml_out\":\"%s\"",
                 unit, plist, task);
        ASSERT(init_at(cfg, more, &answer));
        ASSERT(data_flag(&answer, &flag));
        ASSERT(flag == true);
        ASSERT(strstr(step_n(&answer, 0), "--from_node=true") != NULL);
        ASSERT(strstr(step_n(&answer, 0), "board.json") == NULL);
        ASSERT(strstr(step_n(&answer, 0), "--repo_root=.") != NULL);
        ASSERT(strstr(step_n(&answer, 0), "--dry_run=true") != NULL);
        ASSERT(loaded(unit, raw, sizeof raw));
        snprintf(expect, sizeof expect,
                 "ExecStart=/usr/bin/env z23 contrib autopilot --config=%s"
                 " --from_node=true --repo_root=%%h/z23",
                 cfg);
        ASSERT(strstr(raw, expect) != NULL);
        ASSERT(strstr(raw, "--board_file=") == NULL);
        ASSERT(loaded(plist, raw, sizeof raw));
        snprintf(expect, sizeof expect,
                 "<string>--config=%s</string>\n"
                 "    <string>--from_node=true</string>",
                 cfg);
        ASSERT(strstr(raw, expect) != NULL);
        ASSERT(loaded(task, raw, sizeof raw));
        snprintf(expect, sizeof expect,
                 "<Arguments>contrib autopilot --config=%s"
                 " --from_node=true</Arguments>",
                 cfg);
        ASSERT(strstr(raw, expect) != NULL);
    } TEST_END
    json_free(&answer);
    test_rm_rf(dir);
    return failures;
}

static int from_node_refuse(void)
{
    char dir[4096], cfg[4200], unit[4200], plist[4200], task[4200], more[4600];
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "contrib_from_node_bad")) return 1;
    snprintf(cfg, sizeof cfg, "%s/worker.json", dir);
    snprintf(unit, sizeof unit, "%s/autopilot.service", dir);
    snprintf(plist, sizeof plist, "%s/autopilot.plist", dir);
    snprintf(task, sizeof task, "%s/autopilot.xml", dir);
    TEST_CASE("a non-boolean from_node writes nothing") {
        snprintf(more, sizeof more,
                 ",\"from_node\":\"yes\",\"systemd_unit_out\":\"%s\","
                 "\"launchd_plist_out\":\"%s\",\"windows_task_xml_out\":\"%s\"",
                 unit, plist, task);
        ASSERT(refused_at(cfg, more, "INVALID_INPUT"));
        ASSERT(platform_private_path_absent(cfg));
        ASSERT(platform_private_path_absent(unit));
        ASSERT(platform_private_path_absent(plist));
        ASSERT(platform_private_path_absent(task));
        snprintf(more, sizeof more,
                 ",\"from_node\":1,\"systemd_unit_out\":\"%s\","
                 "\"launchd_plist_out\":\"%s\",\"windows_task_xml_out\":\"%s\"",
                 unit, plist, task);
        ASSERT(refused_at(cfg, more, "INVALID_INPUT"));
        ASSERT(platform_private_path_absent(cfg));
        ASSERT(platform_private_path_absent(unit));
        ASSERT(platform_private_path_absent(plist));
        ASSERT(platform_private_path_absent(task));
    } TEST_END
    test_rm_rf(dir);
    return failures;
}

int contrib_init_wintask_cases(void)
{
    return wintask_written() + wintask_unsafe() + from_node_templates() +
           from_node_on() + from_node_refuse();
}
