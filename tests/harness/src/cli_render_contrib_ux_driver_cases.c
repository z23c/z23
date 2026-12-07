/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Human card for the optional drivers rollup on zcl.contrib_me.v1
 * and the WinTask / Source lines on zcl.contrib_init.v1.
 * make t-fast-exact ONLY=cli_render
 */

#include "test/test_core.h"

#include "command/cli_render.h"
#include "command/cli_render_contrib_ux.h"
#include "json/json.h"

#include <string.h>

static const char k_tip[] =
    "Tip: z23 contrib pause | z23 contrib resume | z23 contrib stats\n";

static const char k_pair[] =
    "{\"schema\":\"zcl.contrib_me.v1\",\"fsm_state\":\"executing\","
    "\"drivers\":["
    "{\"driver\":\"grok\",\"runs\":5,\"succeeded\":4,\"failed\":1,"
    "\"yielded\":0,\"tokens\":12400,\"elapsed_s\":9},"
    "{\"driver\":\"opencode\",\"runs\":2,\"succeeded\":2,\"failed\":0,"
    "\"yielded\":0,\"tokens\":500,\"elapsed_s\":3}]}";

static const char k_budget[] =
    "{\"schema\":\"zcl.contrib_me.v1\",\"budget\":{\"allowed\":false,"
    "\"cooldown_s\":120,\"reason\":\"jobs_per_day\","
    "\"engage_circuit_breaker\":true},\"drivers\":["
    "{\"driver\":\"grok\",\"runs\":5,\"succeeded\":4,\"tokens\":12400}]}";

static const char k_bad[] =
    "{\"schema\":\"zcl.contrib_me.v1\",\"drivers\":["
    "null,1,\"x\",{\"runs\":1},{\"driver\":\"\"},"
    "{\"driver\":\"\\n\"},{\"driver\":\"\\u0001\"},"
    "{\"driver\":\"a\\u007fb\"},{\"driver\":12}]}";

static const char k_cap[] =
    "{\"schema\":\"zcl.contrib_me.v1\",\"drivers\":["
    "{\"driver\":\"a\",\"runs\":1,\"succeeded\":1,\"tokens\":0},"
    "{\"driver\":\"\\u0001bad\",\"runs\":9,\"succeeded\":9,\"tokens\":9},"
    "{\"driver\":\"b\",\"runs\":2,\"succeeded\":2,\"tokens\":0},"
    "{\"driver\":\"c\",\"runs\":3,\"succeeded\":0,\"tokens\":0},"
    "{\"driver\":\"d\",\"runs\":4,\"succeeded\":1,\"tokens\":9},"
    "{\"driver\":\"e\",\"runs\":5,\"succeeded\":5,\"tokens\":5000},"
    "{\"driver\":\"f\",\"runs\":6,\"succeeded\":6,\"tokens\":7}]}";

static size_t drv_show(const char *doc, char *out, size_t cap)
{
    struct json_value root;
    struct zcl_cli_render_env env;
    size_t n;
    memset(&env, 0, sizeof env);
    env.human = true;
    env.width = 80;
    env.max_rows = 24;
    if (!json_read(&root, doc, strlen(doc))) {
        json_free(&root);
        return 0;
    }
    n = zcl_cli_render_contrib_ux(&root, "fleet.contrib.me", &env, out, cap);
    json_free(&root);
    return n;
}

static int drv_absent(void)
{
    int failures = 0;
    static const char *docs[] = {
        "{\"schema\":\"zcl.contrib_me.v1\"}",
        "{\"schema\":\"zcl.contrib_me.v1\",\"drivers\":[]}",
        "{\"schema\":\"zcl.contrib_me.v1\",\"drivers\":\"grok\"}",
        "{\"schema\":\"zcl.contrib_me.v1\",\"drivers\":{\"driver\":\"grok\"}}",
        k_bad
    };
    size_t i;
    TEST_CASE("contrib me omits Drivers when the rollup is absent or empty") {
        char out[1024];
        for (i = 0; i < sizeof docs / sizeof docs[0]; i++) {
            ASSERT(drv_show(docs[i], out, sizeof out) > 0);
            ASSERT(strstr(out, "Drivers:") == NULL);
            ASSERT_STR_EQ(out, k_tip);
        }
    } TEST_END
    return failures;
}

static int drv_pair(void)
{
    int failures = 0;
    TEST_CASE("contrib me prints grok and opencode after Live") {
        char out[1024];
        ASSERT(drv_show(k_pair, out, sizeof out) > 0);
        ASSERT_STR_EQ(out,
            "Live: state=executing\n"
            "Drivers: grok 5 (4 ok, 12k tok)  opencode 2 (2 ok, 500 tok)\n"
            "Tip: z23 contrib pause | z23 contrib resume | z23 contrib stats\n");
        ASSERT(drv_show(k_budget, out, sizeof out) > 0);
        ASSERT_STR_EQ(out,
            "Budget: cooldown 120s (jobs_per_day) [circuit breaker]\n"
            "Drivers: grok 5 (4 ok, 12k tok)\n"
            "Tip: z23 contrib pause | z23 contrib resume | z23 contrib stats\n");
    } TEST_END
    return failures;
}

static int drv_scale(void)
{
    int failures = 0;
    TEST_CASE("contrib me token suffix follows the thousand boundary") {
        char out[512];
        ASSERT(drv_show(
            "{\"schema\":\"zcl.contrib_me.v1\",\"drivers\":["
            "{\"driver\":\"codex\",\"runs\":3,\"succeeded\":1,\"tokens\":0}]}",
            out, sizeof out) > 0);
        ASSERT_STR_EQ(out,
            "Drivers: codex 3 (1 ok)\n"
            "Tip: z23 contrib pause | z23 contrib resume | z23 contrib stats\n");
        ASSERT(drv_show(
            "{\"schema\":\"zcl.contrib_me.v1\",\"drivers\":["
            "{\"driver\":\"amy\",\"runs\":1,\"succeeded\":1,\"tokens\":999}]}",
            out, sizeof out) > 0);
        ASSERT(strstr(out, "Drivers: amy 1 (1 ok, 999 tok)\n") == out);
        ASSERT(drv_show(
            "{\"schema\":\"zcl.contrib_me.v1\",\"drivers\":["
            "{\"driver\":\"amy\",\"runs\":1,\"succeeded\":1,\"tokens\":1000}]}",
            out, sizeof out) > 0);
        ASSERT(strstr(out, "Drivers: amy 1 (1 ok, 1k tok)\n") == out);
        ASSERT(drv_show(
            "{\"schema\":\"zcl.contrib_me.v1\",\"drivers\":["
            "{\"driver\":\"amy\",\"runs\":1,\"succeeded\":1,\"tokens\":1999}]}",
            out, sizeof out) > 0);
        ASSERT(strstr(out, "Drivers: amy 1 (1 ok, 1k tok)\n") == out);
    } TEST_END
    return failures;
}

static int drv_cap(void)
{
    int failures = 0;
    TEST_CASE("contrib me caps four drivers and skips a control-char name") {
        char out[1024];
        ASSERT(drv_show(k_cap, out, sizeof out) > 0);
        ASSERT_STR_EQ(out,
            "Drivers: a 1 (1 ok)  b 2 (2 ok)  c 3 (0 ok)  d 4 (1 ok, 9 tok)  +2 more\n"
            "Tip: z23 contrib pause | z23 contrib resume | z23 contrib stats\n");
        ASSERT(strstr(out, "bad") == NULL);
        ASSERT(strstr(out, "e 5") == NULL);
        ASSERT(strstr(out, "f 6") == NULL);
        ASSERT(strstr(out, "Drivers:\n") == NULL);
    } TEST_END
    return failures;
}

static const char k_init_ready[] =
    "Z23 Volunteer Policy Ready\n"
    "Handle: ada\n"
    "Mode: auto\n"
    "Driver: grok\n"
    "Policy: /var/z23/worker.json\n";

static const char k_init_tail[] =
    "Areas: engine\n"
    "Next: z23 contrib probe && z23 contrib me\n";

static const char k_init_bare[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\",\"areas\":[\"engine\"]}";

static const char k_init_empty[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"windows_task_xml_path\":\"\",\"from_node\":false,"
    "\"areas\":[\"engine\"]}";

static const char k_init_text_true[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"windows_task_xml_path\":\"\",\"from_node\":\"true\","
    "\"areas\":[\"engine\"]}";

static const char k_init_task[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"systemd_unit_path\":\"/var/z23/unit.service\","
    "\"systemd_timer_path\":\"/var/z23/unit.timer\","
    "\"launchd_plist_path\":\"/Library/LaunchAgents/z23.plist\","
    "\"windows_task_xml_path\":\"C:\\\\z23\\\\Z23Contrib.xml\","
    "\"areas\":[\"engine\"]}";

static const char k_init_after_timer[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"systemd_unit_path\":\"/var/z23/unit.service\","
    "\"systemd_timer_path\":\"/var/z23/unit.timer\","
    "\"windows_task_xml_path\":\"C:\\\\z23\\\\Z23Contrib.xml\","
    "\"areas\":[\"engine\"]}";

static const char k_init_after_unit[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"systemd_unit_path\":\"/var/z23/unit.service\","
    "\"windows_task_xml_path\":\"C:\\\\z23\\\\t\\u0001ask.xml\\u001b\","
    "\"areas\":[\"engine\"]}";

static const char k_init_source[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"launchd_plist_path\":\"/Library/LaunchAgents/z23.plist\","
    "\"windows_task_xml_path\":\"C:\\\\z23\\\\Z23Contrib.xml\","
    "\"from_node\":true,\"areas\":[\"engine\"]}";

static const char k_init_source_only[] =
    "{\"schema\":\"zcl.contrib_init.v1\",\"handle\":\"ada\","
    "\"mode\":\"auto\",\"driver\":\"grok\","
    "\"config_path\":\"/var/z23/worker.json\","
    "\"from_node\":true,\"areas\":[\"engine\"]}";

static const char k_task_line[] = "WinTask: C:\\z23\\Z23Contrib.xml\n";

static const char k_source_line[] =
    "Source:  local node (--from_node=true)\n";

static size_t init_show(const char *doc, char *out, size_t cap)
{
    struct json_value root;
    struct zcl_cli_render_env env;
    size_t n;
    memset(&env, 0, sizeof env);
    env.human = true;
    env.width = 80;
    env.max_rows = 24;
    if (!json_read(&root, doc, strlen(doc))) {
        json_free(&root);
        return 0;
    }
    n = zcl_cli_render_contrib_ux(&root, "fleet.contrib.init", &env, out, cap);
    json_free(&root);
    return n;
}

static int init_bad(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    for (; *p; ++p)
        if (*p == 0x1b || *p == '\r' || (*p < 0x20 && *p != '\n') || *p > 0x7e)
            return 1;
    return 0;
}

static int init_omit(void)
{
    int failures = 0;
    static const char *docs[] = { k_init_bare, k_init_empty, k_init_text_true };
    size_t i;
    char want[512];
    TEST_CASE("contrib init omits WinTask and Source when unset") {
        char out[1024];
        snprintf(want, sizeof want, "%s%s", k_init_ready, k_init_tail);
        for (i = 0; i < sizeof docs / sizeof docs[0]; i++) {
            ASSERT(init_show(docs[i], out, sizeof out) > 0);
            ASSERT(strstr(out, "WinTask:") == NULL);
            ASSERT(strstr(out, "Source:") == NULL);
            ASSERT_STR_EQ(out, want);
        }
    } TEST_END
    return failures;
}

static int init_task(void)
{
    int failures = 0;
    TEST_CASE("contrib init prints WinTask under Launchd, Timer, or Service") {
        char out[1024];
        ASSERT(init_show(k_init_task, out, sizeof out) > 0);
        ASSERT(!init_bad(out));
        ASSERT(strstr(out,
            "Launchd: /Library/LaunchAgents/z23.plist\n"
            "WinTask: C:\\z23\\Z23Contrib.xml\n"
            "Areas: engine\n") != NULL);
        ASSERT(strstr(out, "Source:") == NULL);
        ASSERT(init_show(k_init_after_timer, out, sizeof out) > 0);
        ASSERT(strstr(out,
            "Service: /var/z23/unit.service\n"
            "Timer: /var/z23/unit.timer\n"
            "WinTask: C:\\z23\\Z23Contrib.xml\n") != NULL);
        ASSERT(strstr(out, "Launchd:") == NULL);
        ASSERT(init_show(k_init_after_unit, out, sizeof out) > 0);
        ASSERT(!init_bad(out));
        ASSERT(strstr(out,
            "Service: /var/z23/unit.service\n"
            "WinTask: C:\\z23\\t?ask.xml?\n") != NULL);
        ASSERT(strstr(out, "Timer:") == NULL);
        ASSERT(strstr(out, "Launchd:") == NULL);
    } TEST_END
    return failures;
}

static int init_source(void)
{
    int failures = 0;
    TEST_CASE("contrib init prints Source only for JSON from_node true") {
        char out[1024];
        char want[512];
        ASSERT(init_show(k_init_source, out, sizeof out) > 0);
        ASSERT(!init_bad(out));
        ASSERT(strstr(out,
            "Launchd: /Library/LaunchAgents/z23.plist\n"
            "WinTask: C:\\z23\\Z23Contrib.xml\n"
            "Source:  local node (--from_node=true)\n"
            "Areas: engine\n") != NULL);
        ASSERT(strstr(out, k_task_line) != NULL);
        ASSERT(strstr(out, k_source_line) != NULL);
        ASSERT(init_show(k_init_source_only, out, sizeof out) > 0);
        snprintf(want, sizeof want, "%s%s%s", k_init_ready, k_source_line,
                 k_init_tail);
        ASSERT_STR_EQ(out, want);
        ASSERT(strstr(out, "WinTask:") == NULL);
    } TEST_END
    return failures;
}

int test_cli_render_contrib_ux_driver_cases(void)
{
    int failures = 0;
    failures += drv_absent();
    failures += drv_pair();
    failures += drv_scale();
    failures += drv_cap();
    failures += init_omit();
    failures += init_task();
    failures += init_source();
    return failures;
}
