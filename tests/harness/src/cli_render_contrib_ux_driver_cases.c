/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Human card for the optional drivers rollup on zcl.contrib_me.v1.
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

int test_cli_render_contrib_ux_driver_cases(void)
{
    int failures = 0;
    failures += drv_absent();
    failures += drv_pair();
    failures += drv_scale();
    failures += drv_cap();
    return failures;
}
