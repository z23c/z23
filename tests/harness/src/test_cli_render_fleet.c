/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render_fleet - the `z23 fleet objectives` and `z23 fleet goals`
 * human terminal cards (tools/command/cli_render_fleet.c) and their
 * dispatch wiring in cli_render.c. Pipes stay canonical JSON.
 *
 * make t-fast ONLY=cli_render_fleet
 */

#include "test/test_core.h"

#include "command/cli_render.h"
#include "json/json.h"

#include <string.h>

static const char *const OBJ_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"fleet.objectives\","
    "\"data_schema\":\"zcl.fleet_objectives.v1\",\"data\":{"
    "\"schema\":\"zcl.fleet_objectives.v1\","
    "\"text\":\"TEXT_LEAK\",\"screen\":\"SCREEN_LEAK\",\"objectives\":["
    "{\"id\":\"node_rss_mb\",\"direction\":\"min\",\"target\":200,\"unit\":\"MB\","
    "\"measured\":true,\"value\":100,\"status\":\"met\"},"
    "{\"id\":\"node_tip_lag_blocks\",\"direction\":\"min\",\"target\":0,"
    "\"unit\":\"blocks\",\"measured\":true,\"value\":12,\"status\":\"unmet\"},"
    "{\"id\":\"fresh_node_sync_eta_s\",\"direction\":\"min\",\"target\":60,"
    "\"unit\":\"s\",\"measured\":false,\"status\":\"unmeasured(no node)\"}],"
    "\"next\":{\"id\":\"node_tip_lag_blocks\",\"value\":12,\"target\":0,"
    "\"unit\":\"blocks\",\"gap\":12,\"why\":\"stay near the tip\"}}}";

static const char *const OBJ_MAX_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_objectives.v1\",\"data\":{\"objectives\":[{"
    "\"id\":\"hot\",\"direction\":\"max\",\"target\":100,\"unit\":\"percent\","
    "\"measured\":true,\"value\":150,\"status\":\"met\"}]}}";

static const char *const OBJ_WIDE_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_objectives.v1\",\"data\":{\"objectives\":[{"
    "\"id\":\"abcdefghijklmnopqrstuvwxyz0123456789\",\"direction\":\"min\","
    "\"target\":1,\"unit\":\"u\",\"measured\":true,\"value\":3,"
    "\"status\":\"unmet\"}]}}";

static const char *const OBJ_EMPTY_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"fleet.objectives\","
    "\"data_schema\":\"zcl.fleet_objectives.v1\",\"data\":{\"objectives\":[]}}";

static const char *const GOAL_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"fleet.goals\","
    "\"data_schema\":\"zcl.fleet_goals.v1\",\"data\":{"
    "\"text\":\"TEXT_LEAK\",\"summary\":{\"pass\":1,\"partial\":1,\"fail\":1,"
    "\"unmeasured\":1},\"goals\":["
    "{\"id\":\"G1\",\"grade\":\"pass\",\"title\":\"Quantum-secure tunnel\","
    "\"evidence\":\"bench 12 ms\",\"next\":\"rerun\"},"
    "{\"id\":\"C1\",\"grade\":\"partial\",\"title\":\"Clean install\","
    "\"evidence\":\"one host\",\"next\":\"add host\"},"
    "{\"id\":\"D1\",\"grade\":\"fail\",\"title\":\"Every run is accounted\","
    "\"evidence\":\"\",\"next\":\"write the ledger\"},"
    "{\"id\":\"G7\",\"grade\":\"unmeasured\",\"title\":\"MCP harness\","
    "\"evidence\":\"probe missing\",\"next\":\"add probe\"}]}}";

static const char *const GOAL_EMPTY_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_goals.v1\",\"data\":{"
    "\"summary\":{\"pass\":0,\"partial\":0,\"fail\":0,\"unmeasured\":0},"
    "\"goals\":[]}}";

static const char *const GOAL_INJECT_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_goals.v1\",\"data\":{"
    "\"summary\":{\"pass\":1,\"partial\":0,\"fail\":1,\"unmeasured\":0},"
    "\"goals\":["
    "{\"id\":\"G1\",\"grade\":\"pass\",\"title\":\"pro\\u001bblem\","
    "\"evidence\":\"a\\u001b[31m\\nb\",\"next\":\"ok\"},"
    "{\"id\":\"G2\",\"grade\":\"fail\",\"title\":\"bad\\u0001\\u007fx\","
    "\"evidence\":\"tab\\tspace\",\"next\":\"\"}]}}";

static const char *const ERROR_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":false,\"command\":\"fleet.objectives\","
    "\"data_schema\":\"zcl.fleet_objectives.v1\",\"data\":{\"objectives\":["
    "{\"id\":\"node_rss_mb\",\"status\":\"met\",\"measured\":true,"
    "\"value\":1,\"target\":1,\"unit\":\"MB\"}]}}";

static const char *const BRIEF_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"command\":\"fleet.objectives.brief\","
    "\"data_schema\":\"zcl.work_card.v1\",\"data\":{"
    "\"schema\":\"zcl.work_card.v1\",\"id\":\"node_rss_mb\","
    "\"name\":\"shrink-rss\",\"level\":\"haiku\"}}";

static const char *const OTHER_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"fleet.objectives.value\","
    "\"data_schema\":\"zcl.fleet_objectives_value.v1\",\"data\":{\"rows\":[]}}";

static size_t fleet_card(const char *doc, const char *path, bool human,
                         bool ansi, int width, size_t max_rows, char *out,
                         size_t cap)
{
    struct json_value root;
    struct zcl_cli_render_env e = {
        .human = human, .ansi = ansi, .width = width, .max_rows = max_rows,
    };
    size_t n;
    if (!json_read(&root, doc, strlen(doc)))
        return 0;
    n = zcl_cli_render_fleet(&root, path, &e, out, cap);
    json_free(&root);
    return n;
}

static void fleet_strip_ansi(char *s)
{
    char *r = s;
    char *w = s;
    while (*r) {
        if (*r == '\033' && r[1] == '[') {
            r += 2;
            while (*r && !(*r >= 0x40 && *r <= 0x7e))
                r++;
            if (*r)
                r++;
            continue;
        }
        *w++ = *r++;
    }
    *w = '\0';
}

static int fleet_plain_ascii(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        if (*p != '\n' && (*p < 0x20u || *p > 0x7eu))
            return 0;
        p++;
    }
    return 1;
}

static int fleet_lines_fit(const char *s, int width)
{
    const char *p = s;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        if ((int)n > width)
            return 0;
        if (!nl)
            break;
        p = nl + 1;
    }
    return 1;
}

static int test_obj_cards(void)
{
    int failures = 0;
    static const char want[] =
        "fleet objectives (1 met, 1 open, 1 unmeasured)\n"
        "OK           node_rss_mb  100 MB  target 200 MB  gap -0.500\n"
        "GAP          node_tip_lag_blocks  12 blocks  target 0 blocks  gap 12.000\n"
        "UNMEASURED   fresh_node_sync_eta_s  - s  target 60 s  gap -\n"
        "next: node_tip_lag_blocks  12 blocks vs 0 blocks  gap 12.000  stay near the tip\n";
    static const char maxed[] =
        "fleet objectives (1 met, 0 open)\n"
        "OK           hot  150 percent  target 100 percent  gap -0.500\n";
    static const char wide[] =
        "fleet objectives (0 met, 1 open)\n"
        "GAP          abcdefghijklmnopqrstuvwx...\n";
    static const char empty[] =
        "fleet objectives (0 met, 0 open)\n"
        "no objectives\n";
    char out[4096];
    char via[4096];

    TEST("objectives renders met, gap, color, width, and an empty list") {
        size_t n = fleet_card(OBJ_DOC, "fleet.objectives", true, false, 80, 24,
                              out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        ASSERT(fleet_plain_ascii(out));
        ASSERT(fleet_lines_fit(out, 80));
        ASSERT(strstr(out, "SCREEN_LEAK") == NULL);
        ASSERT(strstr(out, "TEXT_LEAK") == NULL);
        ASSERT(strchr(out, '{') == NULL);

        n = fleet_card(OBJ_DOC, NULL, true, false, 80, 24, via, sizeof(via));
        ASSERT_STR_EQ(via, want);

        n = fleet_card(OBJ_DOC, "fleet.objectives", true, true, 80, 24, out,
                       sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mfleet objectives\033[0m") != NULL);
        ASSERT(strstr(out, "\033[32mOK\033[0m") != NULL);
        ASSERT(strstr(out, "\033[33mGAP\033[0m") != NULL);
        ASSERT(strstr(out, "\033[31mUNMEASURED\033[0m") != NULL);
        fleet_strip_ansi(out);
        ASSERT_STR_EQ(out, want);
        ASSERT(strchr(out, '\033') == NULL);

        n = fleet_card(OBJ_MAX_DOC, "fleet.objectives", true, false, 80, 24,
                       out, sizeof(out));
        ASSERT_STR_EQ(out, maxed);

        n = fleet_card(OBJ_WIDE_DOC, NULL, true, false, 40, 24, out,
                       sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, wide);
        ASSERT(fleet_lines_fit(out, 40));
        ASSERT_EQ(strlen(strchr(out, '\n') + 1), 41u);
        n = fleet_card(OBJ_WIDE_DOC, "fleet.objectives", true, true, 40, 24,
                       out, sizeof(out));
        fleet_strip_ansi(out);
        ASSERT_STR_EQ(out, wide);

        n = fleet_card(OBJ_EMPTY_DOC, "fleet.objectives", true, false, 80, 24,
                       out, sizeof(out));
        ASSERT_STR_EQ(out, empty);
        PASS();
    } _test_next:;
    return failures;
}

static int test_goal_cards(void)
{
    int failures = 0;
    static const char want[] =
        "fleet goals (1 pass, 1 partial, 1 fail, 1 unmeasured)\n"
        "G1    PASS         Quantum-secure tunnel  bench 12 ms\n"
        "C1    PARTIAL      Clean install  one host\n"
        "D1    FAIL         Every run is accounted  write the ledger\n"
        "G7    UNMEASURED   MCP harness  probe missing\n";
    static const char more[] =
        "fleet goals (1 pass, 1 partial, 1 fail, 1 unmeasured)\n"
        "G1    PASS         Quantum-secure tunnel  bench 12 ms\n"
        "C1    PARTIAL      Clean install  one host\n"
        "... (2 more)\n";
    static const char empty[] =
        "fleet goals (0 pass, 0 partial, 0 fail, 0 unmeasured)\n"
        "no goals\n";
    static const char injected[] =
        "fleet goals (1 pass, 0 partial, 1 fail, 0 unmeasured)\n"
        "G1    PASS         pro?blem  a?[31m b\n"
        "G2    FAIL         bad??x  tab space\n";
    char out[4096];

    TEST("goals renders grades, color, a row cap, and sanitized text") {
        size_t n = fleet_card(GOAL_DOC, "fleet.goals", true, false, 80, 24,
                              out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        ASSERT(fleet_plain_ascii(out));
        ASSERT(fleet_lines_fit(out, 80));
        ASSERT(strstr(out, "TEXT_LEAK") == NULL);
        ASSERT(strstr(out, "...") == NULL);

        n = fleet_card(GOAL_DOC, NULL, true, true, 80, 24, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mfleet goals\033[0m") != NULL);
        ASSERT(strstr(out, "\033[32mPASS\033[0m") != NULL);
        ASSERT(strstr(out, "\033[33mPARTIAL\033[0m") != NULL);
        ASSERT(strstr(out, "\033[31mFAIL\033[0m") != NULL);
        ASSERT(strstr(out, "\033[2mUNMEASURED\033[0m") != NULL);
        fleet_strip_ansi(out);
        ASSERT_STR_EQ(out, want);

        n = fleet_card(GOAL_DOC, "fleet.goals", true, false, 80, 2, out,
                       sizeof(out));
        ASSERT_STR_EQ(out, more);

        n = fleet_card(GOAL_DOC, "fleet.goals", true, false, 40, 24, out,
                       sizeof(out));
        ASSERT(n > 0);
        ASSERT(fleet_lines_fit(out, 40));
        ASSERT(strstr(out, "...") != NULL);

        n = fleet_card(GOAL_EMPTY_DOC, "fleet.goals", true, false, 80, 24, out,
                       sizeof(out));
        ASSERT_STR_EQ(out, empty);

        n = fleet_card(GOAL_INJECT_DOC, "fleet.goals", true, false, 80, 24,
                       out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, injected);
        ASSERT(strchr(out, '\033') == NULL);
        ASSERT(strchr(out, '\t') == NULL);
        ASSERT(fleet_plain_ascii(out));
        PASS();
    } _test_next:;
    return failures;
}

static int test_fallthrough(void)
{
    int failures = 0;
    char out[4096];
    char big[64];
    char direct[4096];
    size_t i;

    TEST("errors, the brief, and a short buffer fall through") {
        struct json_value root;
        struct zcl_cli_render_env human = {
            .human = true, .ansi = false, .width = 80, .max_rows = 24,
        };
        struct zcl_cli_render_env machine = human;
        machine.human = false;
        memset(out, 'Q', sizeof(out));
        ASSERT(json_read(&root, OBJ_DOC, strlen(OBJ_DOC)));
        ASSERT(zcl_cli_render_fleet(&root, "fleet.objectives", &machine, out,
                                    sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(out[sizeof(out) - 1] == 'Q');
        ASSERT(zcl_cli_render_fleet(NULL, "fleet.objectives", &human, out,
                                    sizeof(out)) == 0);
        ASSERT(zcl_cli_render_fleet(&root, "fleet.objectives", NULL, out,
                                    sizeof(out)) == 0);
        ASSERT(zcl_cli_render_fleet(&root, "fleet.objectives", &human, NULL,
                                    sizeof(out)) == 0);
        ASSERT(zcl_cli_render_fleet(&root, "fleet.objectives", &human, out,
                                    0) == 0);
        ASSERT(out[0] == 'Q');
        json_free(&root);

        memset(out, 'Q', sizeof(out));
        ASSERT(fleet_card(ERROR_DOC, "fleet.objectives", true, false, 80, 24,
                          out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(fleet_card(BRIEF_DOC, "fleet.objectives.brief", true, false, 80,
                          24, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(out[sizeof(out) - 1] == 'Q');
        ASSERT(fleet_card(OTHER_DOC, "fleet.objectives.value", true, false, 80,
                          24, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(fleet_card(OBJ_DOC, "fleet.objectives", false, false, 80, 24,
                          out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');

        memset(big, 'X', sizeof(big));
        ASSERT(fleet_card(OBJ_DOC, "fleet.objectives", true, false, 80, 24, big,
                          8) == 0);
        ASSERT(big[0] == '\0');
        for (i = 8; i < sizeof(big); i++)
            ASSERT_EQ(big[i], 'X');

        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(OBJ_DOC, strlen(OBJ_DOC), "fleet.objectives",
                                  &human, out, sizeof(out)) > 0);
        ASSERT(fleet_card(OBJ_DOC, "fleet.objectives", true, false, 80, 24,
                          direct, sizeof(direct)) == strlen(out));
        ASSERT_STR_EQ(out, direct);
        ASSERT(strstr(out, "SCREEN_LEAK") == NULL);

        ASSERT(zcl_cli_render_doc(GOAL_DOC, strlen(GOAL_DOC), "fleet.goals",
                                  &human, out, sizeof(out)) > 0);
        ASSERT(fleet_card(GOAL_DOC, "fleet.goals", true, false, 80, 24, direct,
                          sizeof(direct)) == strlen(out));
        ASSERT_STR_EQ(out, direct);

        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(ERROR_DOC, strlen(ERROR_DOC),
                                  "fleet.objectives", &human, out,
                                  sizeof(out)) > 0);
        ASSERT(strstr(out, "error:") != NULL);
        ASSERT(strstr(out, "fleet objectives") == NULL);

        memset(out, 'Q', sizeof(out));
        (void)zcl_cli_render_doc(BRIEF_DOC, strlen(BRIEF_DOC),
                                 "fleet.objectives.brief", &human, out,
                                 sizeof(out));
        ASSERT(strstr(out, "fleet objectives (") == NULL);
        ASSERT(strstr(out, "OK           ") == NULL);

        human.human = false;
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(OBJ_DOC, strlen(OBJ_DOC), "fleet.objectives",
                                  &human, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        PASS();
    } _test_next:;
    return failures;
}

int test_cli_render_fleet(void)
{
    int failures = 0;
    failures += test_obj_cards();
    failures += test_goal_cards();
    failures += test_fallthrough();
    printf("=== cli_render_fleet: %d failures ===\n", failures);
    return failures;
}
