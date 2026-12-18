/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render_work - the `z23 work list` and `z23 work show` human
 * terminal cards (tools/command/cli_render_work.c) and their dispatch
 * wiring in cli_render.c. Pipes stay canonical JSON.
 *
 * make t-fast ONLY=cli_render_work
 */

#include "test/test_core.h"

#include "command/cli_render.h"
#include "json/json.h"

#include <string.h>

static const char *const LIST_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"work.list\","
    "\"data_schema\":\"zcl.work_list.v1\",\"data\":{\"room\":\"work\","
    "\"level\":\"haiku\","
    "\"owner\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
    "\"returned\":2,\"rejected_count\":2,\"cards\":["
    "{\"id\":\"abcdef012345ffffffffffffffffffffffffffffffffffffffffffffffffffff\","
    "\"name\":\"fix-the-thing\",\"level\":\"haiku\",\"state\":\"open\","
    "\"outcome\":\"disk stays fast\"},"
    "{\"id\":\"1111111111112222222222222222222222222222222222222222222222222222\","
    "\"name\":\"other-card\",\"level\":\"sonnet\",\"state\":\"done\","
    "\"outcome\":\"hello world\"}]}}";

static const char *const LIST_WIDTH_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.work_list.v1\",\"data\":{\"returned\":1,\"cards\":[{"
    "\"id\":\"abcdef012345\",\"state\":\"open\",\"level\":\"haiku\","
    "\"name\":\"fix\",\"outcome\":\"abcdefghij\"}]}}";

static const char *const LIST_MORE_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.work_list.v1\",\"data\":{\"returned\":3,\"cards\":["
    "{\"id\":\"aaaaaaaaaaaa\",\"state\":\"open\",\"level\":\"haiku\","
    "\"name\":\"one\",\"outcome\":\"a\"},"
    "{\"id\":\"bbbbbbbbbbbb\",\"state\":\"open\",\"level\":\"haiku\","
    "\"name\":\"two\",\"outcome\":\"b\"},"
    "{\"id\":\"cccccccccccc\",\"state\":\"claimed\",\"level\":\"sonnet\","
    "\"name\":\"three\",\"outcome\":\"c\"}]}}";

static const char *const LIST_EMPTY_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"work.list\","
    "\"data\":{\"returned\":0,\"cards\":[]}}";

static const char *const LIST_INJECT_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.work_list.v1\",\"data\":{\"returned\":1,\"cards\":[{"
    "\"id\":\"abcdef012345\",\"state\":\"open\",\"level\":\"haiku\","
    "\"name\":\"pro\\u001bblem\",\"outcome\":\"a\\u001b[31m\\nb\"}]}}";

static const char *const SHOW_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"work.show\","
    "\"data_schema\":\"zcl.work_show.v1\",\"data\":{"
    "\"id\":\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\","
    "\"state\":\"open\",\"card\":{\"name\":\"fix-the-thing\",\"level\":\"haiku\","
    "\"outcome\":\"Make the thing true.\\nKeep it small.\","
    "\"base\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned\":[\"tools/x.c\"],\"forbidden\":[\"core/\"],"
    "\"contract\":[\"keep it small\"],\"acceptance\":\"make t-fast ONLY=x\","
    "\"stop_if\":[\"base moved\"],\"credit\":\"grok\"}},"
    "\"next\":[{\"command\":\"work.show\",\"reason\":\"read one card\"}]}";

static const char *const SHOW_INJECT_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.work_show.v1\",\"data\":{"
    "\"id\":\"abcdef012345\",\"card\":{\"name\":\"pro\\u001bblem\","
    "\"outcome\":\"a\\u001b[31mb\","
    "\"contract\":[\"bad\\u0001\\u007f\\tline\"]}}}";

static const char *const CATALOG_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"work.list\","
    "\"data_schema\":\"zcl.work_list.v1\",\"data\":{\"source\":\"local_catalog\","
    "\"cards\":[{\"id\":\"sample-starter\",\"difficulty\":\"Beginner\","
    "\"time\":\"20 minutes\",\"summary\":\"Start here\"}]}}";

static const char *const ERROR_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":false,\"command\":\"work.list\","
    "\"data_schema\":\"zcl.work_list.v1\",\"data\":{\"returned\":1,\"cards\":["
    "{\"id\":\"abcdef012345\",\"name\":\"fix\",\"state\":\"open\","
    "\"outcome\":\"nope\"}]}}";

static const char *const WRONG_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"status\","
    "\"data_schema\":\"zcl.work_status.v1\",\"data\":{\"cards\":[]}}";

static size_t work_card(const char *doc, const char *path, bool human,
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
    n = zcl_cli_render_work(&root, path, &e, out, cap);
    json_free(&root);
    return n;
}

/* Strip ANSI CSI sequences (ESC '[' ... final byte 0x40..0x7e) in place. */
static void work_strip_ansi(char *s)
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

static int work_plain_ascii(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;

    while (*p) {
        if (*p != '\n' && (*p < 0x20u || *p > 0x7eu))
            return 0;
        p++;
    }
    return 1;
}

static int test_work_list(void)
{
    int failures = 0;
    static const char want[] =
        "work cards (2)  room work  level haiku  owner 0123456789ab  rejected 2\n"
        "abcdef012345  open  haiku  fix-the-thing  disk stays fast\n"
        "111111111111  done  sonnet  other-card  hello world\n";
    static const char wide[] =
        "work cards (1)\n"
        "abcdef012345  open  haiku  fix  abcde...\n";
    static const char more[] =
        "work cards (3)\n"
        "aaaaaaaaaaaa  open  haiku  one  a\n"
        "... (2 more)\n";
    static const char empty[] =
        "work cards (0)\n"
        "no work cards\n";
    char out[4096];
    char via_schema[4096];

    TEST("work list renders rows, width, color, and an empty board") {
        size_t n = work_card(LIST_DOC, "work.list", true, false, 80, 24, out,
                             sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        ASSERT(work_plain_ascii(out));
        ASSERT(strchr(out, '{') == NULL);
        ASSERT(strstr(out, "abcdef012345f") == NULL);
        ASSERT(strstr(out, "1111111111112") == NULL);

        n = work_card(LIST_DOC, NULL, true, false, 80, 24, via_schema,
                      sizeof(via_schema));
        ASSERT(n == strlen(want));
        ASSERT_STR_EQ(via_schema, want);

        n = work_card(LIST_DOC, "work.list", true, true, 80, 24, out,
                      sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mwork cards\033[0m") != NULL);
        ASSERT(strstr(out, "\033[2mroom work\033[0m") != NULL);
        ASSERT(strstr(out, "\033[2mlevel haiku\033[0m") != NULL);
        ASSERT(strstr(out, "\033[2mowner 0123456789ab\033[0m") != NULL);
        ASSERT(strstr(out, "\033[2mrejected 2\033[0m") != NULL);
        ASSERT(strstr(out, "\033[2mabcdef012345\033[0m  open  ") != NULL);
        ASSERT(strstr(out, "\033[32mdone\033[0m") != NULL);
        work_strip_ansi(out);
        ASSERT_STR_EQ(out, want);
        ASSERT(strchr(out, '\033') == NULL);

        n = work_card(LIST_WIDTH_DOC, "work.list", true, false, 40, 24, out,
                      sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, wide);
        ASSERT_EQ(strlen(strchr(out, '\n') + 1), 41u);

        n = work_card(LIST_WIDTH_DOC, "work.list", true, true, 40, 24, out,
                      sizeof(out));
        ASSERT(n > 0);
        work_strip_ansi(out);
        ASSERT_STR_EQ(out, wide);

        n = work_card(LIST_MORE_DOC, NULL, true, false, 80, 1, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, more);

        n = work_card(LIST_EMPTY_DOC, NULL, true, false, 80, 24, out,
                      sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, empty);

        n = work_card(LIST_INJECT_DOC, "work.list", true, false, 80, 24, out,
                      sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strchr(out, '\033') == NULL);
        ASSERT(strstr(out, "pro?blem  a?[31m b\n") != NULL);
        ASSERT(work_plain_ascii(out));

        struct zcl_cli_render_env e = {
            .human = true, .ansi = false, .width = 80, .max_rows = 24,
        };
        n = zcl_cli_render_doc(LIST_DOC, strlen(LIST_DOC), "work.list", &e,
                               out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        PASS();
    } _test_next:;
    return failures;
}

static int test_work_show(void)
{
    int failures = 0;
    static const char want[] =
        "fix-the-thing  abcdef012345\n"
        "id        abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n"
        "level     haiku\n"
        "status    open\n"
        "author    grok\n"
        "base      0123456789abcdef0123456789abcdef01234567\n"
        "\n"
        "outcome\n"
        "  Make the thing true.\n"
        "  Keep it small.\n"
        "\n"
        "owned\n"
        "  tools/x.c\n"
        "\n"
        "forbidden\n"
        "  core/\n"
        "\n"
        "contract\n"
        "  - keep it small\n"
        "\n"
        "acceptance\n"
        "  make t-fast ONLY=x\n"
        "\n"
        "stop_if\n"
        "  - base moved\n"
        "\n"
        "next\n"
        "  work.show  read one card\n";
    char out[4096];
    char direct[4096];

    TEST("work show renders the card, plain and colored") {
        size_t n = work_card(SHOW_DOC, "work.show", true, false, 80, 24, out,
                             sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        ASSERT(work_plain_ascii(out));
        ASSERT(strchr(out, '\033') == NULL);

        n = work_card(SHOW_DOC, NULL, true, true, 80, 24, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mfix-the-thing\033[0m  "
                           "\033[2mabcdef012345\033[0m\n") != NULL);
        ASSERT(strstr(out, "\033[2mid      \033[0m  "
                           "abcdef0123456789abcdef0123456789"
                           "abcdef0123456789abcdef0123456789\n") != NULL);
        work_strip_ansi(out);
        ASSERT_STR_EQ(out, want);

        n = work_card(SHOW_INJECT_DOC, "work.show", true, false, 80, 24, out,
                      sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strchr(out, '\033') == NULL);
        ASSERT(strstr(out, "pro?blem  abcdef012345\n") != NULL);
        ASSERT(strstr(out, "  a?[31mb\n") != NULL);
        ASSERT(strstr(out, "  - bad?? line\n") != NULL);
        ASSERT(work_plain_ascii(out));

        struct zcl_cli_render_env e = {
            .human = true, .ansi = false, .width = 80, .max_rows = 24,
        };
        n = zcl_cli_render_doc(SHOW_DOC, strlen(SHOW_DOC), "work.show", &e,
                               out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(work_card(SHOW_DOC, "work.show", true, false, 80, 24, direct,
                         sizeof(direct)) == n);
        ASSERT_STR_EQ(out, direct);
        PASS();
    } _test_next:;
    return failures;
}

static int test_work_refusals(void)
{
    int failures = 0;
    char out[4096];
    char big[64];
    size_t i;

    TEST("errors, the starter catalog, and a short buffer fall through") {
        struct json_value root;
        struct zcl_cli_render_env human = {
            .human = true, .ansi = false, .width = 80, .max_rows = 24,
        };
        struct zcl_cli_render_env machine = human;

        machine.human = false;
        memset(out, 'Q', sizeof(out));
        ASSERT(json_read(&root, LIST_DOC, strlen(LIST_DOC)));
        ASSERT(zcl_cli_render_work(&root, "work.list", &machine, out,
                                   sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(out[sizeof(out) - 1] == 'Q');
        ASSERT(zcl_cli_render_work(NULL, "work.list", &human, out,
                                   sizeof(out)) == 0);
        ASSERT(zcl_cli_render_work(&root, "work.list", NULL, out,
                                   sizeof(out)) == 0);
        ASSERT(zcl_cli_render_work(&root, "work.list", &human, NULL,
                                   sizeof(out)) == 0);
        ASSERT(zcl_cli_render_work(&root, "work.list", &human, out, 0) == 0);
        ASSERT(out[0] == 'Q');
        json_free(&root);

        memset(out, 'Q', sizeof(out));
        ASSERT(work_card(WRONG_DOC, "status", true, false, 80, 24, out,
                         sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(work_card(ERROR_DOC, "work.list", true, false, 80, 24, out,
                         sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(out[1] == 'Q');
        ASSERT(work_card(LIST_DOC, "work.list", false, false, 80, 24, out,
                         sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');

        memset(out, 'Q', sizeof(out));
        ASSERT(work_card(CATALOG_DOC, "work.list", true, false, 80, 24, out,
                         sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(out[sizeof(out) - 1] == 'Q');

        memset(big, 'X', sizeof(big));
        ASSERT(work_card(LIST_DOC, "work.list", true, false, 80, 24, big, 8) ==
               0);
        ASSERT(big[0] == '\0');
        for (i = 8; i < sizeof(big); i++)
            ASSERT_EQ(big[i], 'X');

        struct zcl_cli_render_env e = {
            .human = true, .ansi = false, .width = 80, .max_rows = 24,
        };
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(ERROR_DOC, strlen(ERROR_DOC), "work.list",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "error:") != NULL);
        ASSERT(strstr(out, "work cards") == NULL);

        e.human = false;
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(LIST_DOC, strlen(LIST_DOC), "work.list", &e,
                                  out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');

        e.human = true;
        ASSERT(zcl_cli_render_doc(CATALOG_DOC, strlen(CATALOG_DOC), "work.list",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "Starter cards (local catalog)") != NULL);
        ASSERT(strstr(out, "sample-starter") != NULL);
        ASSERT(strstr(out, "Beginner") != NULL);
        ASSERT(strstr(out, "work cards") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

int test_cli_render_work(void)
{
    int failures = 0;

    failures += test_work_list();
    failures += test_work_show();
    failures += test_work_refusals();
    printf("=== cli_render_work: %d failures ===\n", failures);
    return failures;
}
