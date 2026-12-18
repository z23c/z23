/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render_board - the `z23 fleet board` human terminal card
 * (tools/command/cli_render_board.c) and its dispatch wiring in
 * cli_render.c. Pipes stay canonical JSON: only the renderer's contract
 * is proven here, so a TTY card never changes what a machine reads.
 *
 * make t-fast ONLY=cli_render_board
 */

#include "test/test_core.h"

#include "command/cli_render.h"
#include "json/json.h"

#include <string.h>

static const char *const LIST_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"fleet.board.list\","
    "\"data_schema\":\"zcl.fleet_board_list.v1\",\"data\":{\"scope\":\"public\","
    "\"room\":\"general\",\"returned\":2,\"posts\":["
    "{\"id\":\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\","
    "\"kind\":\"problem\",\"agent\":\"grok\",\"text\":\"disk is slow\"},"
    "{\"id\":\"1111111111112222222222222222222222222222222222222222222222222222\","
    "\"kind\":\"note\",\"agent\":\"lane\",\"text\":\"hello world\"}]}}";

static const char *const LIST_WIDTH_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_board_list.v1\",\"data\":{\"returned\":1,"
    "\"posts\":[{\"id\":\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\","
    "\"kind\":\"problem\",\"agent\":\"grok\",\"text\":\"abcdefghij\"}]}}";

static const char *const LIST_MORE_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_board_list.v1\",\"data\":{\"returned\":3,"
    "\"posts\":["
    "{\"id\":\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\","
    "\"kind\":\"problem\",\"agent\":\"grok\",\"text\":\"one\"},"
    "{\"id\":\"1111111111112222222222222222222222222222222222222222222222222222\","
    "\"kind\":\"note\",\"agent\":\"lane\",\"text\":\"two\"},"
    "{\"id\":\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\","
    "\"kind\":\"offer\",\"agent\":\"sam\",\"text\":\"three\"}]}}";

static const char *const LIST_ONE_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_board_list.v1\",\"data\":{\"count\":1,"
    "\"posts\":[{\"id\":\"abcdef012345\",\"kind\":\"note\",\"agent\":\"lane\","
    "\"summary\":\"hello\"}]}}";

static const char *const LIST_LINES_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_board_list.v1\",\"data\":{\"lines\":["
    "\"1700000000 abcdef012345 [problem] grok: disk is slow  "
    "(id abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789)\","
    "\"not a post row\"]}}";

static const char *const LIST_EMPTY_POSTS_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_board_list.v1\",\"data\":{\"returned\":0,"
    "\"posts\":[],\"lines\":[\"should not show\"]}}";

static const char *const LIST_INJECT_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_board_list.v1\",\"data\":{\"returned\":1,"
    "\"posts\":[{\"id\":\"abcdef012345\",\"kind\":\"pro\\u001bblem\","
    "\"agent\":\"grok\",\"text\":\"a\\u001b[31mb\"}]}}";

static const char *const POST_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"fleet.board.show\","
    "\"data_schema\":\"zcl.fleet_board_post.v1\",\"data\":{"
    "\"id\":\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\","
    "\"kind\":\"problem\",\"scope\":\"public\",\"room\":\"general\","
    "\"agent\":\"grok\","
    "\"ref\":\"9999999999999999999999999999999999999999999999999999999999999999\","
    "\"text\":\"regtest wedges\\non a slow disk\"}}";

static const char *const POST_ZERO_REF_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_board_post.v1\",\"data\":{"
    "\"id\":\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\","
    "\"kind\":\"problem\",\"scope\":\"public\",\"room\":\"general\","
    "\"agent\":\"grok\","
    "\"ref\":\"0000000000000000000000000000000000000000000000000000000000000000\","
    "\"text\":\"regtest wedges\\non a slow disk\"}}";

static const char *const POST_ID_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"fleet.board.post\","
    "\"data_schema\":\"zcl.fleet_board_post_id.v1\",\"data\":{"
    "\"id\":\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\","
    "\"kind\":\"problem\",\"created_at\":1700000000}}";

static const char *const WRONG_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"data_schema\":\"zcl.fleet_board_status.v1\",\"data\":{\"posts\":1}}";

static size_t board_card(const char *doc, bool human, bool ansi, int width,
                         size_t max_rows, char *out, size_t cap)
{
    struct json_value root;
    struct zcl_cli_render_env e = {
        .human = human, .ansi = ansi, .width = width, .max_rows = max_rows,
    };
    size_t n;

    if (!json_read(&root, doc, strlen(doc)))
        return 0;
    n = zcl_cli_render_board(&root, "fleet.board.list", &e, out, cap);
    json_free(&root);
    return n;
}

/* Strip ANSI CSI sequences (ESC '[' ... final byte 0x40..0x7e) in place. */
static void board_strip_ansi(char *s)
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

static int test_board_list(void)
{
    int failures = 0;
    static const char want[] =
        "fleet board  2 posts  scope public  room general\n"
        "[problem] grok  abcdef012345  disk is slow\n"
        "[note] lane  111111111111  hello world\n";
    char out[4096];

    TEST("fleet board list renders plain and colored rows") {
        size_t n = board_card(LIST_DOC, true, false, 80, 24, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        ASSERT(strchr(out, '\033') == NULL);
        ASSERT(strchr(out, '{') == NULL);

        n = board_card(LIST_DOC, true, true, 80, 24, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mfleet board\033[0m") != NULL);
        ASSERT(strstr(out, "\033[0m  2 posts  ") != NULL);
        ASSERT(strstr(out, "\033[2mscope public\033[0m") != NULL);
        ASSERT(strstr(out, "\033[2mroom general\033[0m") != NULL);
        ASSERT(strstr(out, "[\033[1mproblem\033[0m] grok  "
                           "\033[2mabcdef012345\033[0m  disk is slow\n") != NULL);
        board_strip_ansi(out);
        ASSERT_STR_EQ(out, want);

        static const char wide[] =
            "fleet board  1 post\n"
            "[problem] grok  abcdef012345  abc...\n";
        n = board_card(LIST_WIDTH_DOC, true, false, 36, 24, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, wide);
        ASSERT_EQ(strlen(strchr(out, '\n') + 1), 37u);

        static const char more[] =
            "fleet board  3 posts\n"
            "[problem] grok  abcdef012345  one\n"
            "... (2 more)\n";
        n = board_card(LIST_MORE_DOC, true, false, 80, 1, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, more);

        static const char one[] =
            "fleet board  1 post\n"
            "[note] lane  abcdef012345  hello\n";
        n = board_card(LIST_ONE_DOC, true, false, 80, 24, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, one);

        static const char lines[] =
            "fleet board\n"
            "[problem] grok  abcdef012345  disk is slow\n"
            "not a post row\n";
        n = board_card(LIST_LINES_DOC, true, false, 80, 24, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, lines);

        static const char empty[] = "fleet board  0 posts\n";
        n = board_card(LIST_EMPTY_POSTS_DOC, true, false, 80, 24, out,
                       sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, empty);

        n = board_card(LIST_INJECT_DOC, true, false, 80, 24, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strchr(out, '\033') == NULL);
        ASSERT(strstr(out, "[pro?blem] grok  abcdef012345  a?[31mb\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_board_post(void)
{
    int failures = 0;
    static const char want[] =
        "board post abcdef012345\n"
        "kind   problem\n"
        "scope  public\n"
        "room   general\n"
        "agent  grok\n"
        "ref    9999999999999999999999999999999999999999999999999999999999999999\n"
        "\n"
        "  regtest wedges\n"
        "  on a slow disk\n";
    static const char zero[] =
        "board post abcdef012345\n"
        "kind   problem\n"
        "scope  public\n"
        "room   general\n"
        "agent  grok\n"
        "\n"
        "  regtest wedges\n"
        "  on a slow disk\n";
    char out[4096];
    char direct[4096];

    TEST("fleet board show renders the post card, plain and colored") {
        size_t n = board_card(POST_DOC, true, false, 80, 24, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        ASSERT(strchr(out, '\033') == NULL);

        n = board_card(POST_DOC, true, true, 80, 24, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mboard post\033[0m "
                           "\033[2mabcdef012345\033[0m\n") != NULL);
        ASSERT(strstr(out, "\033[2mkind \033[0m  problem\n") != NULL);
        board_strip_ansi(out);
        ASSERT_STR_EQ(out, want);

        n = board_card(POST_ZERO_REF_DOC, true, false, 80, 24, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, zero);
        ASSERT(strstr(out, "ref") == NULL);

        struct zcl_cli_render_env e = {
            .human = true, .ansi = false, .width = 80, .max_rows = 24,
        };
        n = zcl_cli_render_doc(POST_DOC, strlen(POST_DOC), "fleet.board.show",
                               &e, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(board_card(POST_DOC, true, false, 80, 24, direct,
                          sizeof(direct)) == n);
        ASSERT_STR_EQ(out, direct);
        PASS();
    } _test_next:;
    return failures;
}

static int test_board_posted(void)
{
    int failures = 0;
    static const char want[] = "posted [problem] abcdef012345\n";
    char out[4096];

    TEST("fleet board post renders a one-line confirmation") {
        size_t n = board_card(POST_ID_DOC, true, false, 80, 24, out,
                              sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        ASSERT(strchr(out, '\033') == NULL);

        n = board_card(POST_ID_DOC, true, true, 80, 24, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mposted\033[0m [\033[1mproblem\033[0m] "
                           "\033[2mabcdef012345\033[0m\n") != NULL);
        board_strip_ansi(out);
        ASSERT_STR_EQ(out, want);

        struct zcl_cli_render_env e = {
            .human = true, .ansi = false, .width = 80, .max_rows = 24,
        };
        n = zcl_cli_render_doc(POST_ID_DOC, strlen(POST_ID_DOC),
                               "fleet.board.post", &e, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        PASS();
    } _test_next:;
    return failures;
}

static int test_board_refusals(void)
{
    int failures = 0;
    char out[4096];
    char big[64];
    size_t i;

    TEST("machines, wrong shapes, nulls and a tiny buffer return 0") {
        struct json_value root;
        struct zcl_cli_render_env human = {
            .human = true, .ansi = false, .width = 80, .max_rows = 24,
        };
        struct zcl_cli_render_env machine = human;

        machine.human = false;
        memset(out, 'Q', sizeof(out));
        ASSERT(json_read(&root, LIST_DOC, strlen(LIST_DOC)));
        ASSERT(zcl_cli_render_board(&root, "fleet.board.list", &machine, out,
                                    sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(out[sizeof(out) - 1] == 'Q');
        ASSERT(zcl_cli_render_board(NULL, "fleet.board.list", &human, out,
                                    sizeof(out)) == 0);
        ASSERT(zcl_cli_render_board(&root, "fleet.board.list", NULL, out,
                                    sizeof(out)) == 0);
        ASSERT(zcl_cli_render_board(&root, "fleet.board.list", &human, NULL,
                                    sizeof(out)) == 0);
        ASSERT(zcl_cli_render_board(&root, "fleet.board.list", &human, out,
                                    0) == 0);
        ASSERT(out[0] == 'Q');
        json_free(&root);

        memset(out, 'Q', sizeof(out));
        ASSERT(board_card(WRONG_DOC, true, false, 80, 24, out, sizeof(out)) ==
               0);
        ASSERT(out[0] == 'Q');
        ASSERT(board_card(LIST_DOC, false, false, 80, 24, out, sizeof(out)) ==
               0);
        ASSERT(out[0] == 'Q');

        memset(big, 'X', sizeof(big));
        ASSERT(board_card(LIST_DOC, true, false, 80, 24, big, 8) == 0);
        ASSERT(big[0] == '\0');
        for (i = 8; i < sizeof(big); i++)
            ASSERT_EQ(big[i], 'X');

        struct zcl_cli_render_env e = {
            .human = false, .ansi = false, .width = 80, .max_rows = 24,
        };
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(LIST_DOC, strlen(LIST_DOC),
                                  "fleet.board.list", &e, out, sizeof(out)) ==
               0);
        ASSERT(out[0] == 'Q');
        PASS();
    } _test_next:;
    return failures;
}

int test_cli_render_board(void)
{
    int failures = 0;

    failures += test_board_list();
    failures += test_board_post();
    failures += test_board_posted();
    failures += test_board_refusals();
    printf("=== cli_render_board: %d failures ===\n", failures);
    return failures;
}
