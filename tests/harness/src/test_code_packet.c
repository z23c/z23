/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * code.packet contract: the one-call work packet. Every case runs against a
 * hermetic fixture corpus under test-tmp/ so the answers do not drift with the
 * real tree.
 *
 * Coverage:
 *   a. a symbol excerpt is verbatim with the exact line span;
 *   b. a long function is elided head and tail within max_lines;
 *   c. an unknown symbol is an explicit not_found, never a failure;
 *   d. tests[] is exactly what code.tests returns for the same file;
 *   e. every input bound is a typed refusal (9 symbols, max_lines, ../ and
 *      absolute paths, malformed names, over-long goal and change);
 *   f. the markdown carries every template field, in order;
 *   g. the leaf creates no files;
 *   h. a stale or absent index is refused and never rebuilt, and the BASE
 *      roots are the ones the same index reports;
 *   i. capabilities rows, the nearest test case, and the reply-fit shrink. */

#include "test/test_core.h"
#include "base/hex.h"
#include "base/frame.h"
#include "base/safe_alloc.h"
#include "codeindex/codeindex.h"
#include "config/command_catalog.h"
#include "../../../cognition/modules/codeindex/src/codeindex_priv.h"
#include <sqlite3.h>
#include "command/native_command.h"
#include "command/native_code_packet_priv.h"
#include "kernel/command_registry.h"
#include "platform/clock.h"
#include "json/json.h"
#include "test_group_catalog.h"

#include <dirent.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PKT_FIX "test-tmp/code_packet_fix"

static bool pkt_write(const char *rel, const char *content)
{
    char full[4096];
    snprintf(full, sizeof(full), "%s/%s", PKT_FIX, rel);
    for (char *p = full + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(full, 0755); *p = '/'; }
    }
    FILE *f = fopen(full, "wb");
    if (!f) return false;
    if (content && content[0]) fwrite(content, 1, strlen(content), f);
    fclose(f);
    return true;
}

#define PKT_SMALL \
    "/* pk_small.c -- code.packet fixture. */\n" \
    "#include \"net/pk_small.h\"\n" \
    "\n" \
    "/* Adds one to x. */\n" \
    "int pk_small_add(int x)\n" \
    "{\n" \
    "    return x + 1;\n" \
    "}\n" \
    "\n" \
    "int pk_small_other(void) { return 2; }\n"

#define PKT_SERVICE \
    "/* A service with intentionally ordinary static names. */\n" \
    "static int packet_rank(int x)\n{\n    return x + 17;\n}\n" \
    "static int packet_status(void)\n{\n    return 23;\n}\n" \
    "struct packet_ops { int (*rank)(int); int (*status)(void); };\n" \
    "static const struct packet_ops packet_table = {\n" \
    "    .rank = packet_rank,\n    .status = packet_status,\n};\n" \
    "static int pk_aux(void) { return 31; }\n" \
    "const struct packet_ops *packet_getter(void)\n{\n    return &packet_table;\n}\n"

/* A function of `body` padded lines, long enough to force elision. */
static bool pkt_write_long(const char *rel, const char *name, int body)
{
    char *buf = malloc((size_t)body * 96 + 512);
    if (!buf) return false;
    size_t n = (size_t)sprintf(buf, "/* %s fixture. */\nint %s(int x)\n{\n",
                               name, name);
    for (int i = 1; i <= body; i++)
        n += (size_t)sprintf(buf + n,
            "    x += %d; /* padding padding padding padding padding pad */\n",
            i);
    n += (size_t)sprintf(buf + n, "    return x;\n}\n");
    bool ok = pkt_write(rel, buf);
    free(buf);
    return ok;
}

static bool pkt_write_many(void)
{
    char text[8192];
    size_t used = 0;
    for (int i = 0; i < 70; i++) {
        int n = snprintf(text + used, sizeof(text) - used,
                         "static int pk_aux_%d(void) { return %d; }\n", i, i);
        if (n < 0 || (size_t)n >= sizeof(text) - used) return false;
        used += (size_t)n;
    }
    return pkt_write("core/modules/net/src/pk_many.c", text);
}

static bool pkt_declaration_fixture(void)
{
    char rel[160];
    bool ok = pkt_write("core/modules/net/src/pk_decl_service.c",
                         "int packet_decl_getter(void)\n{\n    return 17;\n}\n");
    ok = ok && pkt_write("core/modules/net/include/net/pk_service.h",
                         "int packet_decl_getter(void);\n");
    ok = ok && pkt_write("core/modules/net/include/net/pk_service_alt.h",
                         "int packet_decl_getter(void);\n"
                         "static int packet_rank(long x);\n");
    ok = ok && pkt_write("core/modules/net/include/net/pk_same_tag.h",
                         "struct packet_decl_getter { int value; };\n");
    ok = ok && pkt_write("core/modules/net/src/pk_decl_many.c",
                         "int pk_decl_many(void) { return 7; }\n");
    for (int i = 0; i < 6; i++) {
        snprintf(rel, sizeof(rel), "core/modules/net/include/net/pk_decl_%d.h", i);
        ok = ok && pkt_write(rel, "int pk_decl_many(void);\n");
    }
    return ok;
}

static bool pkt_fixture(void)
{
    char rel[160];
    bool ok = pkt_write("core/modules/net/src/pk_small.c", PKT_SMALL);
    ok = ok && pkt_write("core/modules/net/include/net/pk_small.h",
                         "#ifndef PK_SMALL_H\n#define PK_SMALL_H\n"
                         "int pk_small_add(int x);\n#endif\n");
    ok = ok && pkt_write_long("core/modules/net/src/pk_long.c", "pk_long", 150);
    ok = ok && pkt_write_many();
    ok = ok && pkt_write("core/modules/net/src/pk_service.c", PKT_SERVICE);
    ok = ok && pkt_declaration_fixture();
    ok = ok && pkt_write("core/modules/net/src/pk_duplicate.c",
                         "static int packet_rank(long x) { return x - 99; }\n");
    ok = ok && pkt_write("tests/harness/src/test_packet_wrong.c",
                         "static int wrong_packet_case(void)\n{\n    return packet_rank(1);\n}\n");
    for (int i = 0; i < 8; i++) {
        char name[32];
        snprintf(name, sizeof(name), "pk_wide_%d", i);
        snprintf(rel, sizeof(rel), "core/modules/net/src/pk_wide_%d.c", i);
        ok = ok && pkt_write_long(rel, name, 400);
    }
    ok = ok && pkt_write("tests/harness/src/test_pk_user.c",
                         "int pk_small_add(int x);\n\n"
                         "static int test_pk_case(void)\n{\n"
                         "    return pk_small_add(1) == 2;\n}\n");
    ok = ok && pkt_write("tools/command/native_code_capsule.c",
                         "void fixture_capsule_handler(void)\n{\n}\n");
    ok = ok && pkt_write("engine/composition/module_capabilities.def",
                         "/* fixture */\n\n"
                         "ZCL_MODULE_CAPABILITY(\"core/modules/net/src/pk_small.c\","
                         " CAP_FS_READ, \"fixture reach\")\n");
    ok = ok && pkt_write("tools/dev/test_group_catalog.def",
                         "/* fixture */\nZCL_TEST_GROUP(hex_codec)\n"
                         "ZCL_TEST_GROUP(code_capsule)\n"
                         "ZCL_TEST_GROUP(code_impact)\n"
                         "ZCL_TEST_GROUP(command_registry_catalog)\n");
    return ok;
}

static bool pkt_index_build(void)
{
    struct codeindex *ci = codeindex_open(PKT_FIX);
    if (!ci) return false;
    codeindex_close(ci);
    return true;
}

static void pkt_run_cursor(const char *root, struct json_value *input, size_t budget,
                           const char *cursor, struct zcl_command_reply *reply)
{
    struct zcl_command_context ctx = { .source_root = root };
    struct zcl_command_request request = {
        .input = input, .context = &ctx, .view = cursor ? "full" : "normal",
        .cursor = cursor,
        .invoked_name = "code.packet",
        .budget_bytes = budget,
    };
    zcl_command_reply_init(reply, "zcl.code_packet.v1");
    zcl_native_handle_code_packet(&request, reply);
}

static void pkt_run_budget(const char *root, struct json_value *input,
                           size_t budget, struct zcl_command_reply *reply)
{
    pkt_run_cursor(root, input, budget, NULL, reply);
}

static void pkt_run(const char *root, struct json_value *input,
                    struct zcl_command_reply *reply)
{
    pkt_run_budget(root, input, 0, reply);
}

static void pkt_push_str(struct json_value *arr, const char *s)
{
    struct json_value v;
    json_init(&v);
    json_set_str(&v, s);
    (void)json_push_back(arr, &v);
    json_free(&v);
}

/* Build {goal, symbols[], files[], max_lines, include_markdown:true} and run
 * it on PKT_FIX. The rendering tests read the markdown document, so the
 * funnel asks for it: the handler's default is structured data, and no test
 * reads a field it did not ask for. */
static void pkt_call(const char *goal, const char *const *syms, int ns,
                     const char *const *files, int nf, int max_lines,
                     struct zcl_command_reply *reply)
{
    struct json_value in, arr;
    json_init(&in); json_set_object(&in);
    (void)json_push_kv_bool(&in, "include_markdown", true);
    if (goal) (void)json_push_kv_str(&in, "goal", goal);
    if (ns > 0) {
        json_init(&arr); json_set_array(&arr);
        for (int i = 0; i < ns; i++) pkt_push_str(&arr, syms[i]);
        (void)json_push_kv(&in, "symbols", &arr);
        json_free(&arr);
    }
    if (nf > 0) {
        json_init(&arr); json_set_array(&arr);
        for (int i = 0; i < nf; i++) pkt_push_str(&arr, files[i]);
        (void)json_push_kv(&in, "files", &arr);
        json_free(&arr);
    }
    if (max_lines > 0) (void)json_push_kv_int(&in, "max_lines", max_lines);
    pkt_run(PKT_FIX, &in, reply);
    json_free(&in);
}

static const char *pkt_md(const struct zcl_command_reply *r)
{
    const char *m = json_get_str(json_get(&r->data, "markdown"));
    return m ? m : "";
}

static const struct json_value *pkt_first(const struct zcl_command_reply *r,
                                          const char *key)
{
    return json_at(json_get(&r->data, key), 0);
}

/* Lines [a, b] of `text`, as the fixture author sees them. */
static void pkt_slice(const char *text, int a, int b, char *out, size_t cap)
{
    size_t n = 0;
    int line = 1;
    for (const char *p = text; *p && n + 2 < cap; p++) {
        if (line >= a && line <= b) out[n++] = *p;
        if (*p == '\n') line++;
    }
    out[n] = '\0';
}

static int pkt_count_lines(const char *s, size_t len)
{
    int n = 0;
    for (size_t i = 0; i < len; i++) if (s[i] == '\n') n++;
    return n;
}

/* The fenced code between the first header containing `needle` and its close. */
static bool pkt_fence_after(const char *md, const char *needle, char *out,
                            size_t cap)
{
    const char *h = strstr(md, needle);
    if (!h) return false;
    const char *open = strstr(h, "```c\n");
    if (!open) return false;
    open += 5;
    const char *close = strstr(open, "```");
    if (!close || (size_t)(close - open) + 1 > cap) return false;
    memcpy(out, open, (size_t)(close - open));
    out[close - open] = '\0';
    return true;
}

static int test_code_packet_excerpt_verbatim(void)
{
    int failures = 0;
    TEST("code_packet: a symbol excerpt is verbatim with the exact line span") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_index_build());
        struct zcl_command_reply reply;
        const char *syms[] = { "pk_small_add" };
        pkt_call("Fix the adder", syms, 1, NULL, 0, 0, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *ex = pkt_first(&reply, "excerpts");
        ASSERT(ex != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(ex, "status")), "ok");
        ASSERT_EQ(json_get_int(json_get(ex, "site_line")), 5);
        ASSERT_EQ(json_get_int(json_get(ex, "end_line")), 8);
        ASSERT_EQ(json_get_int(json_get(ex, "first_line")), 2);
        ASSERT_EQ(json_get_int(json_get(ex, "last_line")), 10);
        char want[1024], got[1024];
        pkt_slice(PKT_SMALL, 2, 10, want, sizeof(want));
        ASSERT(pkt_fence_after(pkt_md(&reply), "core/modules/net/src/pk_small.c:2-10",
                               got, sizeof(got)));
        ASSERT_STR_EQ(got, want);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_long_function_elided(void)
{
    int failures = 0;
    TEST("code_packet: a long function keeps head and tail within max_lines") {
        struct zcl_command_reply reply;
        const char *syms[] = { "pk_long" };
        pkt_call("Trim pk_long", syms, 1, NULL, 0, 40, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *ex = pkt_first(&reply, "excerpts");
        ASSERT(json_get_int(json_get(ex, "elided_from")) > 0);
        ASSERT(json_get_int(json_get(ex, "elided_to")) >
               json_get_int(json_get(ex, "elided_from")));
        char got[8192];
        ASSERT(pkt_fence_after(pkt_md(&reply), "core/modules/net/src/pk_long.c",
                               got, sizeof(got)));
        ASSERT(pkt_count_lines(got, strlen(got)) <= 40);
        ASSERT(strstr(got, "int pk_long(int x)\n") != NULL);
        ASSERT(strstr(got, "lines elided (L") != NULL);
        ASSERT(strstr(got, "    return x;\n}\n") != NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_file_context(void)
{
    int failures = 0;
    TEST("code_packet: explicit file expands an EOF getter without name inference") {
        struct zcl_command_reply reply;
        const char *syms[] = {"packet_getter"};
        const char *files[] = {"core/modules/net/src/pk_service.c"};
        pkt_call("Explain the actual service", syms, 1, files, 1, 120, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *ex = pkt_first(&reply, "excerpts");
        ASSERT_EQ(json_get_int(json_get(ex, "first_line")), 1);
        ASSERT(strstr(pkt_md(&reply), ".rank = packet_rank") != NULL);
        ASSERT(strstr(pkt_md(&reply), "return x + 17;") != NULL);
        ASSERT(strstr(pkt_md(&reply), "return 23;") != NULL);
        ASSERT(strstr(pkt_md(&reply), "return x - 99;") == NULL);
        ASSERT(strstr(pkt_md(&reply), "static int packet_rank(long x)") == NULL);
        ASSERT(strstr(pkt_md(&reply), "wrong_packet_case") == NULL);
        ASSERT(strstr(pkt_md(&reply), "static int packet_rank(int x)") != NULL);
        ASSERT(json_get_int(json_get(ex, "shown_lines")) <= 120);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_shared_context(void)
{
    int failures = 0;
    TEST("code_packet: same-file requests share one context and added context yields before bodies") {
        const char *syms[] = {"packet_getter", "packet_rank"};
        const char *files[] = {"core/modules/net/src/pk_service.c"};
        struct zcl_command_reply reply;
        pkt_call("Read once", syms, 2, files, 1, 120, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const char *body = strstr(pkt_md(&reply), "return x + 17;");
        ASSERT(body != NULL);
        ASSERT(strstr(body + 1, "return x + 17;") == NULL);
        const struct json_value *rows = json_get(&reply.data, "excerpts");
        const struct json_value *second = json_at(rows, 1);
        ASSERT_STR_EQ(json_get_str(json_get(second, "shared_with")), "packet_getter");
        zcl_command_reply_free(&reply);

        pkt_call("Budget", syms, 1, files, 1, 120, &reply);
        size_t full_bytes = json_write(&reply.data, NULL, 0);
        ASSERT(full_bytes > 4096);
        zcl_command_reply_free(&reply);
        struct json_value in, arr;
        json_init(&in); json_set_object(&in);
        (void)json_push_kv_str(&in, "goal", "Budget");
        json_init(&arr); json_set_array(&arr); pkt_push_str(&arr, syms[0]);
        (void)json_push_kv(&in, "symbols", &arr); json_free(&arr);
        json_init(&arr); json_set_array(&arr); pkt_push_str(&arr, files[0]);
        (void)json_push_kv(&in, "files", &arr); json_free(&arr);
        (void)json_push_kv_int(&in, "max_lines", 120);
        (void)json_push_kv_bool(&in, "include_markdown", true);
        pkt_run_budget(PKT_FIX, &in, full_bytes + 2048 - 200, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "max_lines_effective")), 120);
        ASSERT(json_get(pkt_first(&reply, "excerpts"), "context") == NULL);
        ASSERT(strstr(pkt_md(&reply), "return &packet_table;") != NULL);
        ASSERT(strstr(pkt_md(&reply), "return x + 17;") == NULL);
        json_free(&in);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_unrelated_large_file(void)
{
    int failures = 0;
    TEST("code_packet: unrelated large impact files do not cap complete name lookup") {
        struct zcl_command_reply reply;
        const char *syms[] = {"packet_getter"};
        const char *files[] = {"core/modules/net/src/pk_service.c", "core/modules/net/src/pk_many.c"};
        pkt_call("Inspect service and unrelated impact", syms, 1, files, 2, 120, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "status")), "ok");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "file")), files[0]);
        ASSERT(strstr(pkt_md(&reply), "return &packet_table;") != NULL);
        ASSERT_EQ(json_get(&reply.data, "files")->num_children, 2);
        zcl_command_reply_free(&reply);
        pkt_call("Unique global symbol plus unrelated impact", syms, 1, &files[1], 1, 120, &reply);
        ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "status")), "ok");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "file")), files[0]);
        zcl_command_reply_free(&reply);
        const char *capped[] = {"pk_aux"};
        pkt_call("A capped name query can use a complete supplied file", capped, 1, files, 1, 120, &reply);
        ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "status")), "ok");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "file")), files[0]);
        zcl_command_reply_free(&reply);
        pkt_call("Unique exact global result", capped, 1, NULL, 0, 120, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "excerpts"), "status")), "ok");
        zcl_command_reply_free(&reply);
        pkt_call("Unique exact result with supplied files", capped, 1, files, 2, 120, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "excerpts"), "status")), "ok");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_excerpt_append_failure(void)
{
    int failures = 0;
    TEST("code_packet: failed first or later excerpt append never annotates a different row") {
        struct json_value input;
        json_init(&input);
        const char *text = "{\"goal\":\"Allocation safety\",\"symbols\":[\"packet_getter\",\"packet_rank\"],"
            "\"files\":[\"core/modules/net/src/pk_service.c\"],\"max_lines\":120}";
        ASSERT(json_read(&input, text, strlen(text)));
        size_t before = json_test_live_blocks();
        /* Copy #1 is the HEAD claim. #2 and #4 are respectively the first
         * excerpt and the later excerpt, with its definition claim between. */
        for (unsigned nth = 2; nth <= 4; nth += 2) {
            struct zcl_command_reply reply;
            zcl_alloc_fault_fail_nth("json_copy_children", nth);
            pkt_run(PKT_FIX, &input, &reply);
            bool consumed = zcl_alloc_fault_armed_label() == NULL;
            zcl_alloc_fault_clear();
            ASSERT(consumed);
            ASSERT(json_write(&reply.data, NULL, 0) > 0);
            const struct json_value *rows = json_get(&reply.data, "excerpts");
            ASSERT(rows != NULL && rows->type == JSON_ARR);
            ASSERT_EQ(rows->num_children, 1);
            const struct json_value *row = json_at(rows, 0);
            ASSERT_STR_EQ(json_get_str(json_get(row, "symbol")), nth == 2 ? "packet_rank" : "packet_getter");
            const struct json_value *shared = json_get(row, "shared_with");
            if (nth == 2) ASSERT_STR_EQ(json_get_str(shared), "packet_getter");
            else ASSERT(shared == NULL);
            zcl_command_reply_free(&reply);
            ASSERT_EQ(json_test_live_blocks(), before);
        }
        json_free(&input);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    return failures;
}

static int test_code_packet_static_scope(void)
{
    int failures = 0;
    TEST("code_packet: supplied files disambiguate static names and unresolved names never guess") {
        struct zcl_command_reply reply;
        const char *syms[] = {"packet_rank"};
        const char *files[] = {"core/modules/net/src/pk_service.c"};
        pkt_call("Inspect the supplied implementation", syms, 1, files, 1, 120, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "file")), files[0]);
        ASSERT(strstr(pkt_md(&reply), "return x + 17;") != NULL);
        ASSERT(strstr(pkt_md(&reply), "return x - 99;") == NULL);
        ASSERT(strstr(pkt_md(&reply), "Signature of packet_rank unless CHANGE says otherwise: static int packet_rank(int x)") != NULL);
        ASSERT(strstr(pkt_md(&reply), "static int packet_rank(long x)") == NULL);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "pattern"), "status")), "none_in_index_refs");
        ASSERT(strstr(pkt_md(&reply), "wrong_packet_case") == NULL);
        zcl_command_reply_free(&reply);
        pkt_call("Do not guess global statics", syms, 1, NULL, 0, 120, &reply);
        ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "status")), "ambiguous");
        ASSERT(strstr(pkt_md(&reply), "return x - 99;") == NULL);
        zcl_command_reply_free(&reply);
        const char *both[] = {files[0], "core/modules/net/src/pk_duplicate.c"};
        pkt_call("Do not guess between supplied files", syms, 1, both, 2, 120, &reply);
        ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "status")), "ambiguous");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_unknown_symbol(void)
{
    int failures = 0;
    TEST("code_packet: an unknown symbol is an explicit not_found") {
        struct zcl_command_reply reply;
        const char *syms[] = { "zz_pk_no_such_symbol" };
        pkt_call("Nothing here", syms, 1, NULL, 0, 0, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "excerpts"),
                                            "status")), "not_found");
        ASSERT(strstr(pkt_md(&reply), "NOT AVAILABLE: not_found") != NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_declaration_candidates(void)
{
    int failures = 0;
    TEST("code_packet: separate same-name declaration candidates never assert linkage") {
        struct zcl_command_reply reply;
        const char *syms[] = {"packet_decl_getter"};
        const char *files[] = {"core/modules/net/src/pk_decl_service.c"};
        pkt_call("Locate declaration candidates", syms, 1, files, 1, 120, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "id")), "fn:external:packet_decl_getter");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "file")), files[0]);
        ASSERT_STR_EQ(json_get_str(json_get(ex, "declaration_candidates_status")), "complete");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "declaration_candidates_basis")), "same_name_only; linkage_not_proven");
        const struct json_value *rows = json_get(ex, "declaration_candidates");
        ASSERT_EQ(json_size(rows), 2);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 0), "file")),
                      "core/modules/net/include/net/pk_service.h");
        ASSERT_EQ(json_get_int(json_get(json_at(rows, 0), "line")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 1), "file")),
                      "core/modules/net/include/net/pk_service_alt.h");
        ASSERT(strstr(pkt_md(&reply), "same-name declaration candidates; linkage not proven") != NULL);
        ASSERT(strstr(pkt_md(&reply), "pk_service.h:1") != NULL);
        ASSERT_EQ(json_get_int(json_get(ex, "shown_lines")), 4);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_declaration_limits(void)
{
    int failures = 0;
    TEST("code_packet: declaration caps, absent declarations and static scopes stay explicit") {
        struct zcl_command_reply reply;
        const char *names[] = {"pk_decl_many", "pk_long", "packet_rank", "pk_aux"};
        const char *states[] = {"candidate_cap", "complete", "not_applicable_static", "not_applicable_static"};
        const size_t counts[] = {4, 0, 0, 0};
        const char *files[] = {"core/modules/net/src/pk_service.c"};
        for (int i = 0; i < 4; i++) {
            pkt_call("Preserve bounded evidence", &names[i], 1, files, 1, 120, &reply);
            ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
            const struct json_value *ex = pkt_first(&reply, "excerpts");
            ASSERT_STR_EQ(json_get_str(json_get(ex, "declaration_candidates_status")), states[i]);
            ASSERT_EQ(json_size(json_get(ex, "declaration_candidates")), counts[i]);
            zcl_command_reply_free(&reply);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_declaration_reply_budget(void)
{
    int failures = 0;
    TEST("code_packet: reply fitting drops candidate metadata before shrinking the requested body") {
        struct json_value input;
        struct zcl_command_reply reply;
        const char *wire = "{\"goal\":\"Budget declaration context\",\"symbols\":[\"packet_decl_getter\"],\"files\":[\"core/modules/net/src/pk_decl_service.c\"],\"max_lines\":120,\"include_markdown\":true}";
        json_init(&input);
        ASSERT(json_read(&input, wire, strlen(wire)));
        pkt_run(PKT_FIX, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_size(json_get(pkt_first(&reply, "excerpts"), "declaration_candidates")), 2);
        size_t full = json_write(&reply.data, NULL, 0);
        ASSERT(full > 200);
        zcl_command_reply_free(&reply);
        /* The handler adds its summary after fitting; reserve its overhead. */
        size_t cap = full - 200;
        size_t budget = cap > 2048 ? cap + 2048 : cap * 2;
        pkt_run_budget(PKT_FIX, &input, budget, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "declaration_candidates_status")), "omitted_reply_budget");
        ASSERT_EQ(json_size(json_get(ex, "declaration_candidates")), 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "max_lines_effective")), 120);
        ASSERT(strstr(pkt_md(&reply), "return 17;") != NULL);
        ASSERT(strstr(pkt_md(&reply), "pk_service.h:1") == NULL);
        ASSERT(json_write(&reply.data, NULL, 0) <= full - 200);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static bool pkt_same_array(const struct json_value *a, const struct json_value *b)
{
    if (!a || !b || a->num_children != b->num_children) return false;
    for (size_t i = 0; i < a->num_children; i++) {
        const char *x = json_get_str(&a->children[i]);
        const char *y = json_get_str(&b->children[i]);
        if (!x || !y || strcmp(x, y) != 0) return false;
    }
    return true;
}

static int test_code_packet_tests_match_code_tests(void)
{
    int failures = 0;
    TEST("code_packet: tests[] equals what code.tests returns for the file") {
        const char *path = "tools/command/native_code_capsule.c";
        struct json_value in;
        json_init(&in); json_set_object(&in);
        (void)json_push_kv_str(&in, "path", path);
        struct zcl_command_request rq = { .input = &in, .view = "normal",
                                          .invoked_name = "code.tests" };
        struct zcl_command_reply tests;
        zcl_command_reply_init(&tests, "zcl.code_tests.v1");
        char cwd[4096];
        ASSERT(getcwd(cwd, sizeof cwd));
        ASSERT(chdir(PKT_FIX) == 0);
        zcl_native_handle_code_tests(&rq, &tests);
        bool restored = chdir(cwd) == 0;
        ASSERT(restored);
        ASSERT(tests.status == ZCL_COMMAND_STATUS_PASSED);
        struct zcl_command_reply reply;
        const char *files[] = { path };
        pkt_call("Route check", NULL, 0, files, 1, 0, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *t = pkt_first(&reply, "tests");
        ASSERT(t != NULL);
        const struct json_value *want = json_get(&tests.data, "test_groups");
        ASSERT(want && want->num_children > 0);
        ASSERT(pkt_same_array(json_get(t, "test_groups"), want));
        ASSERT(json_get(t, "test_groups_retained_count") != NULL);
        ASSERT_EQ(json_get_int(json_get(t, "test_groups_retained_count")),
                  json_get_int(json_get(&tests.data, "test_groups_retained_count")));
        ASSERT(json_get(t, "test_groups_truncated") != NULL);
        ASSERT(json_get_bool(json_get(t, "test_groups_truncated")) ==
               json_get_bool(json_get(&tests.data, "test_groups_truncated")));
        ASSERT_STR_EQ(json_get_str(json_get(t, "route")),
                      json_get_str(json_get(&tests.data, "route")));
        ASSERT(json_get(t, "groups")->num_children > 0);
        ASSERT(strstr(pkt_md(&reply), "test_code_capsule") != NULL);
        ASSERT(strstr(pkt_md(&reply), " line:3") != NULL);
        zcl_command_reply_free(&reply);
        zcl_command_reply_free(&tests);
        json_free(&in);
        PASS();
    } _test_next:;
    return failures;
}

static void pkt_expect_refusal(const char *goal, const char *const *syms,
                               int ns, const char *const *files, int nf,
                               int max_lines, const char *code, int *failures)
{
    struct zcl_command_reply reply;
    pkt_call(goal, syms, ns, files, nf, max_lines, &reply);
    if (reply.status != ZCL_COMMAND_STATUS_FAILED ||
        strcmp(reply.error.code, code) != 0) {
        printf("  FAIL: expected %s, got status=%d code=%s\n", code,
               (int)reply.status, reply.error.code);
        (*failures)++;
    }
    zcl_command_reply_free(&reply);
}

static int test_code_packet_bounds_refused(void)
{
    int failures = 0;
    TEST("code_packet: every input bound is a typed refusal") {
        int bad = 0;
        const char *nine[] = { "a","b","c","d","e","f","g","h","i" };
        const char *one[] = { "pk_small_add" };
        const char *evil[] = { "../etc/passwd" };
        const char *abs[] = { "/etc/passwd" };
        const char *mid[] = { "core/../../x.c" };
        const char *badname[] = { "1bad name" };
        pkt_expect_refusal("g", nine, 9, NULL, 0, 0, "TOO_MANY_SYMBOLS", &bad);
        pkt_expect_refusal("g", one, 1, NULL, 0, 500, "MAX_LINES_RANGE", &bad);
        pkt_expect_refusal("g", one, 1, NULL, 0, 19, "MAX_LINES_RANGE", &bad);
        pkt_expect_refusal("g", NULL, 0, evil, 1, 0, "BAD_PATH", &bad);
        pkt_expect_refusal("g", NULL, 0, abs, 1, 0, "BAD_PATH", &bad);
        pkt_expect_refusal("g", NULL, 0, mid, 1, 0, "BAD_PATH", &bad);
        pkt_expect_refusal("g", badname, 1, NULL, 0, 0, "BAD_SYMBOL", &bad);
        pkt_expect_refusal(NULL, one, 1, NULL, 0, 0, "MISSING_GOAL", &bad);
        pkt_expect_refusal("g", NULL, 0, NULL, 0, 0, "EMPTY_PACKET", &bad);
        char longgoal[600];
        memset(longgoal, 'x', sizeof(longgoal) - 1);
        longgoal[sizeof(longgoal) - 1] = '\0';
        pkt_expect_refusal(longgoal, one, 1, NULL, 0, 0, "GOAL_TOO_LONG", &bad);
        ASSERT_EQ(bad, 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_markdown_fields(void)
{
    int failures = 0;
    TEST("code_packet: the markdown carries every template field in order") {
        struct zcl_command_reply reply;
        const char *syms[] = { "pk_small_add" };
        pkt_call("Template check", syms, 1, NULL, 0, 0, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        static const char *const fields[] = {
            "# PACKET ", "\nROUTE:", "\nBASE:", "\nSIZE:", "\nGOAL:",
            "\nFILES AND EXACT EXCERPTS:", "\nCHANGE:", "\nKEEP UNCHANGED:",
            "\nACCEPTANCE:", "\nAUTHORITY:", "\nPACKER NOTES:",
        };
        const char *md = pkt_md(&reply);
        const char *at = md;
        for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
            const char *hit = i == 0 && strncmp(md, fields[0], 9) == 0
                                  ? md : strstr(at, fields[i]);
            ASSERT(hit != NULL);
            ASSERT(hit >= at);
            at = hit + 1;
        }
        ASSERT(strstr(md, "agent-verify ONLY=@changed") != NULL);
        ASSERT(strstr(md, "t-fast-exact ONLY=") != NULL);
        ASSERT(strstr(md, "timeout 2400") == NULL);
        ASSERT(strstr(md, "git add -A") == NULL);
        ASSERT(strstr(md, "Stage only intended owned paths") != NULL);
        ASSERT(strstr(md, "devbuild --wait make lint\n") == NULL);
        ASSERT(json_get_bool(json_get(&reply.data, "dependencies_incomplete")));
        ASSERT_EQ(json_size(json_get(&reply.data, "gates")), 3u);
        ASSERT_STR_EQ(json_get_str(json_at(json_get(&reply.data, "gates"), 2)),
                      "devbuild --wait make test-parallel");
        ASSERT(strstr(md, "devbuild --wait make test-parallel") != NULL);
        const char *acceptance = strstr(md, "\nACCEPTANCE:\n");
        const char *authority = strstr(md, "\nAUTHORITY:\n");
        ASSERT(acceptance != NULL && authority != NULL && acceptance < authority);
        const char *catalog = strstr(acceptance, "tools/dev/test_group_catalog.def");
        ASSERT(catalog != NULL && catalog < authority);
        const char *repeat = strstr(catalog + 1, "tools/dev/test_group_catalog.def");
        ASSERT(repeat == NULL || repeat >= authority);
        const char *no_host = strstr(acceptance, "host: none");
        ASSERT(no_host == NULL || no_host >= authority);
        struct pk_facts facts = {0};
        char gates[PK_GATES][PK_GATE_LEN];
        facts.nroute = 1;
        facts.ngroup = 1;
        (void)snprintf(facts.route[0].file, sizeof(facts.route[0].file),
                       "%s", "tools/command/native_command.c");
        (void)snprintf(facts.group[0].plan, sizeof(facts.group[0].plan),
                       "%s", "test_command_registry_catalog");
        ASSERT_EQ(pk_gate_lines(&facts, gates), 2u);
        ASSERT_STR_EQ(gates[0],
            "devbuild --wait make -j8 t-fast-exact ONLY=test_command_registry_catalog");
        ASSERT_STR_EQ(gates[1],
            "devbuild --wait make lint-fast-preflight # conservative for C sources");
        (void)snprintf(facts.group[0].plan, sizeof(facts.group[0].plan),
                       "%s", "make_lint_gates");
        ASSERT_EQ(pk_gate_lines(&facts, gates), 2u);
        ASSERT(strstr(gates[0], "test_make_lint_gates_heavy_03") != NULL);
        ASSERT(strstr(gates[0], "ONLY=test_make_lint_gates,") != NULL);
        char family[PK_GATE_LEN];
        (void)snprintf(family, sizeof(family), "%s", gates[0]);
        facts.ngroup = 2;
        (void)snprintf(facts.group[1].plan, sizeof(facts.group[1].plan),
                       "%s", "test_make_lint_gates_heavy_03");
        ASSERT_EQ(pk_gate_lines(&facts, gates), 2u);
        ASSERT_STR_EQ(gates[0], family);
        facts.ngroup = 1;
        (void)snprintf(facts.group[0].plan, sizeof(facts.group[0].plan),
                       "%s", "test_make_lint_gates");
        ASSERT_EQ(pk_gate_lines(&facts, gates), 2u);
        ASSERT_STR_EQ(gates[0], "devbuild --wait make -j8 t-fast-exact ONLY=test_make_lint_gates");
        facts.ngroup = 3;
        (void)snprintf(facts.group[1].plan, sizeof(facts.group[1].plan), "%s", "test_code_packet");
        (void)snprintf(facts.group[2].plan, sizeof(facts.group[2].plan), "%s", "test_codeindex");
        ASSERT_EQ(pk_gate_lines(&facts, gates), 2u);
        ASSERT_STR_EQ(gates[0],
            "devbuild --wait make -j8 t-fast-exact ONLY=test_make_lint_gates,test_code_packet,test_codeindex");
        facts.group_inventory_truncated = true;
        ASSERT_EQ(pk_gate_lines(&facts, gates), 3u);
        ASSERT_STR_EQ(gates[2], "devbuild --wait make test-parallel");
        facts.group_inventory_truncated = false;
        facts.ngroup = 1;
        (void)snprintf(facts.group[0].plan, sizeof(facts.group[0].plan),
                       "%s", "missing_group");
        ASSERT_EQ(pk_gate_lines(&facts, gates), 3u);
        ASSERT_STR_EQ(gates[0], "devbuild --wait make -j8 agent-verify ONLY=@changed");
        ASSERT_STR_EQ(gates[1], "devbuild --wait make lint-preflight # conservative for C sources");
        ASSERT_STR_EQ(gates[2], "devbuild --wait make test-parallel");
        facts.ngroup = 0;
        ASSERT_EQ(pk_gate_lines(&facts, gates), 2u);
        ASSERT_STR_EQ(gates[1], "devbuild --wait make test-parallel");
        ASSERT_STR_EQ(gates[0],
            "devbuild --wait make lint-fast-preflight # conservative for C sources");
        facts.test_guidance_incomplete = true;
        ASSERT_EQ(pk_gate_lines(&facts, gates), 2u);
        ASSERT_STR_EQ(gates[1], "devbuild --wait make test-parallel");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

/* name:size of every entry under `dir`, sorted by readdir order is unstable,
 * so each entry is hashed into a commutative sum plus a count. */
static void pkt_tree(const char *dir, unsigned long long *sum, int *count)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char full[4096];
        snprintf(full, sizeof(full), "%s/%s", dir, e->d_name);
        struct stat st;
        if (lstat(full, &st) != 0) continue;
        unsigned long long h = 1469598103934665603ULL;
        for (const char *p = full; *p; p++) h = (h ^ (unsigned char)*p) * 1099511628211ULL;
        *sum += h + (unsigned long long)st.st_size;
        (*count)++;
        if (S_ISDIR(st.st_mode)) pkt_tree(full, sum, count);
    }
    closedir(d);
}

static int test_code_packet_creates_no_files(void)
{
    int failures = 0;
    TEST("code_packet: the leaf creates no files") {
        unsigned long long s0 = 0, s1 = 0;
        int n0 = 0, n1 = 0;
        pkt_tree(PKT_FIX, &s0, &n0);
        struct zcl_command_reply reply;
        const char *syms[] = { "pk_small_add", "pk_long" };
        pkt_call("No writes", syms, 2, NULL, 0, 0, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        zcl_command_reply_free(&reply);
        pkt_tree(PKT_FIX, &s1, &n1);
        ASSERT_EQ(n0, n1);
        ASSERT(s0 == s1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_goal_only(void)
{
    int failures = 0;
    TEST("code_packet: goal-only input seeds a bounded read-only capsule") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_index_build());
        unsigned long long before = 0, after = 0;
        int before_n = 0, after_n = 0;
        pkt_tree(PKT_FIX, &before, &before_n);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "goal", "small add"));
        struct zcl_command_reply reply;
        pkt_run(PKT_FIX, &input, &reply);
        json_free(&input);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_write(&reply.data, NULL, 0) < 12288u);
        ASSERT(json_get_bool(json_get(&reply.data, "goal_auto_seeded")));
        bool found_file = false, found_symbol = false, found_verify = false;
        const struct json_value *files = json_get(&reply.data, "files");
        for (size_t i = 0; i < json_size(files); i++) {
            const char *path = json_get_str(json_get(json_at(files, i), "path"));
            if (path && strcmp(path, "core/modules/net/src/pk_small.c") == 0)
                found_file = true;
        }
        const struct json_value *excerpts = json_get(&reply.data, "excerpts");
        for (size_t i = 0; i < json_size(excerpts); i++) {
            const struct json_value *row = json_at(excerpts, i);
            const char *name = json_get_str(json_get(row, "symbol"));
            const char *status = json_get_str(json_get(row, "status"));
            if (name && strcmp(name, "pk_small_add") == 0 &&
                status && strcmp(status, "ok") == 0)
                found_symbol = true;
        }
        const struct json_value *gates = json_get(&reply.data, "gates");
        for (size_t i = 0; i < json_size(gates); i++) {
            const char *gate = json_get_str(json_at(gates, i));
            if (gate && strstr(gate, "agent-verify ONLY=") != NULL)
                found_verify = true;
        }
        ASSERT(found_file);
        ASSERT(found_symbol);
        ASSERT(found_verify);
        zcl_command_reply_free(&reply);
        pkt_tree(PKT_FIX, &after, &after_n);
        ASSERT_EQ(before_n, after_n);
        ASSERT(before == after);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_generation_and_staleness(void)
{
    int failures = 0;
    TEST("code_packet: BASE roots come from the index; stale and absent refuse") {
        uint8_t src[32], dep[32];
        char sh[65], dh[65];
        struct codeindex *ci = codeindex_open_readonly(PKT_FIX, NULL);
        ASSERT(ci != NULL);
        ASSERT(codeindex_source_root_sha3(ci, src));
        ASSERT(codeindex_dep_root_sha3(ci, dep));
        codeindex_close(ci);
        zcl_hex_encode(src, sizeof src, sh);
        zcl_hex_encode(dep, sizeof dep, dh);
        struct zcl_command_reply reply;
        const char *syms[] = { "pk_small_add" };
        pkt_call("Roots", syms, 1, NULL, 0, 0, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "source_root_sha3")), sh);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "dep_root_sha3")), dh);
        ASSERT(strstr(pkt_md(&reply), sh) != NULL);
        ASSERT(strstr(pkt_md(&reply), dh) != NULL);
        zcl_command_reply_free(&reply);

        /* A source edit makes the sealed generation stale: refuse, no rebuild. */
        ASSERT(pkt_write("core/modules/net/src/pk_small.c",
                         PKT_SMALL "/* edited after the index was sealed */\n"));
        pkt_call("Stale", syms, 1, NULL, 0, 0, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "CODEINDEX_STALE");
        zcl_command_reply_free(&reply);
        ASSERT(pkt_write("core/modules/net/src/pk_small.c", PKT_SMALL));
        ASSERT(pkt_index_build());
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_authority_and_pattern(void)
{
    int failures = 0;
    TEST("code_packet: capabilities row, nearest test case, shrink to fit") {
        struct zcl_command_reply reply;
        const char *syms[] = { "pk_small_add" };
        const char *files[] = { "core/modules/net/src/pk_long.c" };
        pkt_call("Authority", syms, 1, files, 1, 0, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *caps = json_get(&reply.data, "capabilities");
        ASSERT(caps && caps->num_children == 2);
        const struct json_value *c0 = json_at(caps, 0);
        const struct json_value *c1 = json_at(caps, 1);
        const struct json_value *with = json_get_bool(json_get(c0, "row")) ? c0 : c1;
        const struct json_value *none = with == c0 ? c1 : c0;
        ASSERT_STR_EQ(json_get_str(json_get(with, "capabilities")), "CAP_FS_READ");
        ASSERT_EQ(json_get_int(json_get(with, "line")), 3);
        ASSERT(strncmp(json_get_str(json_get(none, "capabilities")), "none:", 5) == 0);
        const struct json_value *pat = pkt_first(&reply, "pattern");
        ASSERT_STR_EQ(json_get_str(json_get(pat, "status")), "ok");
        ASSERT_STR_EQ(json_get_str(json_get(pat, "enclosing")), "test_pk_case");
        ASSERT_STR_EQ(json_get_str(json_get(pat, "file")),
                      "tests/harness/src/test_pk_user.c");
        ASSERT(strstr(pkt_md(&reply), "PATTERN for pk_small_add") != NULL);
        zcl_command_reply_free(&reply);

        /* Eight 400-line functions at max_lines=120 cannot fit 64 KiB twice
         * over: the leaf must shrink max_lines, say so, and still fit. */
        const char *wide[8] = { "pk_wide_0", "pk_wide_1", "pk_wide_2",
                                "pk_wide_3", "pk_wide_4", "pk_wide_5",
                                "pk_wide_6", "pk_wide_7" };
        (void)zcl_packet_test_take_route_batches();
        (void)zcl_packet_test_take_impact_queries();
        pkt_call("Wide", wide, 8, NULL, 0, 120, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_int(json_get(&reply.data, "max_lines_effective")) <
               json_get_int(json_get(&reply.data, "max_lines")));
        ASSERT_EQ(zcl_packet_test_take_route_batches(), 1);
        ASSERT_EQ(zcl_packet_test_take_impact_queries(), 8);
        char *buf = malloc(70000);
        ASSERT(buf != NULL);
        size_t n = json_write(&reply.data, buf, 70000);
        free(buf);
        ASSERT(n > 0 && n <= 63488);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_deterministic(void)
{
    int failures = 0;
    TEST("code_packet: two runs with an unchanged generation and last-run artifact are byte-identical") {
        struct zcl_command_reply a, b;
        const char *syms[] = { "pk_small_add", "pk_long" };
        pkt_call("Same", syms, 2, NULL, 0, 0, &a);
        pkt_call("Same", syms, 2, NULL, 0, 0, &b);
        ASSERT(a.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(pkt_md(&a), pkt_md(&b));
        zcl_command_reply_free(&a);
        zcl_command_reply_free(&b);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

extern bool zcl_packet_test_merge(struct zcl_command_reply *reply,
                                  struct json_value *out);

static int test_code_packet_transfer(void)
{
    int failures = 0;
    TEST("code_packet: final transfer keeps the completed packet on allocation fault") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_index_build());
        size_t before = json_test_live_blocks();
        const char *syms[] = { "pk_small_add" };
        struct zcl_command_reply original, target;
        pkt_call("Transfer packet", syms, 1, NULL, 0, 20, &original);
        ASSERT(original.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get(&original.data, "name") != NULL);
        size_t len = json_write(&original.data, NULL, 0);
        char *expected = malloc(len + 1);
        char *actual = malloc(len + 1);
        ASSERT(expected != NULL && actual != NULL);
        (void)json_write(&original.data, expected, len + 1);
        zcl_command_reply_init(&target, "zcl.code_packet.v1");
        zcl_alloc_fault_fail_next("json_children");
        bool transferred = zcl_packet_test_merge(&target, &original.data);
        bool armed = zcl_alloc_fault_armed_label() != NULL;
        zcl_alloc_fault_clear();
        ASSERT(armed);
        ASSERT(transferred);
        ASSERT(json_get(&target.data, "name") != NULL);
        ASSERT_EQ(json_write(&target.data, actual, len + 1), len);
        ASSERT_STR_EQ(actual, expected);
        free(actual);
        free(expected);
        zcl_command_reply_free(&target);
        zcl_command_reply_free(&original);
        ASSERT_EQ(json_test_live_blocks(), before);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_transfer_prefilled(void)
{
    int failures = 0;
    TEST("code_packet: prefilled transfer appends and reports allocation failure") {
        size_t before = json_test_live_blocks();
        struct zcl_command_reply reply;
        struct json_value out;
        zcl_command_reply_init(&reply, "zcl.code_packet.v1");
        json_init(&out); json_set_object(&out);
        ASSERT(json_push_kv_str(&reply.data, "name", "prior"));
        ASSERT(json_push_kv_str(&out, "name", "packet"));
        ASSERT(zcl_packet_test_merge(&reply, &out));
        ASSERT_EQ(reply.data.num_children, 2);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "name")), "prior");
        ASSERT_STR_EQ(json_get_str(&reply.data.children[1]), "packet");
        zcl_command_reply_free(&reply);
        zcl_command_reply_init(&reply, "zcl.code_packet.v1");
        for (int i = 0; i < 8; i++)
            ASSERT(json_push_kv_int(&reply.data, "prior", i));
        zcl_alloc_fault_fail_next("json_children");
        bool transferred = zcl_packet_test_merge(&reply, &out);
        bool consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(consumed);
        ASSERT(!transferred);
        ASSERT_EQ(reply.data.num_children, 8);
        ASSERT_EQ(out.num_children, 1);
        json_free(&out);
        zcl_command_reply_free(&reply);
        ASSERT_EQ(json_test_live_blocks(), before);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    return failures;
}

extern bool zcl_packet_test_finish(struct zcl_command_reply *reply,
                                   struct json_value *out, const char *summary);

static int test_code_packet_transfer_late_failure(void)
{
    int failures = 0;
    TEST("code_packet: late transfer and summary failures preserve prior data") {
        size_t before = json_test_live_blocks();
        struct zcl_command_reply reply;
        struct json_value out;
        zcl_command_reply_init(&reply, "zcl.code_packet.v1");
        json_init(&out); json_set_object(&out);
        ASSERT(json_push_kv_str(&reply.data, "prior", "first"));
        ASSERT(json_push_kv_str(&reply.data, "prior", "second"));
        ASSERT(json_push_kv_str(&out, "name", "packet"));
        ASSERT(json_push_kv_str(&out, "goal", "work"));
        char expected[128], actual[128];
        size_t len = json_write(&reply.data, expected, sizeof(expected));
        zcl_alloc_fault_fail_nth("json_push_kv_key", 2);
        bool transferred = zcl_packet_test_merge(&reply, &out);
        bool consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(consumed);
        ASSERT(!transferred);
        ASSERT_EQ(json_write(&reply.data, actual, sizeof(actual)), len);
        ASSERT_STR_EQ(actual, expected);
        zcl_alloc_fault_fail_next("json_set_str");
        transferred = zcl_packet_test_finish(&reply, &out, "packet summary");
        consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(consumed);
        ASSERT(!transferred);
        ASSERT_EQ(json_write(&reply.data, actual, sizeof(actual)), len);
        ASSERT_STR_EQ(actual, expected);
        json_free(&out);
        zcl_command_reply_free(&reply);
        ASSERT_EQ(json_test_live_blocks(), before);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    return failures;
}

extern bool zcl_packet_test_tail(struct json_value *out);

static int test_code_packet_tail_failure(void)
{
    int failures = 0;
    TEST("code_packet: tail gate allocation failure refuses incomplete output") {
        size_t before = json_test_live_blocks();
        struct json_value out;
        zcl_alloc_fault_fail_next("json_copy_children");
        bool ok = zcl_packet_test_tail(&out);
        bool consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(consumed);
        ASSERT(!ok);
        json_free(&out);
        ASSERT_EQ(json_test_live_blocks(), before);
        ASSERT(zcl_packet_test_tail(&out));
        const struct json_value *gates = json_get(&out, "gates");
        ASSERT(gates != NULL && gates->type == JSON_ARR);
        ASSERT_EQ(gates->num_children, 2);
        ASSERT_STR_EQ(json_get_str(json_at(gates, 0)),
            "devbuild --wait make lint-fast");
        ASSERT_STR_EQ(json_get_str(json_at(gates, 1)),
            "devbuild --wait make test-parallel");
        json_free(&out);
        ASSERT_EQ(json_test_live_blocks(), before);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    return failures;
}

static int test_code_packet_batch_fallback(void)
{
    int failures = 0;
    TEST("code_packet: multi-path routes batch and preserve fallback output") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_index_build());
        size_t before = json_test_live_blocks();
        const char *files[] = { "core/modules/net/src/pk_service.c",
                                "tools/command/native_code_capsule.c",
                                "docs/new-notes.md" };
        struct zcl_command_reply normal, fallback, single;
        zcl_alloc_fault_fail_next("agent_impact_batch");
        pkt_call("Route one file", NULL, 0, files, 1, 20, &single);
        bool single_skipped = zcl_alloc_fault_armed_label() != NULL;
        zcl_alloc_fault_clear();
        ASSERT(single_skipped);
        ASSERT(single.status == ZCL_COMMAND_STATUS_PASSED);
        zcl_command_reply_free(&single);
        pkt_call("Route a mixed packet", NULL, 0, files, 3, 20, &normal);
        ASSERT(normal.status == ZCL_COMMAND_STATUS_PASSED);
        zcl_alloc_fault_fail_next("agent_impact_batch");
        pkt_call("Route a mixed packet", NULL, 0, files, 3, 20, &fallback);
        bool consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(consumed);
        ASSERT(fallback.status == ZCL_COMMAND_STATUS_PASSED);
        size_t len = json_write(&normal.data, NULL, 0);
        char *a = malloc(len + 1), *b = malloc(len + 1);
        ASSERT(a != NULL && b != NULL);
        (void)json_write(&normal.data, a, len + 1);
        ASSERT_EQ(json_write(&fallback.data, b, len + 1), len);
        ASSERT_STR_EQ(a, b);
        free(a); free(b);
        const struct json_value *rows = json_get(&normal.data, "tests");
        ASSERT(rows && rows->type == JSON_ARR);
        ASSERT_EQ(rows->num_children, 3);
        for (size_t i = 0; i < 3; i++)
            ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, i), "file")), files[i]);
        ASSERT(json_get_bool(json_get(json_at(rows, 0), "consensus_risk")));
        zcl_command_reply_free(&normal);
        zcl_command_reply_free(&fallback);
        ASSERT_EQ(json_test_live_blocks(), before);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static bool pkt_partial_compare(void)
{
    const char *files[] = { "tools/command/native_code_capsule.c",
                            "core/modules/net/src/pk_small.c" };
    struct zcl_command_reply partial, scalar;
    pkt_call("Partial routing", NULL, 0, files, 2, 20, &partial);
    zcl_alloc_fault_fail_next("agent_impact_batch");
    pkt_call("Partial routing", NULL, 0, files, 2, 20, &scalar);
    bool consumed = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    size_t len = json_write(&partial.data, NULL, 0);
    char *a = malloc(len + 1), *b = malloc(len + 1);
    const struct json_value *row = pkt_first(&partial, "tests");
    const struct json_value *groups = json_get(row, "test_groups");
    bool ok = consumed && partial.status == ZCL_COMMAND_STATUS_PASSED &&
              scalar.status == ZCL_COMMAND_STATUS_PASSED && a && b &&
              json_get_bool(json_get(row, "matched")) && groups &&
              groups->type == JSON_ARR && groups->num_children > 0;
    if (ok) {
        (void)json_write(&partial.data, a, len + 1);
        ok = json_write(&scalar.data, b, len + 1) == len && strcmp(a, b) == 0;
    }
    free(a); free(b);
    zcl_command_reply_free(&partial);
    zcl_command_reply_free(&scalar);
    return ok;
}

static bool pkt_partial_route_fallback(void)
{
    char cwd[4096], dir[4096];
    if (!getcwd(cwd, sizeof(cwd)) || !test_mkdtemp(dir, sizeof(dir), "packet_routes"))
        return false;
    bool entered = chdir(dir) == 0;
    bool ok = entered;
    if (ok) ok = pkt_fixture() &&
        pkt_write("tests/harness/src/test_code_packet.c",
                  "const char *x = \"native_code_capsule\";\n") && pkt_index_build();
    if (ok) ok = pkt_partial_compare();
    if (entered && chdir(cwd) != 0) ok = false;
    if (test_rm_rf_recursive(dir) != 0) ok = false;
    return ok;
}

static int test_code_packet_partial_routes(void)
{
    int failures = 0;
    TEST("code_packet: incomplete referrer scan falls back per path") {
        size_t before = json_test_live_blocks();
        ASSERT(pkt_partial_route_fallback());
        ASSERT_EQ(json_test_live_blocks(), before);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_files_only_retry(void)
{
    int failures = 0;
    TEST("code_packet: files-only fit reuses assembled evidence") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_index_build());
        struct json_value input;
        json_init(&input);
        const char *text = "{\"goal\":\"Files only\",\"files\":[\"core/modules/net/src/pk_small.c\",\"docs/" "notes.md\"],\"max_lines\":120}";
        ASSERT(json_read(&input, text, strlen(text)));
        size_t before = json_test_live_blocks();
        struct zcl_command_reply full, tight, refused;
        pkt_run(PKT_FIX, &input, &full);
        ASSERT(full.status == ZCL_COMMAND_STATUS_PASSED);
        const char *summary = json_get_str(json_get(&full.data, "summary"));
        ASSERT(summary != NULL);
        size_t out_len = json_write(&full.data, NULL, 0) - strlen(summary) - (sizeof(",\"summary\":\"\"") - 1);
        ASSERT(out_len > 4096);
        zcl_alloc_fault_fail_nth("agent_impact_batch", 2);
        pkt_run_budget(PKT_FIX, &input, out_len + 2047, &tight);
        bool armed = zcl_alloc_fault_armed_label() != NULL;
        zcl_alloc_fault_clear();
        ASSERT(armed);
        ASSERT(tight.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&tight.data, "max_lines_effective")), 80);
        for (size_t i = 0; i < full.data.num_children; i++)
            if (strcmp(full.data.keys[i], "max_lines_effective") == 0)
                json_set_int(&full.data.children[i], 80);
        size_t len = json_write(&full.data, NULL, 0);
        char *a = malloc(len + 1), *b = malloc(len + 1);
        ASSERT(a && b);
        (void)json_write(&full.data, a, len + 1);
        ASSERT_EQ(json_write(&tight.data, b, len + 1), len);
        ASSERT_STR_EQ(a, b);
        free(a); free(b);
        zcl_alloc_fault_fail_nth("agent_impact_batch", 2);
        pkt_run_budget(PKT_FIX, &input, out_len + 2046, &refused);
        armed = zcl_alloc_fault_armed_label() != NULL;
        zcl_alloc_fault_clear();
        ASSERT(armed);
        ASSERT_STR_EQ(refused.error.code, "PACKET_TOO_LARGE");
        zcl_command_reply_free(&full);
        zcl_command_reply_free(&tight);
        zcl_command_reply_free(&refused);
        ASSERT_EQ(json_test_live_blocks(), before);
        json_free(&input);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_exact_symbol_total(void)
{
    int failures = 0;
    TEST("code_packet: per-file symbol totals include rows beyond 64") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        char text[8192];
        size_t used = 0;
        for (int i = 0; i < 64; i++) {
            int n = snprintf(text + used, sizeof(text) - used,
                             "static int pk_exact_%d(void) { return %d; }\n", i, i);
            ASSERT(n > 0 && (size_t)n < sizeof(text) - used);
            used += (size_t)n;
        }
        ASSERT(pkt_write("core/modules/net/src/pk_exact.c", text));
        ASSERT(pkt_index_build());
        const char *files[] = { "core/modules/net/src/pk_many.c",
                                "core/modules/net/src/pk_exact.c" };
        struct zcl_command_reply reply;
        pkt_call("Count file symbols", NULL, 0, files, 2, 20, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *rows = json_get(&reply.data, "files");
        ASSERT(rows && rows->num_children == 2);
        ASSERT_EQ(json_get_int(json_get(json_at(rows, 0), "symbols_total")), 70);
        ASSERT_EQ(json_get_int(json_get(json_at(rows, 1), "symbols_total")), 64);
        ASSERT(strstr(pkt_md(&reply), "(+46 more)") != NULL);
        ASSERT(strstr(pkt_md(&reply), "(+40 more)") != NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_exact_name(void)
{
    int failures = 0;
    TEST("code_packet: exact symbol survives many substring matches") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_index_build());
        const char *symbols[] = { "pk_aux" };
        struct zcl_command_reply reply;
        pkt_call("Inspect exact symbol", symbols, 1, NULL, 0, 20, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "status")), "ok");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "file")), "core/modules/net/src/pk_service.c");
        char at[300];
        (void)snprintf(at, sizeof(at), "%s:%lld", "core/modules/net/src/pk_service.c",
                       (long long)json_get_int(json_get(ex, "site_line")));
        const struct json_value *claims = json_get(&reply.data, "claims");
        bool found = false;
        for (size_t i = 0; claims && i < claims->num_children; i++) {
            const struct json_value *row = json_at(claims, i);
            const char *text = json_get_str(json_get(row, "claim"));
            if (text && strcmp(text, "symbol pk_aux is defined once") == 0) {
                ASSERT(json_get_bool(json_get(row, "value")));
                ASSERT_STR_EQ(json_get_str(json_get(row, "at")), at);
                found = true;
            }
        }
        ASSERT(found);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static const struct json_value *pkt_named_claim(const struct zcl_command_reply *reply,
                                                const char *name)
{
    const struct json_value *claims = json_get(&reply->data, "claims");
    for (size_t i = 0; claims && i < claims->num_children; i++) {
        const struct json_value *row = json_at(claims, i);
        const char *text = json_get_str(json_get(row, "claim"));
        if (text && strcmp(text, name) == 0) return row;
    }
    return NULL;
}

static int test_code_packet_exact_capped(void)
{
    int failures = 0;
    TEST("code_packet: genuinely capped exact results remain conservative") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        char path[160];
        for (int i = 0; i < 65; i++) {
            (void)snprintf(path, sizeof(path), "core/modules/net/src/pk_repeat_%02d.c", i);
            ASSERT(pkt_write(path, "static int packet_collision(void) { return 1; }\n"));
        }
        ASSERT(pkt_index_build());
        const char *symbols[] = { "packet_collision" };
        const char *files[] = { "core/modules/net/src/pk_repeat_00.c",
                                "core/modules/net/src/pk_repeat_01.c" };
        struct zcl_command_reply reply;
        pkt_call("Capped globally", symbols, 1, NULL, 0, 20, &reply);
        const struct json_value *ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "status")), "lookup_capped");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "declaration_candidates_status")), "lookup_capped");
        ASSERT(pkt_named_claim(&reply, "symbol packet_collision is defined once") == NULL);
        const struct json_value *claim = pkt_named_claim(&reply, "global definition count for packet_collision is known");
        ASSERT(claim && !json_get_bool(json_get(claim, "value")));
        ASSERT_STR_EQ(json_get_str(json_get(claim, "at")), "exact lookup incomplete; uniqueness unproven");
        zcl_command_reply_free(&reply);
        pkt_call("Capped scoped", symbols, 1, files, 1, 20, &reply);
        ex = pkt_first(&reply, "excerpts");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "status")), "ok");
        ASSERT_STR_EQ(json_get_str(json_get(ex, "file")), files[0]);
        ASSERT(pkt_named_claim(&reply, "symbol packet_collision is defined once") == NULL);
        claim = pkt_named_claim(&reply, "global definition count for packet_collision is known");
        ASSERT(claim && !json_get_bool(json_get(claim, "value")));
        ASSERT_STR_EQ(json_get_str(json_get(claim, "at")), "exact lookup incomplete; uniqueness unproven");
        zcl_command_reply_free(&reply);
        pkt_call("Capped scoped ambiguity", symbols, 1, files, 2, 20, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "excerpts"), "status")), "ambiguous");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static bool pkt_add_aux_variant(int line_delta, const char *declaration)
{
    struct codeindex *ci = codeindex_open(PKT_FIX);
    if (!ci) return false;
    struct ci_symbol symbol;
    bool found = false;
    bool ok = codeindex_symbol(ci, "pk_aux", &symbol, &found) && found;
    codeindex_close(ci);
    struct ci_store *store = ci_store_open_path(PKT_FIX "/.codeindex/index.kv");
    if (!store) return false;
    if (ok) {
        symbol.def_line += line_delta;
        (void)snprintf(symbol.decl_path, sizeof(symbol.decl_path), "%s", declaration);
        symbol.decl_line = 1;
        ok = ci_store_put_symbol(store, &symbol);
    }
    ci_store_close(store);
    return ok;
}

static bool pkt_corrupt_aux(void)
{
    struct ci_store *store = ci_store_open_path(PKT_FIX "/.codeindex/index.kv");
    if (!store) return false;
    bool ok = sqlite3_exec(ci_store_db(store),
        "UPDATE symbols SET row_sha3=zeroblob(32) WHERE name='pk_aux'",
        NULL, NULL, NULL) == SQLITE_OK;
    ci_store_close(store);
    return ok;
}

static int test_code_packet_definition_evidence(void)
{
    int failures = 0;
    TEST("code_packet: uniqueness uses distinct verified definition sites") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_write("core/modules/net/include/net/only_decl.h", "int packet_only_decl(void);\n"));
        ASSERT(pkt_index_build());
        ASSERT(pkt_add_aux_variant(0, "core/modules/net/include/net/duplicate.h"));
        const char *symbols[] = { "pk_aux" };
        struct zcl_command_reply reply;
        pkt_call("Duplicate definition site", symbols, 1, NULL, 0, 20, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "excerpts"), "status")), "ok");
        const struct json_value *claim = pkt_named_claim(&reply, "symbol pk_aux is defined once");
        ASSERT(claim && json_get_bool(json_get(claim, "value")));
        zcl_command_reply_free(&reply);
        ASSERT(pkt_add_aux_variant(1, "core/modules/net/include/net/other.h"));
        pkt_call("Distinct definition sites", symbols, 1, NULL, 0, 20, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "excerpts"), "status")), "ambiguous");
        claim = pkt_named_claim(&reply, "symbol pk_aux is defined once");
        ASSERT(claim && !json_get_bool(json_get(claim, "value")));
        zcl_command_reply_free(&reply);
        ASSERT(pkt_corrupt_aux());
        pkt_call("Corrupt exact symbol", symbols, 1, NULL, 0, 20, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "excerpts"), "status")), "lookup_failed");
        ASSERT(pkt_named_claim(&reply, "symbol pk_aux is defined once") == NULL);
        claim = pkt_named_claim(&reply, "global definition count for pk_aux is known");
        ASSERT(claim && !json_get_bool(json_get(claim, "value")));
        ASSERT_STR_EQ(json_get_str(json_get(claim, "at")), "exact lookup incomplete; uniqueness unproven");
        zcl_command_reply_free(&reply);
        const char *decl[] = { "packet_only_decl" };
        pkt_call("Declaration only", decl, 1, NULL, 0, 20, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "excerpts"), "status")), "declaration_only");
        claim = pkt_named_claim(&reply, "symbol packet_only_decl is defined once");
        ASSERT(claim && !json_get_bool(json_get(claim, "value")));
        ASSERT_STR_EQ(json_get_str(json_get(claim, "at")), "declaration only: core/modules/net/include/net/only_decl.h:1");
        zcl_command_reply_free(&reply);
        const char *missing[] = { "packet_unfound_symbol" };
        pkt_call("Missing exact symbol", missing, 1, NULL, 0, 20, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "excerpts"), "status")), "not_found");
        claim = pkt_named_claim(&reply, "symbol packet_unfound_symbol is defined once");
        ASSERT(claim && !json_get_bool(json_get(claim, "value")));
        ASSERT_STR_EQ(json_get_str(json_get(claim, "at")), "not in the code index");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_impact_failure(void)
{
    int failures = 0;
    TEST("code_packet: failed impact traversal refuses unobserved counts") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_index_build());
        const char *files[] = { "core/modules/net/src/pk_small.c" };
        struct zcl_command_reply reply;
        pkt_call("Inspect dependents", NULL, 0, files, 1, 20, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *impact = pkt_first(&reply, "impact");
        ASSERT(impact && json_get_int(json_get(impact, "transitive_dependents")) > 0);
        ASSERT_STR_EQ(json_get_str(json_get(impact, "include_dimension")), "no-include-graph");
        zcl_command_reply_free(&reply);
        const char *empty[] = { "core/modules/net/src/pk_long.c" };
        pkt_call("No dependents", NULL, 0, empty, 1, 20, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        impact = pkt_first(&reply, "impact");
        ASSERT(impact && json_get_int(json_get(impact, "direct_dependents")) == 0);
        ASSERT_EQ(json_get_int(json_get(impact, "transitive_dependents")), 0);
        ASSERT_STR_EQ(json_get_str(json_get(impact, "include_dimension")), "no-include-graph");
        zcl_command_reply_free(&reply);
        size_t before = json_test_live_blocks();
        for (unsigned nth = 1; nth <= 2; nth++) {
            zcl_alloc_fault_fail_nth("ci_closure_refbuf", nth);
            pkt_call("Inspect dependents", NULL, 0, files, 1, 20, &reply);
            bool consumed = zcl_alloc_fault_armed_label() == NULL;
            zcl_alloc_fault_clear();
            ASSERT(consumed);
            ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
            ASSERT_STR_EQ(reply.error.code, "PACKET_IMPACT_UNAVAILABLE");
            ASSERT(reply.error.retryable);
            ASSERT(json_empty(&reply.data));
            zcl_command_reply_free(&reply);
            ASSERT_EQ(json_test_live_blocks(), before);
        }
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static bool pkt_reverse_include_fixture(void)
{
    if (!pkt_fixture() || !pkt_write("core/modules/net/include/net/shared.h", "int shared(void);\n"))
        return false;
    for (int i = 0; i < 121; i++) {
        char src[160], dep[160], text[512];
        (void)snprintf(src, sizeof(src), "core/modules/net/src/impact_reader_%03d.c", i);
        (void)snprintf(dep, sizeof(dep), "build/obj/impact_reader_%03d.d", i);
        (void)snprintf(text, sizeof(text), "build/obj/impact_reader_%03d.o: %s core/modules/net/include/net/shared.h\n", i, src);
        if (!pkt_write(src, "int impact_reader(void) { return 1; }\n") || !pkt_write(dep, text))
            return false;
    }
    return pkt_index_build();
}

static int test_code_packet_reverse_impact_failure(void)
{
    int failures = 0;
    TEST("code_packet: reverse include failure refuses unobserved count") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_reverse_include_fixture());
        const char *files[] = { "core/modules/net/include/net/shared.h" };
        struct zcl_command_reply reply;
        pkt_call("Inspect include readers", NULL, 0, files, 1, 20, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *impact = pkt_first(&reply, "impact");
        ASSERT(impact && json_get_int(json_get(impact, "include_dependents")) == 120);
        ASSERT_STR_EQ(json_get_str(json_get(impact, "include_dimension")), "closure-truncated");
        zcl_command_reply_free(&reply);
        size_t before = json_test_live_blocks();
        zcl_alloc_fault_fail_next("ci_revinc_probe");
        pkt_call("Inspect include readers", NULL, 0, files, 1, 20, &reply);
        bool consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(consumed);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "PACKET_IMPACT_UNAVAILABLE");
        ASSERT(reply.error.retryable && json_empty(&reply.data));
        zcl_command_reply_free(&reply);
        ASSERT_EQ(json_test_live_blocks(), before);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_previous_failure(void)
{
    int failures = 0;
    TEST("code_packet: previous failures are routed, deduplicated and revision-unbound") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_index_build());
        const char *files[] = { "tools/command/native_code_capsule.c" };
        struct zcl_command_reply reply;
        pkt_call("Previous failure evidence", NULL, 0, files, 1, 20, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *failure = json_get(&reply.data, "previous_failure");
        ASSERT(failure && failure->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(failure, "status")), "no run recorded");
        ASSERT_STR_EQ(json_get_str(json_get(failure, "source")),
                      ".cache/test-timing/last-run.json");
        ASSERT(json_get(failure, "revision_binding") == NULL);
        ASSERT_EQ(json_size(json_get(failure, "failed_groups")), 0u);
        zcl_command_reply_free(&reply);

        ASSERT(pkt_write(".cache/test-timing/last-run.json",
            "{\"groups\":[{\"name\":\"code_capsule\",\"rc\":1},"
            "{\"name\":\"test_code_capsule\",\"rc\":1},"
            "{\"name\":\"unrelated_group\",\"rc\":1},"
            "{\"name\":\"command_registry_catalog\",\"rc\":0}]}"));
        pkt_call("Previous failure evidence", NULL, 0, files, 1, 20, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        failure = json_get(&reply.data, "previous_failure");
        ASSERT_STR_EQ(json_get_str(json_get(failure, "status")), "recorded");
        ASSERT_STR_EQ(json_get_str(json_get(failure, "revision_binding")),
                      "unbound_last_run");
        const struct json_value *groups = json_get(failure, "failed_groups");
        ASSERT_EQ(json_size(groups), 1u);
        ASSERT_STR_EQ(json_get_str(json_at(groups, 0)), "test_code_capsule");
        ASSERT(strstr(pkt_md(&reply),
                      "PREVIOUS FAILURE (unbound_last_run): test_code_capsule") != NULL);
        ASSERT(strstr(pkt_md(&reply), "unrelated_group") == NULL);
        zcl_command_reply_free(&reply);

        ASSERT(pkt_write(".cache/test-timing/last-run.json", "{not json"));
        pkt_call("Previous failure evidence", NULL, 0, files, 1, 20, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        failure = json_get(&reply.data, "previous_failure");
        ASSERT_STR_EQ(json_get_str(json_get(failure, "status")), "unavailable");
        ASSERT(json_get(failure, "revision_binding") == NULL);
        ASSERT_EQ(json_size(json_get(failure, "failed_groups")), 0u);
        ASSERT(strstr(pkt_md(&reply), "PREVIOUS FAILURE: unavailable") != NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_index_recovery(void)
{
    int failures = 0;
    TEST("code_packet: absent and stale indexes advise code.map") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        unsigned long long before = 0, after = 0;
        int n_before = 0, n_after = 0;
        pkt_tree(PKT_FIX, &before, &n_before);
        const char *syms[] = { "pk_small_add" };
        struct zcl_command_reply reply;
        pkt_call("Recover index", syms, 1, NULL, 0, 20, &reply);
        ASSERT_STR_EQ(reply.error.code, "CODEINDEX_ABSENT");
        ASSERT(reply.next_count > 0);
        ASSERT_STR_EQ(reply.next[0].command, "code.map");
        ASSERT_STR_EQ(reply.next[0].input_json, "{}");
        ASSERT(strstr(reply.error.message, "code.map") != NULL);
        zcl_command_reply_free(&reply);
        pkt_tree(PKT_FIX, &after, &n_after);
        ASSERT_EQ(n_before, n_after);
        ASSERT(before == after);
        ASSERT(pkt_index_build());
        ASSERT(pkt_write("core/modules/net/src/pk_small.c", PKT_SMALL "/* changed */\n"));
        pkt_call("Recover stale index", syms, 1, NULL, 0, 20, &reply);
        ASSERT_STR_EQ(reply.error.code, "CODEINDEX_STALE");
        ASSERT(reply.next_count > 0);
        ASSERT_STR_EQ(reply.next[0].command, "code.map");
        ASSERT_STR_EQ(reply.next[0].input_json, "{}");
        ASSERT(strstr(reply.error.message, "code.map") != NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_root_routes(void)
{
    int failures = 0;
    TEST("code_packet: routes referrers from the selected source root") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_write("tools/command/packet_root_probe.c", "int packet_root_probe(void) { return 0; }\n"));
        ASSERT(pkt_write("tests/harness/src/test_dev_job.c",
                         "const char *s = \"packet_root_probe\";\n"));
        ASSERT(pkt_write("tests/harness/src/packet_windows_fixture.c", "int fixture;\n"));
        ASSERT(pkt_write("platform/modules/platform/tests/windows_acceptance.mk",
                         "ZCL_WINDOWS_ACCEPTANCE_probe_SOURCES := tests/harness/src/packet_windows_fixture.c\n"));
        ASSERT(pkt_write("tools/lint/lintc/empty.c", "int empty;\n"));
        ASSERT(pkt_index_build());
        char cwd[4096], root[4096];
        ASSERT(getcwd(cwd, sizeof cwd));
        int n = snprintf(root, sizeof root, "%s/%s", cwd, PKT_FIX);
        ASSERT(n > 0 && (size_t)n < sizeof root);
        struct json_value input;
        json_init(&input);
        const char *text = "{\"goal\":\"Root routes\",\"files\":[\"tools/command/packet_root_probe.c\"],\"max_lines\":20}";
        ASSERT(json_read(&input, text, strlen(text)));
        struct zcl_command_reply reply;
        pkt_run(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *groups = json_get(pkt_first(&reply, "tests"), "test_groups");
        ASSERT(json_get(pkt_first(&reply, "tests"), "test_groups_truncated") != NULL);
        ASSERT(!json_get_bool(json_get(pkt_first(&reply, "tests"), "test_groups_truncated")));
        ASSERT(json_get(&reply.data, "test_guidance_incomplete") != NULL);
        ASSERT(!json_get_bool(json_get(&reply.data, "test_guidance_incomplete")));
        ASSERT(json_get(&reply.data, "group_inventory_truncated") != NULL);
        ASSERT(!json_get_bool(json_get(&reply.data, "group_inventory_truncated")));
        bool found = false;
        for (size_t i = 0; i < json_size(groups); i++)
            if (strcmp(json_get_str(json_at(groups, i)), "dev_job") == 0) found = true;
        ASSERT(found);
        zcl_command_reply_free(&reply);
        json_free(&input);
        json_init(&input);
        text = "{\"goal\":\"Root routes\",\"files\":[\"tools/command/packet_root_probe.c\",\"tests/harness/src/packet_windows_fixture.c\"],\"max_lines\":20,\"include_markdown\":true}";
        ASSERT(json_read(&input, text, strlen(text)));
        pkt_run(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *rows = json_get(&reply.data, "tests");
        ASSERT_EQ(json_size(rows), 2);
        ASSERT(json_get_bool(json_get(json_at(rows, 1), "matched")));
        groups = json_get(json_at(rows, 0), "test_groups");
        found = false;
        for (size_t i = 0; i < json_size(groups); i++)
            if (strcmp(json_get_str(json_at(groups, i)), "dev_job") == 0) found = true;
        ASSERT(found);
        zcl_command_reply_free(&reply);
        json_free(&input);
#if !defined(_WIN32)
        ASSERT(symlink("absent.c", PKT_FIX "/tests/harness/src/test_missing.c") == 0);
        json_init(&input);
        ASSERT(json_read(&input, text, strlen(text)));
        pkt_run(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(pkt_first(&reply, "tests"), "test_evidence_unavailable")));
        ASSERT(json_get_bool(json_get(&reply.data, "test_guidance_incomplete")));
        ASSERT(strstr(pkt_md(&reply), "Test guidance is incomplete") != NULL);
        zcl_command_reply_free(&reply);
        json_free(&input);
#endif
        PASS();
    } _test_next:;
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_group_spelling(void)
{
    int failures = 0;
    TEST("code_packet: short execution names resolve to the same exact groups") {
        struct pk_facts facts = {0};
        char gates[PK_GATES][PK_GATE_LEN];
        const char *prefix = "devbuild --wait make -j8 t-fast-exact ONLY=";
        size_t len = strlen(prefix);
        for (size_t i = 0; i < zcl_test_group_catalog_count() && len < PK_GATE_LEN; i++) {
            const char *id = zcl_test_group_catalog_at(i);
            if (strlen(id) < 40 || strlen(id) >= 64) continue;
            ASSERT(facts.ngroup < PK_GROUPS_MAX);
            len += strlen(id) + (facts.ngroup > 0);
            struct pk_group_line *g = &facts.group[facts.ngroup++];
            (void)snprintf(g->plan, sizeof(g->plan), "%s", id);
        }
        ASSERT(len >= PK_GATE_LEN);
        ASSERT_EQ(pk_gate_lines(&facts, gates), 2u);
        ASSERT(strncmp(gates[0], prefix, strlen(prefix)) == 0);
        char *token = gates[0] + strlen(prefix);
        for (int i = 0; i < facts.ngroup; i++) {
            char resolved[ZCL_TEST_GROUP_FULL_MAX];
            char *comma = strchr(token, ',');
            ASSERT((comma != NULL) == (i + 1 < facts.ngroup));
            if (comma) *comma = '\0';
            ASSERT(zcl_test_group_resolve_exact(token, resolved));
            ASSERT_STR_EQ(resolved, facts.group[i].plan);
            if (comma) token = comma + 1;
        }
        PASS();
    } _test_next:;
    return failures;
}

static bool pkt_same_value(const struct json_value *a, const struct json_value *b);

static int test_code_packet_group_inventory_bound(void)
{
    int failures = 0;
    TEST("code_packet: bounded group inventory reports incomplete guidance") {
        const char *paths[] = {"tests/harness/src/packet_probe_alpha.fixture",
            "tests/harness/src/packet_probe_bravo.fixture", "tests/harness/src/packet_probe_charlie.fixture"};
        const char *stems[] = {"packet_probe_alpha.fixture", "packet_probe_bravo.fixture", "packet_probe_charlie.fixture"};
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i)
            ASSERT(pkt_write(paths[i], "int fixture(void) { return 0; }\n"));
        for (size_t i = 0; i < 39; ++i) {
            const char *group = zcl_test_group_catalog_at(i);
            char path[256], body[128];
            ASSERT(group != NULL);
            int n = snprintf(path, sizeof(path), "tests/harness/src/%s.c", group);
            ASSERT(n > 0 && (size_t)n < sizeof(path));
            n = snprintf(body, sizeof(body), "const char *s = \"%s\";\n", stems[i / 13]);
            ASSERT(n > 0 && (size_t)n < sizeof(body));
            ASSERT(pkt_write(path, body));
        }
        /* The tools rule adds make_lint_gates. The first 13 harness literals
         * also name this tool, and the sorted final referrer is a family. */
        ASSERT(pkt_write("tools/packet_probe_alpha.c", "int packet_probe_alpha(void) { return 0; }\n"));
        ASSERT(pkt_write("tools/packet_probe_alpha.h", "int packet_probe_alpha(void);\n"));
        ASSERT(pkt_write("build/obj/packet_probe_alpha.d",
                         "build/obj/packet_probe_alpha.o: tools/packet_probe_alpha.c tools/packet_probe_alpha.h\n"));
        ASSERT(pkt_write("tests/harness/src/test_zcode_package_dev.c",
                         "const char *s = \"packet_probe_alpha\";\n"));
        ASSERT(pkt_index_build());
        struct zcl_command_reply reply, replay;
        struct json_value input;
        json_init(&input);
        const char *text = "{\"goal\":\"Display cap\",\"files\":[\"tools/packet_probe_alpha.c\"],\"max_lines\":20}";
        ASSERT(json_read(&input, text, strlen(text)));
        pkt_run_cursor(PKT_FIX, &input, 0, "packet-v1", &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *context = json_get(&reply.data, "context");
        const struct json_value *row = json_at(json_get(context, "tests"), 0);
        ASSERT_EQ(json_size(json_get(row, "test_groups")), 12u);
        ASSERT_EQ(json_size(json_get(row, "groups")), 13u); /* shown plus route */
        ASSERT_EQ(json_get_int(json_get(row, "test_groups_retained_count")), 15);
        ASSERT(json_get_bool(json_get(row, "test_groups_truncated")));
        ASSERT(!json_get_bool(json_get(row, "groups_lost")));
        ASSERT(!json_get_bool(json_get(&reply.data, "dependencies_incomplete")));
        ASSERT(!json_get_bool(json_get(&reply.data, "group_inventory_truncated")));
        ASSERT(!json_get_bool(json_get(&reply.data, "test_guidance_incomplete")));
        const struct json_value *gates = json_get(&reply.data, "gates");
        ASSERT_EQ(json_size(gates), 2u);
        const char *gate = json_get_str(json_at(gates, 0));
        const char *prefix = "devbuild --wait make -j8 t-fast-exact ONLY=";
        ASSERT(gate && strncmp(gate, prefix, strlen(prefix)) == 0);
        char family[PK_GATE_LEN];
        ASSERT(zcl_test_group_family_csv("make_lint_gates", family, sizeof(family)));
        ASSERT(strncmp(gate + strlen(prefix), family, strlen(family)) == 0);
        for (size_t i = 0; i < 13; ++i) {
            char token[ZCL_TEST_GROUP_FULL_MAX + 2];
            (void)snprintf(token, sizeof(token), ",%s,", zcl_test_group_catalog_at(i));
            ASSERT(strstr(gate, token) != NULL);
        }
        ASSERT(zcl_test_group_family_csv("zcode_package_dev", family, sizeof(family)));
        ASSERT(strstr(gate, family) != NULL);
        ASSERT_STR_EQ(json_get_str(json_at(gates, 1)),
                      "devbuild --wait make lint-fast-preflight # conservative for C sources");
        const char *cursor = json_get_str(json_get(&reply.data, "packet_cursor"));
        ASSERT(cursor && strlen(cursor) == 64);
        pkt_run_cursor(PKT_FIX, &input, 0, cursor, &replay);
        ASSERT(replay.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(&replay.data, "context_unchanged")));
        ASSERT(!json_get(&replay.data, "context"));
        ASSERT(!json_get_bool(json_get(&replay.data, "test_guidance_incomplete")));
        ASSERT(pkt_same_value(gates, json_get(&replay.data, "gates")));
        zcl_command_reply_free(&replay);
        zcl_command_reply_free(&reply);
        json_free(&input);

        pkt_call("Bounded groups", NULL, 0, paths, 3, 20, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(pkt_first(&reply, "tests"), "test_groups_truncated")));
        const struct json_value *first = pkt_first(&reply, "tests");
        size_t shown = json_size(json_get(first, "test_groups"));
        ASSERT(shown <= 12 && json_get_int(json_get(first, "test_groups_retained_count")) > (int64_t)shown);
        ASSERT(!json_get_bool(json_get(first, "groups_lost")));
        ASSERT(json_get_bool(json_get(&reply.data, "group_inventory_truncated")));
        ASSERT(json_get_bool(json_get(&reply.data, "test_guidance_incomplete")));
        gates = json_get(&reply.data, "gates");
        ASSERT_STR_EQ(json_get_str(json_at(gates, json_size(gates) - 1)),
                      "devbuild --wait make test-parallel");
        ASSERT(strstr(pkt_md(&reply), "Test guidance is incomplete") != NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_unmatched(void)
{
    int failures = 0;
    struct zcl_command_reply reply = {0};
    TEST("code_packet: complete includes cannot substitute for missing test rules") {
        test_rm_rf_recursive(PKT_FIX);
        const char *files[] = {"platform/modules/packet/src/isolated.c"};
        ASSERT(pkt_write(files[0], "int isolated(void) { return 0; }\n"));
        ASSERT(pkt_write("platform/modules/packet/include/local.h", "int isolated(void);\n"));
        ASSERT(pkt_write("build/obj/isolated.d",
                         "build/obj/isolated.o: platform/modules/packet/src/isolated.c "
                         "platform/modules/packet/include/local.h\n"));
        ASSERT(pkt_index_build());
        pkt_call("Check isolated file", NULL, 0, files, 1, 20, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&reply, "impact"), "include_dimension")), "complete");
        ASSERT(!json_get_bool(json_get(&reply.data, "dependencies_incomplete")));
        const struct json_value *row = pkt_first(&reply, "tests");
        ASSERT(row && !json_get_bool(json_get(row, "matched")));
        ASSERT_EQ(json_size(json_get(row, "test_groups")), 0u);
        ASSERT(json_get_bool(json_get(&reply.data, "test_guidance_incomplete")));
        const struct json_value *gates = json_get(&reply.data, "gates");
        ASSERT_STR_EQ(json_get_str(json_at(gates, json_size(gates) - 1)),
                      "devbuild --wait make test-parallel");
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static void pkt_call_target(int mode, const char *symbol, const char *cursor,
                            struct zcl_command_reply *reply)
{
    struct json_value in, symbols;
    json_init(&in); json_set_object(&in);
    json_init(&symbols); json_set_array(&symbols);
    pkt_push_str(&symbols, symbol);
    (void)json_push_kv_str(&in, "goal", "Inspect fixture");
    (void)json_push_kv(&in, "symbols", &symbols);
    (void)json_push_kv_int(&in, "max_lines", 20);
    if (mode == 1 || mode == 2)
        (void)json_push_kv_bool(&in, "include_markdown", mode == 1);
    if (mode == 3)
        (void)json_push_kv_str(&in, "include_markdown", "false");
    pkt_run_cursor(PKT_FIX, &in, 0, cursor, reply);
    json_free(&symbols); json_free(&in);
}

static void pkt_call_format(int mode, const char *cursor, struct zcl_command_reply *reply)
{
    pkt_call_target(mode, "pk_small_add", cursor, reply);
}

static void pkt_call_markdown(int mode, struct zcl_command_reply *reply)
{
    pkt_call_format(mode, NULL, reply);
}

static bool pkt_same_value(const struct json_value *a, const struct json_value *b)
{
    if (!a || !b) return false;
    size_t n = json_write(a, NULL, 0);
    if (!n || n != json_write(b, NULL, 0)) return false;
    char *x = malloc(n + 1), *y = malloc(n + 1);
    bool ok = x && y && json_write(a, x, n + 1) == n &&
              json_write(b, y, n + 1) == n && strcmp(x, y) == 0;
    free(x); free(y);
    return ok;
}

static int test_code_packet_structured_only(void)
{
    int failures = 0;
    struct zcl_command_reply normal, explicit_true, structured, invalid;
    zcl_command_reply_init(&normal, "zcl.code_packet.v1");
    zcl_command_reply_init(&explicit_true, "zcl.code_packet.v1");
    zcl_command_reply_init(&structured, "zcl.code_packet.v1");
    zcl_command_reply_init(&invalid, "zcl.code_packet.v1");
    TEST("code_packet: the default is structured data; include_markdown=true renders the document") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_index_build());
        pkt_call_markdown(0, &normal);
        pkt_call_markdown(1, &explicit_true);
        pkt_call_markdown(2, &structured);
        pkt_call_markdown(3, &invalid);
        ASSERT(normal.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(explicit_true.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(structured.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(invalid.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(invalid.error.code, "BAD_INCLUDE_MARKDOWN");
        /* The default is the structured form, whole value: no document, and
         * the two prose fields only the structured form carries. */
        ASSERT(pkt_same_value(&normal.data, &structured.data));
        ASSERT(json_get(&normal.data, "markdown") == NULL);
        ASSERT(json_get(&normal.data, "keep_unchanged") != NULL);
        ASSERT(json_get(&normal.data, "packer_notes") != NULL);
        /* The document replaces those two fields; every other field of the
         * packet is the same value in both forms. */
        ASSERT(json_get(&explicit_true.data, "markdown") != NULL);
        ASSERT(json_get(&explicit_true.data, "keep_unchanged") == NULL);
        ASSERT(json_get(&explicit_true.data, "packer_notes") == NULL);
        for (size_t i = 0; i < explicit_true.data.num_children; i++) {
            const char *key = explicit_true.data.keys[i];
            if (strcmp(key, "markdown") != 0)
                ASSERT(pkt_same_value(&explicit_true.data.children[i], json_get(&normal.data, key)));
        }
        const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "code.packet", NULL);
        ASSERT(spec != NULL);
        struct json_value bad;
        json_init(&bad); json_set_object(&bad);
        (void)json_push_kv_str(&bad, "include_markdown", "false");
        ASSERT(!zcl_command_registry_input_validate(spec, &bad, NULL, 0));
        json_free(&bad);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&normal); zcl_command_reply_free(&explicit_true);
    zcl_command_reply_free(&structured); zcl_command_reply_free(&invalid);
    return failures;
}

static int test_code_packet_saturated(void)
{
    int failures = 0;
    struct zcl_command_reply reply = {0};
    TEST("code_packet: direct overflow requires full verification without a second traversal") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        for (int i = 0; i <= CODE_IMPACT_CAP; i++) {
            char path[128];
            snprintf(path, sizeof(path), "tests/harness/src/test_pk_caller_%d.c", i);
            ASSERT(pkt_write(path, "#include \"net/pk_small.h\"\n"
                                   "static int caller(void)\n{\n    return pk_small_add(0);\n}\n"));
        }
        ASSERT(pkt_index_build());
        zcl_alloc_fault_fail_nth("ci_closure_refbuf", 2);
        pkt_call_markdown(0, &reply);
        bool skipped = zcl_alloc_fault_armed_label() != NULL;
        zcl_alloc_fault_clear();
        ASSERT(skipped && reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *impact = pkt_first(&reply, "impact");
        ASSERT(impact && json_get_bool(json_get(impact, "truncated")));
        ASSERT(json_get_int(json_get(impact, "direct_dependents")) >= CODE_IMPACT_CAP - 1);
        ASSERT(pkt_same_value(json_get(impact, "direct_dependents"),
                              json_get(impact, "transitive_dependents")));
        const struct json_value *gates = json_get(&reply.data, "gates");
        ASSERT(gates && json_size(gates) > 0);
        ASSERT_STR_EQ(json_get_str(json_at(gates, json_size(gates) - 1)),
                      "devbuild --wait make test-parallel");
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    zcl_command_reply_free(&reply);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static bool pkt_full_pair(const struct zcl_command_reply *reply)
{
    return reply->status == ZCL_COMMAND_STATUS_PASSED &&
           json_get(&reply->data, "context") && json_get(&reply->data, "excerpts") &&
           !json_get_bool(json_get(&reply->data, "excerpts_unchanged")) &&
           !json_get_bool(json_get(&reply->data, "context_unchanged"));
}

static int test_code_packet_delta(void)
{
    int failures = 0;
    struct zcl_command_reply base = {0}, first = {0}, next = {0};
    TEST("code_packet: unchanged sections, revision invalidation and full verification") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture());
        ASSERT(pkt_index_build());
        pkt_call_markdown(0, &base);
        pkt_call_format(0, "packet-v1", &first);
        ASSERT(base.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(first.status == ZCL_COMMAND_STATUS_PASSED);
        const char *cursor = json_get_str(json_get(&first.data, "packet_cursor"));
        ASSERT(cursor && strlen(cursor) == 64 && strspn(cursor, "0123456789abcdef") == 64);
        ASSERT(pkt_full_pair(&first));
        const struct json_value *context = json_get(&first.data, "context");
        ASSERT(context && context->num_children > 0);
        for (size_t i = 0; i < context->num_children; i++)
            ASSERT(pkt_same_value(&context->children[i], json_get(&base.data, context->keys[i])));
        ASSERT(pkt_same_value(json_get(&base.data, "excerpts"), json_get(&first.data, "excerpts")));
        /* Nearest-rank p95 over 20 warm calls, using the same thread CPU
         * budget as codeindex_scale so scheduler delays cannot fail CI. */
        int over_budget = 0;
        for (int i = 0; i < 20; i++) {
            int64_t start = clock_thread_cpu_ns();
            pkt_call_format(0, cursor, &next);
            if (clock_thread_cpu_ns() - start >= 50000000) over_budget++;
            ASSERT(next.status == ZCL_COMMAND_STATUS_PASSED);
            ASSERT_STR_EQ(json_get_str(json_get(&next.data, "packet_cursor")), cursor);
            ASSERT(json_get_bool(json_get(&next.data, "context_unchanged")));
            ASSERT(json_get_bool(json_get(&next.data, "excerpts_unchanged")));
            ASSERT(!json_get(&next.data, "context") && !json_get(&next.data, "excerpts"));
            ASSERT(json_get_bool(json_get(&next.data, "dependencies_incomplete")));
            ASSERT(pkt_same_value(json_get(&base.data, "gates"), json_get(&next.data, "gates")));
            ASSERT(json_write(&next.data, NULL, 0) * 2 <= json_write(&base.data, NULL, 0));
            zcl_command_reply_free(&next);
        }
        ASSERT(over_budget <= 1);
        char flipped[65], upper[65], extended[66];
        memcpy(flipped, cursor, 65);
        flipped[63] = cursor[63] == '0' ? '1' : '0';
        memcpy(upper, cursor, 65);
        upper[0] = 'A';
        (void)snprintf(extended, sizeof(extended), "%s0", cursor);
        const char *invalid[] = {cursor + 1, extended, upper, "packet-v1.bad", flipped};
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            pkt_call_format(0, invalid[i], &next);
            ASSERT(pkt_full_pair(&next));
            ASSERT(pkt_same_value(context, json_get(&next.data, "context")));
            ASSERT(pkt_same_value(json_get(&first.data, "excerpts"), json_get(&next.data, "excerpts")));
            zcl_command_reply_free(&next);
        }
        pkt_call_target(0, "pk_long", cursor, &next);
        ASSERT(pkt_full_pair(&next));
        ASSERT(!pkt_same_value(json_get(&first.data, "excerpts"), json_get(&next.data, "excerpts")));
        zcl_command_reply_free(&next);
        ASSERT(pkt_write("core/modules/net/src/pk_peer.c", "int pk_peer(void) { return 1; }\n"));
        pkt_call_format(0, cursor, &next);
        ASSERT_STR_EQ(next.error.code, "CODEINDEX_STALE");
        zcl_command_reply_free(&next);
        ASSERT(pkt_index_build());
        pkt_call_format(0, cursor, &next);
        ASSERT(next.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(pkt_full_pair(&next));
        ASSERT(pkt_same_value(json_get(&first.data, "excerpts"), json_get(&next.data, "excerpts")));
        ASSERT(!pkt_same_value(json_get(&first.data, "source_root_sha3"),
                               json_get(&next.data, "source_root_sha3")));
        zcl_command_reply_free(&next);
        ASSERT(pkt_write("core/modules/net/src/pk_small.c",
                         "int pk_small_add(int x) { return x + 42; }\n"));
        ASSERT(pkt_index_build());
        pkt_call_format(0, cursor, &next);
        ASSERT(next.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(pkt_full_pair(&next));
        ASSERT(!pkt_same_value(json_get(&first.data, "excerpts"), json_get(&next.data, "excerpts")));
        PASS();
    } _test_next:;
    zcl_command_reply_free(&base);
    zcl_command_reply_free(&first);
    zcl_command_reply_free(&next);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static bool pkt_delta_sections(const struct zcl_command_reply *reply,
                               bool excerpts_same, bool context_same)
{
    const struct json_value *data = &reply->data;
    const struct json_value *excerpts = json_get(data, "excerpts_unchanged");
    const struct json_value *context = json_get(data, "context_unchanged");
    return reply->status == ZCL_COMMAND_STATUS_PASSED &&
           excerpts && json_get_bool(excerpts) == excerpts_same &&
           context && json_get_bool(context) == context_same &&
           (json_get(data, "excerpts") == NULL) == excerpts_same &&
           (json_get(data, "context") == NULL) == context_same;
}

static bool pkt_call_max_lines(const char *cursor, int max_lines,
                               struct zcl_command_reply *reply)
{
    struct json_value in, symbols;
    json_init(&in); json_set_object(&in);
    json_init(&symbols); json_set_array(&symbols);
    pkt_push_str(&symbols, "pk_small_add");
    bool ok = json_push_kv_str(&in, "goal", "Inspect fixture") &&
              json_push_kv(&in, "symbols", &symbols) &&
              json_push_kv_int(&in, "max_lines", max_lines);
    if (ok) pkt_run_cursor(PKT_FIX, &in, 0, cursor, reply);
    json_free(&symbols); json_free(&in);
    return ok;
}

static bool pkt_delta_v2_unrelated(const char *cursor, const char *v1_cursor,
                                   const struct json_value *first_data)
{
    struct zcl_command_reply next = {0};
    if (!pkt_write("core/modules/net/src/pk_peer.c",
                   "int pk_peer(void) { return 1; }\n"))
        return false;
    pkt_call_format(0, cursor, &next);
    bool stale = strcmp(next.error.code, "CODEINDEX_STALE") == 0;
    zcl_command_reply_free(&next);
    if (!stale || !pkt_index_build()) return false;
    pkt_call_format(0, cursor, &next);
    const char *got = json_get_str(json_get(&next.data, "packet_cursor"));
    size_t v2_bytes = json_write(&next.data, NULL, 0);
    bool ok = pkt_delta_sections(&next, true, true) && got && strcmp(got, cursor) == 0 &&
              !pkt_same_value(json_get(first_data, "source_root_sha3"),
                              json_get(&next.data, "source_root_sha3"));
    zcl_command_reply_free(&next);
    if (!ok) return false;
    pkt_call_format(0, v1_cursor, &next);
    size_t v1_bytes = json_write(&next.data, NULL, 0);
    ok = pkt_full_pair(&next) && v2_bytes < v1_bytes;
    zcl_command_reply_free(&next);
    if (ok)
        printf("    unrelated edit replay: packet-v1 %zu bytes, packet-v2 %zu bytes "
               "(%zu bytes saved)\n", v1_bytes, v2_bytes, v1_bytes - v2_bytes);
    return ok;
}

static bool pkt_delta_v2_scoped_edits(const char *cursor)
{
    struct zcl_command_reply next = {0};
    if (!pkt_write("core/modules/net/src/pk_peer.c",
                   "#include \"net/pk_small.h\"\n"
                   "int pk_peer(void) { return pk_small_add(1); }\n") ||
        !pkt_index_build())
        return false;
    pkt_call_format(0, cursor, &next);
    const char *ctx_cur = json_get_str(json_get(&next.data, "packet_cursor"));
    bool ok = pkt_delta_sections(&next, true, false) && ctx_cur &&
              strlen(ctx_cur) == 139 && strcmp(ctx_cur, cursor) != 0;
    char ctx_cursor[140] = {0};
    if (ok) memcpy(ctx_cursor, ctx_cur, sizeof(ctx_cursor));
    zcl_command_reply_free(&next);
    if (!ok) return false;

    char changed[] = PKT_SMALL;
    *strstr(changed, "1;") = '3';
    if (!pkt_write("core/modules/net/src/pk_small.c", changed) || !pkt_index_build())
        return false;
    pkt_call_format(0, ctx_cursor, &next);
    const char *updated = json_get_str(json_get(pkt_first(&next, "excerpts"), "text"));
    ok = pkt_delta_sections(&next, false, true) && updated &&
         strstr(updated, "return x + 3;") != NULL;
    zcl_command_reply_free(&next);
    return ok;
}

static int test_code_packet_delta_v2(void)
{
    int failures = 0;
    struct zcl_command_reply v1 = {0}, first = {0}, next = {0};
    TEST("code_packet: v2 cursor scopes edits and replay to individual sections") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture() && pkt_index_build());
        pkt_call_format(0, "packet-v1", &v1);
        pkt_call_format(0, "packet-v2", &first);
        ASSERT(pkt_full_pair(&v1));
        ASSERT(pkt_delta_sections(&first, false, false));
        const char *cursor = json_get_str(json_get(&first.data, "packet_cursor"));
        const char *v1_cursor = json_get_str(json_get(&v1.data, "packet_cursor"));
        const char *hex = "0123456789abcdef";
        ASSERT(cursor && strlen(cursor) == 139 && strncmp(cursor, "packet-v2:", 10) == 0);
        ASSERT(cursor[74] == ':' && strspn(cursor + 10, hex) == 64 &&
               strspn(cursor + 75, hex) == 64);
        ASSERT(v1_cursor && strlen(v1_cursor) == 64);
        const struct json_value *context = json_get(&v1.data, "context");
        const struct json_value *scoped = json_get(&first.data, "context");
        ASSERT(json_size(context) == json_size(scoped));
        for (size_t i = 0; i < context->num_children; i++)
            ASSERT(pkt_same_value(&context->children[i], json_get(scoped, context->keys[i])));

        pkt_call_format(0, cursor, &next);
        ASSERT(pkt_delta_sections(&next, true, true));
        ASSERT_STR_EQ(json_get_str(json_get(&next.data, "packet_cursor")), cursor);
        ASSERT(pkt_same_value(json_get(&first.data, "gates"), json_get(&next.data, "gates")));
        ASSERT(json_write(&next.data, NULL, 0) * 2 <= json_write(&first.data, NULL, 0));
        zcl_command_reply_free(&next);

        ASSERT_EQ(json_get_int(json_get(&first.data, "max_lines_effective")), 20);
        ASSERT(pkt_call_max_lines(cursor, 40, &next));
        ASSERT(pkt_delta_sections(&next, false, true));
        ASSERT_EQ(json_get_int(json_get(&next.data, "max_lines_effective")), 40);
        ASSERT(strcmp(json_get_str(json_get(&next.data, "packet_cursor")), cursor) != 0);
        zcl_command_reply_free(&next);

        char invalid[141];
        const struct {
            size_t offset;
            char replacement;
            bool excerpts_same;
            bool context_same;
        } cases[] = {
            {74, '-', false, false},
            {138, '\0', false, false},
            {10, 'A', false, false},
            {75, 'A', false, false},
            {139, '0', false, false},
            {10, cursor[10] ^ (cursor[10] == 'a' || cursor[10] == 'f' ? 2 : 1), false, true},
            {75, cursor[75] ^ (cursor[75] == 'a' || cursor[75] == 'f' ? 2 : 1), true, false},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            memset(invalid, 0, sizeof(invalid));
            memcpy(invalid, cursor, 139);
            invalid[cases[i].offset] = cases[i].replacement;
            pkt_call_format(0, invalid, &next);
            ASSERT(pkt_delta_sections(&next, cases[i].excerpts_same, cases[i].context_same));
            ASSERT_STR_EQ(json_get_str(json_get(&next.data, "packet_cursor")), cursor);
            zcl_command_reply_free(&next);
        }

        ASSERT(pkt_delta_v2_unrelated(cursor, v1_cursor, &first.data));
        ASSERT(pkt_delta_v2_scoped_edits(cursor));

        pkt_call_target(0, "pk_long", cursor, &next);
        ASSERT(pkt_delta_sections(&next, false, false));
        ASSERT(!pkt_same_value(json_get(scoped, "files"),
                               json_get(json_get(&next.data, "context"), "files")));
        PASS();
    } _test_next:;
    zcl_command_reply_free(&v1);
    zcl_command_reply_free(&first);
    zcl_command_reply_free(&next);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

/* Also compiled by the bounded single-TU text-builder regression runner. */
static int pkt_text_builder_bounds(void)
{
    struct zcl_frame frame = {0};
    struct pk_sb sb = {.fr = &frame};
    int failures = 0;
    pk_sb_raw(&sb, "abc", 3);
    char *saved = sb.p;
    size_t cap = sb.cap;
    pk_sb_raw(&sb, "x", SIZE_MAX);
    failures += !sb.over || sb.p != saved || sb.len != 3 || sb.cap != cap;
    failures += sb.p == NULL || strcmp(sb.p, "abc") != 0;
    pk_sb_raw(&sb, "ignored", 7);
    failures += sb.len != 3;
    pk_sb_reset(&sb);
    uint64_t before = frame.total;
    pk_sb_add(&sb, "%*s", PK_SB_MAX, "");
    failures += !sb.over || sb.p != NULL || frame.total != before;
    pk_sb_reset(&sb);
    pk_sb_add(&sb, "%*s", PK_SB_MAX - 1, "");
    failures += sb.over || sb.len != PK_SB_MAX - 1;
    failures += sb.p == NULL || sb.p[sb.len] != '\0';
    before = frame.total;
    pk_sb_add(&sb, "%s", "x");
    failures += !sb.over || frame.total != before;
    zcl_frame_free(&frame);
    return failures;
}

static void pkt_multi(struct json_value *in)
{
    struct json_value arr;
    json_init(in); json_set_object(in);
    json_init(&arr); json_set_array(&arr);
    pkt_push_str(&arr, "pk_small_add");
    for (int i = 0; i < 6; i++) {
        char name[32];
        snprintf(name, sizeof(name), "pk_wide_%d", i);
        pkt_push_str(&arr, name);
    }
    (void)json_push_kv_str(in, "goal", "Update arithmetic");
    (void)json_push_kv(in, "symbols", &arr);
    json_free(&arr);
}

static bool pkt_measure(struct json_value *in, const char *label)
{
    int64_t times[30], cpu[30];
    size_t bytes = 0;
    for (int i = -1; i < 30; i++) {
        struct zcl_command_reply r;
        int64_t start = clock_now_monotonic_ns();
        int64_t thread = clock_thread_cpu_ns();
        pkt_run(PKT_FIX, in, &r);
        thread = clock_thread_cpu_ns() - thread;
        int64_t elapsed = clock_now_monotonic_ns() - start;
        bool ok = r.status == ZCL_COMMAND_STATUS_PASSED;
        bytes = json_write(&r.data, NULL, 0);
        zcl_command_reply_free(&r);
        if (!ok) return false;
        if (i < 0) continue;
        int j = i;
        while (j && times[j-1] > elapsed) {
            times[j] = times[j-1];
            j--;
        }
        times[j] = elapsed;
        j = i;
        while (j && cpu[j-1] > thread) {
            cpu[j] = cpu[j-1];
            j--;
        }
        cpu[j] = thread;
    }
    fprintf(stderr, "packet %s bytes=%zu n=30 p50=%.3f p95=%.3f ms\n",
            label, bytes, times[14]/1e6, times[28]/1e6);
    fprintf(stderr, "packet %s thread p50=%.3f p95=%.3f ms\n", label, cpu[14]/1e6, cpu[28]/1e6);
    return times[28] < 50000000;
}

static bool pkt_add_refs(struct json_value *in, const struct zcl_command_reply *base)
{
    const struct json_value *rows = json_get(&base->data, "excerpts");
    const struct json_value *map = json_get(&base->data, "section_digests");
    if (!rows || !map) return false;
    char refs[PK_DIGEST_MAX * 33];
    size_t count = json_size(rows) + map->num_children;
    if (!count || count > PK_DIGEST_MAX) return false;
    for (size_t i = 0; i < count; i++) {
        const struct json_value *v = i < json_size(rows) ? json_get(json_at(rows, i), "digest")
            : &map->children[i - json_size(rows)];
        const char *hex = json_get_str(v);
        if (strlen(hex) != 32) return false;
        memcpy(refs + 33 * i, hex, 32);
        refs[33 * i + 32] = i + 1 == count ? '\0' : ',';
    }
    return json_push_kv_str(in, "ref_digests", refs);
}

static bool pkt_reused(const struct zcl_command_reply *base, const struct zcl_command_reply *delta)
{
    const struct json_value *before = json_get(&base->data, "excerpts");
    const struct json_value *after = json_get(&delta->data, "excerpts");
    if (json_size(after) != 7) return false;
    for (size_t i = 1; i < 7; i++) {
        const struct json_value *row = json_at(after, i);
        const char *digest = json_get_str(json_get(json_at(before, i), "digest"));
        if (strlen(digest) != 32 || strcmp(digest, json_get_str(json_get(row, "unchanged_ref"))) ||
            json_get(row, "text") || !json_get(row, "first_line") || !json_get(row, "last_line"))
            return false;
    }
    return json_get(json_get(&delta->data, "tests"), "unchanged_ref") &&
           json_get(json_get(&delta->data, "capabilities"), "unchanged_ref");
}

static int test_code_packet_bad_refs(void)
{
    int failures = 0;
    TEST("code_packet: malformed and oversized references are typed refusals") {
        const char *bad[] = {"", "123", "0123456789abcdef0123456789abcdeG",
                             "0123456789abcdef0123456789abcdef0", "0123456789abcdef0123456789abcdef"};
        for (int i = 0; i < 5; i++) {
            struct json_value input;
            pkt_multi(&input);
            char oversized[17 * 33];
            for (int j = 0; j < 17; j++) {
                memcpy(oversized + j * 33, bad[4], 32);
                oversized[j * 33 + 32] = j == 16 ? '\0' : ',';
            }
            (void)json_push_kv_str(&input, "ref_digests", i == 4 ? oversized : bad[i]);
            struct zcl_command_reply r;
            pkt_run(PKT_FIX, &input, &r);
            json_free(&input);
            ASSERT(r.status == ZCL_COMMAND_STATUS_FAILED);
            ASSERT_STR_EQ(r.error.code, i == 4 ? "TOO_MANY_REF_DIGESTS" : "BAD_REF_DIGEST");
            zcl_command_reply_free(&r);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_packet_advisory(void)
{
    int failures = 0;
    struct zcl_command_reply r = {0};
    TEST("code_packet: missing symbols and unmapped files advise full verification") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture() && pkt_index_build());
        const char *symbols[] = {"pk_missing"};
        const char *files[] = {"unknown/path.c"};
        pkt_call("Find missing", symbols, 1, NULL, 0, 0, &r);
        ASSERT(strstr(json_get_str(json_get(&r.data, "verification_advisory")), "test-parallel"));
        zcl_command_reply_free(&r);
        pkt_call("Unmapped", NULL, 0, files, 1, 0, &r);
        ASSERT(strstr(json_get_str(json_get(&r.data, "verification_advisory")), "test-parallel"));
        PASS();
    } _test_next:;
    zcl_command_reply_free(&r);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_references(void)
{
    int failures = 0;
    struct json_value in;
    struct zcl_command_reply base = {0}, next = {0};
    pkt_multi(&in);
    TEST("code_packet: reusable sections and one-byte source invalidation") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture() && pkt_index_build());
        pkt_run(PKT_FIX, &in, &base);
        ASSERT(pkt_add_refs(&in, &base));
        const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "code.packet", NULL);
        ASSERT(spec && zcl_command_registry_input_validate(spec, &in, NULL, 0));
        pkt_run(PKT_FIX, &in, &next);
        ASSERT(pkt_reused(&base, &next));
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&next, "excerpts"), "unchanged_ref")),
                      json_get_str(json_get(pkt_first(&base, "excerpts"), "digest")));
        zcl_command_reply_free(&next);
        char changed[] = PKT_SMALL;
        *strstr(changed, "1;") = '3';
        ASSERT(pkt_write("core/modules/net/src/pk_small.c", changed));
        ASSERT(pkt_index_build());
        pkt_run(PKT_FIX, &in, &next);
        ASSERT(pkt_reused(&base, &next));
        const struct json_value *first = pkt_first(&next, "excerpts");
        ASSERT(!json_get(first, "unchanged_ref"));
        ASSERT(strstr(json_get_str(json_get(first, "text")), "return x + 3;"));
        ASSERT(json_write(&next.data, NULL, 0) * 2 <= json_write(&base.data, NULL, 0));
        PASS();
    } _test_next:;
    json_free(&in);
    zcl_command_reply_free(&base);
    zcl_command_reply_free(&next);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_changed_context(void)
{
    int failures = 0;
    struct json_value in;
    struct zcl_command_reply base = {0}, next = {0};
    pkt_multi(&in);
    TEST("code_packet: span, test and capability changes invalidate references") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture() && pkt_index_build());
        pkt_run(PKT_FIX, &in, &base);
        ASSERT(pkt_add_refs(&in, &base));
        ASSERT(pkt_write("core/modules/net/src/pk_small.c", "\n" PKT_SMALL));
        ASSERT(pkt_write("tests/harness/src/test_pk_user.c",
                         "int pk_small_add(int x);\n\n"
                         "static int test_pk_case(void)\n{\n"
                         "    return pk_small_add(1) == 3;\n}\n"));
        ASSERT(pkt_write("engine/composition/module_capabilities.def",
                         "/* fixture */\n\n"
                         "ZCL_MODULE_CAPABILITY(\"core/modules/net/src/pk_small.c\","
                         " CAP_FS_READ, \"fixture Reach\")\n"));
        ASSERT(pkt_index_build());
        pkt_run(PKT_FIX, &in, &next);
        ASSERT_EQ(json_get_int(json_get(pkt_first(&next, "excerpts"), "site_line")), 6);
        ASSERT(strstr(json_get_str(json_get(pkt_first(&next, "pattern"), "text")), "== 3;"));
        ASSERT_STR_EQ(json_get_str(json_get(pkt_first(&next, "capabilities"), "note")), "fixture Reach");
        PASS();
    } _test_next:;
    json_free(&in);
    zcl_command_reply_free(&base);
    zcl_command_reply_free(&next);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static const char *pkt_section_digest(const struct zcl_command_reply *r, const char *key)
{
    return json_get_str(json_get(json_get(&r->data, "section_digests"), key));
}

static int test_code_packet_changed_groups(void)
{
    int failures = 0;
    struct json_value in;
    json_init(&in);
    struct zcl_command_reply base = {0}, fresh = {0}, delta = {0};
    TEST("code_packet: new harness referrer invalidates the mapped tests array") {
        test_rm_rf_recursive(PKT_FIX);
        const char request[] = "{\"goal\":\"Check routing\",\"files\":[\"tools/pk_probe.c\"]}";
        ASSERT(json_read(&in, request, sizeof(request) - 1));
        ASSERT(pkt_fixture() && pkt_write("tools/pk_probe.c", "int pk_probe(void) { return 0; }\n"));
        ASSERT(pkt_index_build());
        pkt_run(PKT_FIX, &in, &base);
        ASSERT(base.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(pkt_write("tests/harness/src/test_hex_codec.c", "const char *probe = \"pk_probe\";\n"));
        ASSERT(pkt_index_build());
        pkt_run(PKT_FIX, &in, &fresh);
        ASSERT(fresh.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(pkt_add_refs(&in, &base));
        pkt_run(PKT_FIX, &in, &delta);
        ASSERT(delta.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *before = json_get(pkt_first(&base, "tests"), "test_groups");
        const struct json_value *after = json_get(pkt_first(&delta, "tests"), "test_groups");
        ASSERT(before && after && json_size(after) == json_size(before) + 1);
        ASSERT_STR_EQ(json_get_str(json_at(after, json_size(before))), "hex_codec");
        ASSERT(strlen(pkt_section_digest(&delta, "tests")) == 32);
        ASSERT(strcmp(pkt_section_digest(&base, "tests"), pkt_section_digest(&delta, "tests")));
        ASSERT(!json_get(json_get(&delta.data, "tests"), "unchanged_ref"));
        ASSERT(pkt_same_value(json_get(&fresh.data, "tests"), json_get(&delta.data, "tests")));
        PASS();
    } _test_next:;
    json_free(&in);
    zcl_command_reply_free(&base);
    zcl_command_reply_free(&fresh);
    zcl_command_reply_free(&delta);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_long_capabilities(void)
{
    int failures = 0;
    struct json_value in;
    struct zcl_command_reply base = {0}, delta = {0};
    pkt_multi(&in);
    TEST("code_packet: truncated multiline capabilities never elide and bind late edits") {
        test_rm_rf_recursive(PKT_FIX);
        const char *path = "engine/composition/module_capabilities.def";
        char def[] = "ZCL_MODULE_CAPABILITY(\"core/modules/net/src/pk_small.c\", "
                     "CAP_FS_READ | CAP_FS_READ | CAP_FS_READ | CAP_FS_READ | "
                     "CAP_FS_READ | CAP_FS_READ | CAP_FS_READ | CAP_FS_READ |\n"
                     "    CAP_FS_WRITE, \"late reach\")\n";
        ASSERT(pkt_fixture() && pkt_write(path, def) && pkt_index_build());
        pkt_run(PKT_FIX, &in, &base);
        ASSERT(pkt_add_refs(&in, &base));
        pkt_run(PKT_FIX, &in, &delta);
        const struct json_value *row = pkt_first(&delta, "capabilities");
        ASSERT(row && json_get_bool(json_get(row, "capabilities_incomplete")));
        ASSERT_STR_EQ(pkt_section_digest(&base, "capabilities"), pkt_section_digest(&delta, "capabilities"));
        ASSERT(strstr(json_get_str(json_get(row, "text")), "CAP_FS_WRITE"));
        zcl_command_reply_free(&delta);
        memcpy(strstr(def, "WRITE"), "READ ", 5);
        ASSERT(pkt_write(path, def) && pkt_index_build());
        pkt_run(PKT_FIX, &in, &delta);
        row = pkt_first(&delta, "capabilities");
        ASSERT(row && json_get_bool(json_get(row, "capabilities_incomplete")));
        ASSERT_STR_EQ(json_get_str(json_get(row, "capabilities")),
                      json_get_str(json_get(pkt_first(&base, "capabilities"), "capabilities")));
        ASSERT(strstr(json_get_str(json_get(row, "text")), "\n    CAP_FS_READ "));
        ASSERT(strlen(pkt_section_digest(&delta, "capabilities")) == 32);
        ASSERT(strcmp(pkt_section_digest(&base, "capabilities"), pkt_section_digest(&delta, "capabilities")));
        PASS();
    } _test_next:;
    json_free(&in);
    zcl_command_reply_free(&base);
    zcl_command_reply_free(&delta);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_warm(void)
{
    int failures = 0;
    struct json_value in;
    pkt_multi(&in);
    TEST("code_packet: warm seven-symbol wall latency") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture() && pkt_index_build());
        bool fast = pkt_measure(&in, "full");
        struct zcl_command_reply base;
        pkt_run(PKT_FIX, &in, &base);
        bool added = pkt_add_refs(&in, &base);
        zcl_command_reply_free(&base);
        ASSERT(added);
        char changed[] = PKT_SMALL;
        *strstr(changed, "1;") = '3';
        ASSERT(pkt_write("core/modules/net/src/pk_small.c", changed));
        ASSERT(pkt_index_build());
        ASSERT(pkt_measure(&in, "delta"));
        ASSERT(fast);
        PASS();
    } _test_next:;
    json_free(&in);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static bool pkt_write_200_depth2_fixture(void)
{
    if (!pkt_write("core/modules/net/src/pk_cap_seed.c",
                   "int pk_cap_seed_fn(int x) { return x + 1; }\n"))
        return false;
    for (int i = 0; i < 200; i++) {
        char p1[128], b1[256], p2[128], b2[256];
        snprintf(p1, sizeof(p1), "core/modules/net/src/pk_cap_d1_%03d.c", i);
        snprintf(b1, sizeof(b1),
                 "int pk_cap_seed_fn(int x);\n"
                 "int pk_cap_d1_fn_%03d(void) { return pk_cap_seed_fn(%d); }\n",
                 i, i);
        snprintf(p2, sizeof(p2), "core/modules/net/src/pk_cap_d2_%03d.c", i);
        snprintf(b2, sizeof(b2),
                 "int pk_cap_d1_fn_%03d(void);\n"
                 "int pk_cap_d2_fn_%03d(void) { return pk_cap_d1_fn_%03d(); }\n",
                 i, i, i);
        if (!pkt_write(p1, b1) || !pkt_write(p2, b2))
            return false;
    }
    return true;
}

static bool pkt_write_depth2_fanout_fixture(void)
{
    if (!pkt_write("core/modules/net/src/pk_fan_seed.c",
                   "int pk_fan_seed_fn(int x) { return x + 1; }\n"))
        return false;
    for (int i = 0; i < 10; i++) {
        char p1[128], b1[256];
        snprintf(p1, sizeof(p1), "core/modules/net/src/pk_fan_d1_%02d.c", i);
        snprintf(b1, sizeof(b1),
                 "int pk_fan_seed_fn(int x);\n"
                 "int pk_fan_d1_fn_%02d(void) { return pk_fan_seed_fn(%d); }\n",
                 i, i);
        if (!pkt_write(p1, b1))
            return false;
        for (int j = 0; j < 25; j++) {
            char p2[128], b2[256];
            snprintf(p2, sizeof(p2),
                     "core/modules/net/src/pk_fan_d2_%02d_%02d.c", i, j);
            snprintf(b2, sizeof(b2),
                     "int pk_fan_d1_fn_%02d(void);\n"
                     "int pk_fan_d2_fn_%02d_%02d(void) { return pk_fan_d1_fn_%02d(); }\n",
                     i, i, j, i);
            if (!pkt_write(p2, b2))
                return false;
        }
    }
    return true;
}

static int test_code_packet_stop_past_cap_direct(void)
{
    int failures = 0;
    struct zcl_command_reply reply = {0};
    TEST("code_packet: 200-caller fixture saturates depth-1 at cap with 1 expansion and skips depth-8") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_write_200_depth2_fixture());
        ASSERT(pkt_index_build());
        (void)zcl_packet_test_take_impact_queries();
        (void)codeindex_test_take_impact_expansions();
        zcl_alloc_fault_fail_nth("ci_closure_refbuf", 2);
        const char *files[] = { "core/modules/net/src/pk_cap_seed.c" };
        pkt_call("Cap direct", NULL, 0, files, 1, 0, &reply);
        bool skipped_second = zcl_alloc_fault_armed_label() != NULL;
        zcl_alloc_fault_clear();
        unsigned queries = zcl_packet_test_take_impact_queries();
        unsigned expansions = codeindex_test_take_impact_expansions();
        ASSERT(skipped_second && reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *impact = pkt_first(&reply, "impact");
        ASSERT(impact && json_get_bool(json_get(impact, "truncated")));
        ASSERT_EQ(json_get_int(json_get(impact, "direct_dependents")),
                  CODE_IMPACT_CAP - 1);
        ASSERT_EQ(json_get_int(json_get(impact, "transitive_dependents")),
                  CODE_IMPACT_CAP - 1);
        ASSERT_EQ(queries, 1);
        ASSERT_EQ(expansions, 1);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    zcl_command_reply_free(&reply);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_compact_mode(void)
{
    int failures = 0;
    struct json_value in_def = {0}, in_false = {0}, in_cmp = {0}, in_long = {0},
                      in_long_cmp = {0}, in_explicit = {0};
    struct zcl_command_reply r_def = {0}, r_false = {0}, r_cmp = {0},
                             r_long = {0}, r_long_cmp = {0}, r_explicit = {0},
                             r_cur = {0};
    TEST("code_packet: compact mode stays <4 KiB, omits prose, keeps crypto/actionable fields") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_fixture() && pkt_index_build());
        const char *q_def = "{\"goal\":\"Fix the adder\",\"symbols\":[\"pk_small_add\"]}";
        const char *q_false = "{\"goal\":\"Fix the adder\",\"symbols\":[\"pk_small_add\"],\"compact\":false}";
        const char *q_cmp = "{\"goal\":\"Fix the adder\",\"symbols\":[\"pk_small_add\"],\"compact\":true}";
        const char *q_long = "{\"goal\":\"Trim pk_long\",\"symbols\":[\"pk_long\"]}";
        const char *q_long_cmp = "{\"goal\":\"Trim pk_long\",\"symbols\":[\"pk_long\"],\"compact\":true}";
        const char *q_explicit = "{\"goal\":\"Trim pk_long\",\"symbols\":[\"pk_long\"],\"compact\":true,\"max_lines\":30}";
        ASSERT(json_read(&in_def, q_def, strlen(q_def)));
        ASSERT(json_read(&in_false, q_false, strlen(q_false)));
        ASSERT(json_read(&in_cmp, q_cmp, strlen(q_cmp)));
        ASSERT(json_read(&in_long, q_long, strlen(q_long)));
        ASSERT(json_read(&in_long_cmp, q_long_cmp, strlen(q_long_cmp)));
        ASSERT(json_read(&in_explicit, q_explicit, strlen(q_explicit)));

        pkt_run(PKT_FIX, &in_def, &r_def);
        pkt_run(PKT_FIX, &in_false, &r_false);
        pkt_run(PKT_FIX, &in_cmp, &r_cmp);
        ASSERT(r_def.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(r_false.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(r_cmp.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(pkt_same_value(&r_def.data, &r_false.data));
        ASSERT(json_get(&r_def.data, "compact") == NULL);

        ASSERT(json_get_bool(json_get(&r_cmp.data, "compact")));
        ASSERT_EQ(json_get_int(json_get(&r_cmp.data, "max_lines")), 24);
        ASSERT(json_get(&r_cmp.data, "head") != NULL);
        ASSERT(json_get(&r_cmp.data, "source_root_sha3") != NULL);
        ASSERT(json_get(&r_cmp.data, "dep_root_sha3") != NULL);
        ASSERT(json_get(&r_cmp.data, "excerpts") != NULL);
        ASSERT(json_get(&r_cmp.data, "tests") != NULL);
        ASSERT(json_get(&r_cmp.data, "gates") != NULL);
        ASSERT(json_get(&r_cmp.data, "capabilities") != NULL);
        ASSERT(json_get(&r_cmp.data, "authority") != NULL);
        ASSERT(json_get(&r_cmp.data, "keep_unchanged") == NULL);
        ASSERT(json_get(&r_cmp.data, "packer_notes") == NULL);
        ASSERT(json_get(&r_cmp.data, "traps") == NULL);
        ASSERT(json_get(&r_cmp.data, "markdown") == NULL);
        size_t def_small = json_write(&r_def.data, NULL, 0);
        size_t cmp_small = json_write(&r_cmp.data, NULL, 0);
        ASSERT(cmp_small < 4096u);
        ASSERT(cmp_small < def_small);

        pkt_run(PKT_FIX, &in_long, &r_long);
        pkt_run(PKT_FIX, &in_long_cmp, &r_long_cmp);
        pkt_run(PKT_FIX, &in_explicit, &r_explicit);
        ASSERT(r_long.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(r_long_cmp.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(r_explicit.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&r_long_cmp.data, "max_lines")), 24);
        ASSERT_EQ(json_get_int(json_get(&r_explicit.data, "max_lines")), 30);
        size_t def_long = json_write(&r_long.data, NULL, 0);
        size_t cmp_long = json_write(&r_long_cmp.data, NULL, 0);
        size_t cmp_exp = json_write(&r_explicit.data, NULL, 0);
        ASSERT(cmp_long < 4096u);
        ASSERT(cmp_exp < 4096u);
        ASSERT(cmp_long < def_long / 2u);
        printf("  [compact bytes] small: %zu -> %zu, long: %zu -> %zu\n",
               def_small, cmp_small, def_long, cmp_long);

        pkt_run_cursor(PKT_FIX, &in_cmp, 0, "packet-v2", &r_cur);
        ASSERT(r_cur.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(&r_cur.data, "compact")));
        ASSERT(json_get(&r_cur.data, "packet_cursor") != NULL);
        ASSERT(json_get(&r_cur.data, "traps") == NULL);
        const struct json_value *cctx = json_get(&r_cur.data, "context");
        ASSERT(cctx != NULL);
        ASSERT(json_get(cctx, "keep_unchanged") == NULL);
        ASSERT(json_get(cctx, "packer_notes") == NULL);
        ASSERT(json_write(&r_cur.data, NULL, 0) < 4096u);
        PASS();
    } _test_next:;
    json_free(&in_def); json_free(&in_false); json_free(&in_cmp);
    json_free(&in_long); json_free(&in_long_cmp); json_free(&in_explicit);
    zcl_command_reply_free(&r_def); zcl_command_reply_free(&r_false);
    zcl_command_reply_free(&r_cmp); zcl_command_reply_free(&r_long);
    zcl_command_reply_free(&r_long_cmp); zcl_command_reply_free(&r_explicit);
    zcl_command_reply_free(&r_cur);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_stop_past_cap_depth2(void)
{
    int failures = 0;
    struct zcl_command_reply reply = {0};
    TEST("code_packet: small depth-1 (10) + >200 depth-2 fan-out stops depth-8 at cap+1") {
        test_rm_rf_recursive(PKT_FIX);
        ASSERT(pkt_write_depth2_fanout_fixture());
        ASSERT(pkt_index_build());
        (void)zcl_packet_test_take_impact_queries();
        (void)codeindex_test_take_impact_expansions();
        const char *files[] = { "core/modules/net/src/pk_fan_seed.c" };
        pkt_call("Cap depth2", NULL, 0, files, 1, 0, &reply);
        unsigned queries = zcl_packet_test_take_impact_queries();
        unsigned expansions = codeindex_test_take_impact_expansions();
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *impact = pkt_first(&reply, "impact");
        ASSERT(impact && json_get_bool(json_get(impact, "truncated")));
        ASSERT_EQ(json_get_int(json_get(impact, "direct_dependents")), 10);
        ASSERT_EQ(json_get_int(json_get(impact, "transitive_dependents")),
                  CODE_IMPACT_CAP - 1);
        ASSERT_EQ(queries, 1);
        /* Depth-1 expands 1 seed; depth-8 expands 1 seed + 5 of the 10 direct
         * callers (11 + 4*25 + 9 = 120, hitting cap+1 on the 5th caller) -> 7
         * total expansions instead of 1 + (1 + 10 + 250) = 262. */
        ASSERT_EQ(expansions, 7);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply);
    test_rm_rf_recursive(PKT_FIX);
    return failures;
}

static int test_code_packet_compact_refusals(void)
{
    int failures = 0;
    struct json_value in_str = {0}, in_int = {0}, in_md = {0},
                      reg_ok = {0}, reg_bad = {0};
    struct zcl_command_reply r_str = {0}, r_int = {0}, r_md = {0};
    TEST("code_packet: compact rejects non-boolean values and include_markdown combination") {
        const char *q_str = "{\"goal\":\"Bad compact\",\"symbols\":[\"pk_small_add\"],\"compact\":\"yes\"}";
        const char *q_int = "{\"goal\":\"Bad compact int\",\"symbols\":[\"pk_small_add\"],\"compact\":1}";
        const char *q_md = "{\"goal\":\"Conflict\",\"symbols\":[\"pk_small_add\"],\"compact\":true,\"include_markdown\":true}";
        ASSERT(json_read(&in_str, q_str, strlen(q_str)));
        ASSERT(json_read(&in_int, q_int, strlen(q_int)));
        ASSERT(json_read(&in_md, q_md, strlen(q_md)));
        pkt_run(PKT_FIX, &in_str, &r_str);
        pkt_run(PKT_FIX, &in_int, &r_int);
        pkt_run(PKT_FIX, &in_md, &r_md);
        ASSERT(r_str.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(r_str.error.code, "BAD_COMPACT");
        ASSERT(r_int.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(r_int.error.code, "BAD_COMPACT");
        ASSERT(r_md.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(r_md.error.code, "BAD_COMPACT_MODE");
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), "code.packet", NULL);
        ASSERT(spec != NULL);
        json_init(&reg_ok); json_set_object(&reg_ok);
        (void)json_push_kv_str(&reg_ok, "goal", "Compact ok");
        (void)json_push_kv_bool(&reg_ok, "compact", true);
        ASSERT(zcl_command_registry_input_validate(spec, &reg_ok, NULL, 0));
        json_init(&reg_bad); json_set_object(&reg_bad);
        (void)json_push_kv_str(&reg_bad, "goal", "Compact bad");
        (void)json_push_kv_str(&reg_bad, "compact", "yes");
        ASSERT(!zcl_command_registry_input_validate(spec, &reg_bad, NULL, 0));
        PASS();
    } _test_next:;
    json_free(&in_str); json_free(&in_int); json_free(&in_md);
    json_free(&reg_ok); json_free(&reg_bad);
    zcl_command_reply_free(&r_str); zcl_command_reply_free(&r_int);
    zcl_command_reply_free(&r_md);
    return failures;
}

int test_code_packet(void)
{
    int failures = 0;
    failures += test_code_packet_compact_mode();
    failures += test_code_packet_compact_refusals();
    failures += test_code_packet_references();
    failures += test_code_packet_bad_refs();
    failures += test_code_packet_advisory();
    failures += test_code_packet_changed_context();
    failures += test_code_packet_changed_groups();
    failures += test_code_packet_long_capabilities();
    failures += test_code_packet_warm();
    failures += pkt_text_builder_bounds();
    failures += test_code_packet_excerpt_verbatim();
    failures += test_code_packet_long_function_elided();
    failures += test_code_packet_file_context();
    failures += test_code_packet_static_scope();
    failures += test_code_packet_unrelated_large_file();
    failures += test_code_packet_excerpt_append_failure();
    failures += test_code_packet_shared_context();
    failures += test_code_packet_unknown_symbol();
    failures += test_code_packet_declaration_candidates();
    failures += test_code_packet_declaration_limits();
    failures += test_code_packet_declaration_reply_budget();
    failures += test_code_packet_tests_match_code_tests();
    failures += test_code_packet_bounds_refused();
    failures += test_code_packet_markdown_fields();
    failures += test_code_packet_structured_only();
    failures += test_code_packet_creates_no_files();
    failures += test_code_packet_goal_only();
    failures += test_code_packet_generation_and_staleness();
    failures += test_code_packet_authority_and_pattern();
    failures += test_code_packet_deterministic();
    failures += test_code_packet_transfer();
    failures += test_code_packet_transfer_prefilled();
    failures += test_code_packet_transfer_late_failure();
    failures += test_code_packet_tail_failure();
    failures += test_code_packet_exact_symbol_total();
    failures += test_code_packet_files_only_retry();
    failures += test_code_packet_batch_fallback();
    failures += test_code_packet_partial_routes();
    failures += test_code_packet_root_routes();
    failures += test_code_packet_group_spelling();
    failures += test_code_packet_group_inventory_bound();
    failures += test_code_packet_exact_name();
    failures += test_code_packet_exact_capped();
    failures += test_code_packet_definition_evidence();
    failures += test_code_packet_impact_failure();
    failures += test_code_packet_reverse_impact_failure();
    failures += test_code_packet_previous_failure();
    failures += test_code_packet_index_recovery();
    failures += test_code_packet_saturated();
    failures += test_code_packet_stop_past_cap_direct();
    failures += test_code_packet_stop_past_cap_depth2();
    failures += test_code_packet_delta();
    failures += test_code_packet_delta_v2();
    failures += test_code_packet_unmatched();
    return failures;
}
