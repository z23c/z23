/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * discover.wiki and discover.read over the fixture tree in
 * tests/fixtures/wiki_docs: summary extraction, children and paging, the
 * Commands line, confinement refusals, UTF-8 cuts, plain-text summaries,
 * envelope paging, installed-binary docs resolution, the response budget and
 * worst-case pages against the leaf budget. */

#include "test/test_core.h"

#include "command/native_command.h"
#include "command/native_wiki_priv.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "util/spawn.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>

#define WT_DOCS "tests/fixtures/wiki_docs"

typedef void (*wt_handler)(const struct zcl_command_request *,
                           struct zcl_command_reply *);

static bool wt_run(wt_handler handler, const char *input_json,
                   const char *schema, struct zcl_command_reply *reply)
{
    struct json_value input;
    json_init(&input);
    bool ok = json_read(&input, input_json, strlen(input_json));
    struct zcl_command_request request = { .input = &input };
    zcl_command_reply_init(reply, schema);
    if (ok)
        handler(&request, reply);
    json_free(&input);
    return ok;
}

static bool wt_wiki(const char *topic, int64_t after,
                    struct zcl_command_reply *reply)
{
    char in[256];
    snprintf(in, sizeof(in), "{\"docsdir\":\"" WT_DOCS "\",\"topic\":\"%s\","
             "\"after\":%lld}", topic, (long long)after);
    return wt_run(zcl_native_handle_discover_wiki, in, "zcl.wiki_node.v1",
                  reply);
}

static bool wt_read(const char *page, int64_t offset, int64_t bytes,
                    struct zcl_command_reply *reply)
{
    char in[256];
    snprintf(in, sizeof(in), "{\"docsdir\":\"" WT_DOCS "\",\"page\":\"%s\","
             "\"offset\":%lld,\"bytes\":%lld}", page, (long long)offset,
             (long long)bytes);
    return wt_run(zcl_native_handle_discover_read, in, "zcl.wiki_page.v1",
                  reply);
}

static const struct json_value *wt_child(const struct json_value *data,
                                         const char *path)
{
    const struct json_value *kids = json_get(data, "children");
    for (size_t i = 0; i < json_size(kids); i++)
        if (!strcmp(json_get_str(json_get(json_at(kids, i), "path")), path))
            return json_at(kids, i);
    return NULL;
}

static bool wt_has(const struct json_value *arr, const char *s)
{
    for (size_t i = 0; i < json_size(arr); i++)
        if (!strcmp(json_get_str(json_at(arr, i)), s))
            return true;
    return false;
}

static bool wt_utf8_ok(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        size_t k = *p < 0x80 ? 1 : (*p & 0xE0) == 0xC0 ? 2
                   : (*p & 0xF0) == 0xE0 ? 3 : (*p & 0xF8) == 0xF0 ? 4 : 0;
        if (k == 0)
            return false;
        for (size_t i = 1; i < k; i++)
            if ((p[i] & 0xC0) != 0x80)
                return false;
        p += k;
    }
    return true;
}

/* A docs tree whose symlinks leave the root cannot live in git (the build
 * refuses symlinks under tests/), so it is made per run: docs/ holds one
 * file symlink and one directory symlink to a sibling directory, plus a
 * symlink that stays inside docs/. */
struct wt_escape {
    char base[PATH_MAX], docs[PATH_MAX + 8], outside[PATH_MAX + 16];
};

static bool wt_write(const char *dir, const char *name, const char *text)
{
    char path[PATH_MAX + 64];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *fp = fopen(path, "wb");
    bool ok = fp && fputs(text, fp) >= 0;
    return (fp ? fclose(fp) == 0 : false) && ok;
}

static bool wt_escape_make(struct wt_escape *e)
{
    char link[PATH_MAX + 64], target[PATH_MAX + 64];
    if (!test_mkdtemp(e->base, sizeof(e->base), "wiki_tree"))
        return false;
    snprintf(e->docs, sizeof(e->docs), "%s/docs", e->base);
    snprintf(e->outside, sizeof(e->outside), "%s/outside", e->base);
    snprintf(link, sizeof(link), "%s/escape.md", e->docs);
    snprintf(target, sizeof(target), "%s/secret.md", e->outside);
    bool ok = mkdir(e->docs, 0700) == 0 && mkdir(e->outside, 0700) == 0 &&
              wt_write(e->docs, "README.md", "# Tmp\n\nTmp docs.\n") &&
              wt_write(e->outside, "secret.md", "# Secret\n\nOutside.\n") &&
              symlink(target, link) == 0;
    snprintf(link, sizeof(link), "%s/escape_dir", e->docs);
    ok = ok && symlink(e->outside, link) == 0;
    snprintf(link, sizeof(link), "%s/inside.md", e->docs);
    return ok && symlink("README.md", link) == 0;
}

static void wt_escape_drop(const struct wt_escape *e)
{
    static const char *const docs[] = { "escape.md", "escape_dir", "inside.md",
                                        "README.md" };
    char path[PATH_MAX + 64];
    for (size_t i = 0; i < sizeof(docs) / sizeof(docs[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", e->docs, docs[i]);
        TEST_DISCARD(unlink(path));
    }
    snprintf(path, sizeof(path), "%s/secret.md", e->outside);
    TEST_DISCARD(unlink(path));
    TEST_DISCARD(rmdir(e->docs));
    TEST_DISCARD(rmdir(e->outside));
    TEST_DISCARD(rmdir(e->base));
}

static bool wt_run_in(wt_handler handler, const struct wt_escape *e,
                      const char *key, const char *value,
                      struct zcl_command_reply *reply)
{
    char in[PATH_MAX + 128];
    snprintf(in, sizeof(in), "{\"docsdir\":\"%s\",\"%s\":\"%s\"}", e->docs,
             key, value);
    return wt_run(handler, in, "zcl.wiki_node.v1", reply);
}

static int wt_escapes(void)
{
    int failures = 0;
    struct wt_escape e;
    bool made = false;
    TEST("wiki tree: symlinks leaving docs/ are refused and unlisted; inside links resolve") {
        struct zcl_command_reply r;
        made = true;
        ASSERT(wt_escape_make(&e));
        ASSERT(wt_run_in(zcl_native_handle_discover_wiki, &e, "topic", "", &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_size(json_get(&r.data, "children")), 1);
        ASSERT(wt_child(&r.data, "inside.md") != NULL);
        zcl_command_reply_free(&r);
        ASSERT(wt_run_in(zcl_native_handle_discover_wiki, &e, "topic",
                         "escape_dir", &r));
        ASSERT_STR_EQ(r.error.code, "OUTSIDE_DOCS");
        zcl_command_reply_free(&r);
        ASSERT(wt_run_in(zcl_native_handle_discover_read, &e, "page",
                         "escape.md", &r));
        ASSERT_STR_EQ(r.error.code, "OUTSIDE_DOCS");
        zcl_command_reply_free(&r);
        ASSERT(wt_run_in(zcl_native_handle_discover_read, &e, "page",
                         "escape_dir/secret.md", &r));
        ASSERT_STR_EQ(r.error.code, "OUTSIDE_DOCS");
        zcl_command_reply_free(&r);
        ASSERT(wt_run_in(zcl_native_handle_discover_read, &e, "page",
                         "inside.md", &r));
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "title")), "Tmp");
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    if (made)
        wt_escape_drop(&e);
    return failures;
}

static int wt_root_node(void)
{
    int failures = 0;
    TEST("wiki tree: root title, summary, children and commands") {
        struct zcl_command_reply r;
        ASSERT(wt_wiki("", 0, &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "path")), "");
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "title")), "Fixture root");
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "summary")),
                      "The fixture root holds \"quoted\" text and continues "
                      "on a second line.");
        const struct json_value *cmds = json_get(&r.data, "commands");
        ASSERT_EQ(json_size(cmds), 2);
        ASSERT(wt_has(cmds, "discover.read") && wt_has(cmds, "discover.help"));
        ASSERT_EQ(json_get_int(json_get(&r.data, "commands_unresolved")), 1);
        const struct json_value *alpha = wt_child(&r.data, "alpha");
        ASSERT(alpha != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(alpha, "kind")), "topic");
        ASSERT_STR_EQ(json_get_str(json_get(alpha, "title")), "Alpha topic");
        ASSERT_STR_EQ(json_get_str(json_get(alpha, "summary")),
                      "Alpha explains the first nested topic.");
        const struct json_value *acc = wt_child(&r.data, "accents.md");
        ASSERT(acc != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(acc, "kind")), "page");
        ASSERT(wt_child(&r.data, "README.md") == NULL);
        ASSERT(wt_child(&r.data, "gamma") == NULL);
        const struct json_value *kids = json_get(&r.data, "children");
        for (size_t i = 1; i < json_size(kids); i++)
            ASSERT(strcmp(json_get_str(json_get(json_at(kids, i - 1), "path")),
                          json_get_str(json_get(json_at(kids, i), "path"))) < 0);
        const struct json_value *next = json_get(&r.data, "next");
        ASSERT_STR_EQ(json_get_str(json_at(next, 0)),
                      "z23 discover read README.md");
        ASSERT(wt_has(next, "z23 wiki alpha"));
        ASSERT(wt_has(next, "z23 discover read accents.md"));
        ASSERT(wt_has(next, "z23 discover read README.md"));
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int wt_nested(void)
{
    int failures = 0;
    TEST("wiki tree: nested topics join paths and drop unresolved commands") {
        struct zcl_command_reply r;
        ASSERT(wt_wiki("alpha/", 0, &r));
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "path")), "alpha");
        ASSERT(wt_child(&r.data, "alpha/page.md") != NULL);
        ASSERT(wt_child(&r.data, "alpha/beta") != NULL);
        ASSERT_STR_EQ(json_get_str(json_at(json_get(&r.data, "next"), 0)),
                      "z23 discover read alpha/README.md");
        const struct json_value *cmds = json_get(&r.data, "commands");
        ASSERT_EQ(json_size(cmds), 1);
        ASSERT(wt_has(cmds, "discover.wiki"));
        ASSERT_EQ(json_get_int(json_get(&r.data, "commands_unresolved")), 2);
        const struct json_value *offset = json_get(&r.data, "commands_unresolved_offset");
        ASSERT(offset != NULL);
        int64_t first_bad = json_get_int(offset);
        zcl_command_reply_free(&r);
        ASSERT(wt_read("alpha/README.md", first_bad, 5, &r));
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "text")), "bogus");
        zcl_command_reply_free(&r);
        ASSERT(wt_wiki("alpha/beta", 0, &r));
        ASSERT(json_get(&r.data, "commands_unresolved_offset") == NULL);
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "title")), "Beta topic");
        ASSERT(wt_child(&r.data, "alpha/beta/deep.md") != NULL);
        ASSERT_EQ(json_size(json_get(&r.data, "commands")), 0);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int wt_paging(void)
{
    int failures = 0;
    TEST("wiki tree: at most 64 children per reply, resume with after") {
        struct zcl_command_reply r;
        ASSERT(wt_wiki("many", 0, &r));
        ASSERT_EQ(json_size(json_get(&r.data, "children")), 64);
        ASSERT_EQ(json_get_int(json_get(&r.data, "children_total")), 66);
        ASSERT_EQ(json_get_int(json_get(&r.data, "next_after")), 64);
        ASSERT(wt_has(json_get(&r.data, "next"), "z23 wiki many --after=64"));
        ASSERT(wt_child(&r.data, "many/p63.md") != NULL);
        ASSERT(wt_child(&r.data, "many/p64.md") == NULL);
        zcl_command_reply_free(&r);
        ASSERT(wt_wiki("many", 64, &r));
        ASSERT_EQ(json_size(json_get(&r.data, "children")), 2);
        ASSERT(json_get(&r.data, "next_after") == NULL);
        ASSERT(wt_child(&r.data, "many/p65.md") != NULL);
        zcl_command_reply_free(&r);
        ASSERT(wt_wiki("many", 500, &r));
        ASSERT_EQ(json_size(json_get(&r.data, "children")), 0);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int wt_summary_cut(void)
{
    int failures = 0;
    TEST("wiki tree: summaries are cut on a UTF-8 boundary at 200 bytes") {
        struct zcl_command_reply r;
        ASSERT(wt_wiki("", 0, &r));
        const struct json_value *c2 = wt_child(&r.data, "cut2.md");
        const struct json_value *c3 = wt_child(&r.data, "cut3.md");
        ASSERT(c2 != NULL && c3 != NULL);
        const char *s2 = json_get_str(json_get(c2, "summary"));
        const char *s3 = json_get_str(json_get(c3, "summary"));
        ASSERT_EQ(strlen(s2), 199);
        ASSERT_EQ(strlen(s3), 198);
        ASSERT(wt_utf8_ok(s2) && wt_utf8_ok(s3));
        const char *bs = json_get_str(json_get(wt_child(&r.data, "broken.md"),
                                               "summary"));
        ASSERT_STR_EQ(bs, "bad ? byte and ? lone lead.");
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int wt_tree_refusals(void)
{
    int failures = 0;
    TEST("wiki tree: traversal, escapes, unknown topics and missing docs refuse") {
        static const char *const bad[] = {
            "../x", "/etc", "alpha/../..", "a//b", "alpha\\\\x", "./alpha",
        };
        struct zcl_command_reply r;
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ASSERT(wt_wiki(bad[i], 0, &r));
            ASSERT_STR_EQ(r.error.code, "BAD_TOPIC");
            zcl_command_reply_free(&r);
        }
        ASSERT(wt_wiki("alpha/nope/deeper", 0, &r));
        ASSERT_STR_EQ(r.error.code, "UNKNOWN_TOPIC");
        ASSERT_STR_EQ(r.error.evidence, "alpha");
        zcl_command_reply_free(&r);
        ASSERT(wt_wiki("gamma", 0, &r));
        ASSERT_STR_EQ(r.error.code, "UNKNOWN_TOPIC");
        ASSERT_STR_EQ(r.error.evidence, "(root)");
        zcl_command_reply_free(&r);
        ASSERT(wt_run(zcl_native_handle_discover_wiki,
                      "{\"docsdir\":\"tests/fixtures/absent\"}",
                      "zcl.wiki_node.v1", &r));
        ASSERT_STR_EQ(r.error.code, "DOCS_UNAVAILABLE");
        ASSERT_STR_EQ(r.error.evidence, "docsdir");
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int wt_read_pages(void)
{
    int failures = 0;
    TEST("wiki read: chunks reassemble the page and never split a character") {
        struct zcl_command_reply r;
        char whole[256] = "";
        int64_t off = 0;
        int guard = 0;
        while (off >= 0 && guard++ < 64) {
            ASSERT(wt_read("accents.md", off, 5, &r));
            ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
            const char *t = json_get_str(json_get(&r.data, "text"));
            ASSERT(wt_utf8_ok(t));
            ASSERT(strlen(t) <= 5);
            ASSERT_EQ(json_get_int(json_get(&r.data, "offset")), off);
            ASSERT_STR_EQ(json_get_str(json_get(&r.data, "title")), "Accents");
            strncat(whole, t, sizeof(whole) - strlen(whole) - 1);
            const struct json_value *n = json_get(&r.data, "next_offset");
            off = n && !json_is_null(n) ? json_get_int(n) : -1;
            zcl_command_reply_free(&r);
        }
        ASSERT(off == -1);
        ASSERT_STR_EQ(whole, "# Accents\n\n\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9"
                      "\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\n");
        PASS();
    } _test_next:;
    return failures;
}

static int wt_read_offsets(void)
{
    int failures = 0;
    TEST("wiki read: offsets inside a character, past the end, and invalid bytes") {
        struct zcl_command_reply r;
        ASSERT(wt_read("accents.md", 11, 4, &r));
        ASSERT_EQ(json_get_int(json_get(&r.data, "offset")), 11);
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "text")), "\xc3\xa9\xc3\xa9");
        zcl_command_reply_free(&r);
        ASSERT(wt_read("accents.md", 12, 4, &r));
        ASSERT_EQ(json_get_int(json_get(&r.data, "offset")), 13);
        zcl_command_reply_free(&r);
        ASSERT(wt_read("accents.md", 1000, 4, &r));
        ASSERT_STR_EQ(r.error.code, "BAD_RANGE");
        zcl_command_reply_free(&r);
        ASSERT(wt_read("accents.md", 32, 4, &r));
        ASSERT_EQ(json_get_int(json_get(&r.data, "size")), 32);
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "text")), "");
        ASSERT(json_is_null(json_get(&r.data, "next_offset")));
        zcl_command_reply_free(&r);
        ASSERT(wt_read("broken.md", 0, 4096, &r));
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "text")),
                      "# Broken\n\nbad ? byte and ? lone lead.\n");
        zcl_command_reply_free(&r);
        ASSERT(wt_read("accents.md", 0, 1, &r));
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "text")), "#");
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int wt_read_refusals(void)
{
    int failures = 0;
    TEST("wiki read: traversal, escapes, non-Markdown, missing pages and ranges refuse") {
        static const struct { const char *page; const char *code; } cases[] = {
            { "../README.md", "BAD_PAGE" }, { "/etc/passwd.md", "BAD_PAGE" },
            { "alpha", "BAD_PAGE" }, { "", "BAD_PAGE" },
            { "nope.md", "UNKNOWN_PAGE" }, { "alpha/beta.md", "UNKNOWN_PAGE" },
        };
        struct zcl_command_reply r;
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            ASSERT(wt_read(cases[i].page, 0, 16, &r));
            ASSERT_STR_EQ(r.error.code, cases[i].code);
            zcl_command_reply_free(&r);
        }
        ASSERT(wt_read("accents.md", 0, 0, &r));
        ASSERT_STR_EQ(r.error.code, "BAD_RANGE");
        zcl_command_reply_free(&r);
        ASSERT(wt_read("accents.md", -1, 4, &r));
        ASSERT_STR_EQ(r.error.code, "BAD_RANGE");
        zcl_command_reply_free(&r);
        ASSERT(wt_run(zcl_native_handle_discover_read,
                      "{\"page\":\"README.md\",\"docsdir\":\"tests/fixtures/absent\"}",
                      "zcl.wiki_page.v1", &r));
        ASSERT_STR_EQ(r.error.code, "DOCS_UNAVAILABLE");
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static bool wt_execute(const char *path, const char *input_json, char *out,
                       size_t cap)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(reg, path, NULL);
    struct json_value input;
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_INTERNAL;
    json_init(&input);
    bool ok = spec && json_read(&input, input_json, strlen(input_json));
    if (ok)
        ok = zcl_command_registry_execute_json(reg, spec, NULL, &input, false,
                                               NULL, NULL, 0, 0, NULL, out, cap,
                                               &exit_code) > 0 &&
             exit_code == ZCL_COMMAND_EXIT_OK;
    json_free(&input);
    return ok;
}

static int wt_registry(void)
{
    int failures = 0;
    TEST("wiki registry: bare alias, input typing and the maximum-chunk response budget") {
        const struct zcl_command_registry *reg = zcl_command_catalog();
        bool alias = false;
        const struct zcl_command_spec *w = zcl_command_registry_find(reg, "wiki", &alias);
        ASSERT(w != NULL && alias);
        ASSERT_STR_EQ(w->path, "discover.wiki");
        ASSERT_STR_EQ(zcl_command_registry_find(reg, "fleet.wiki.find", NULL)->path,
                      "fleet.wiki.find");
        char *out = malloc(ZCL_COMMAND_EXTENDED_LIST_BUDGET * 4);
        ASSERT(out != NULL);
        size_t cap = ZCL_COMMAND_EXTENDED_LIST_BUDGET * 4;
        ASSERT(wt_execute("discover.wiki",
                          "{\"docsdir\":\"" WT_DOCS "\",\"topic\":\"many\"}", out, cap));
        ASSERT(strstr(out, "\"next_after\":64") != NULL);
        ASSERT(strstr(out, "\"command\":\"discover.wiki\",\"input\":"
                      "{\"topic\":\"many\",\"after\":64}") != NULL);
        ASSERT(wt_execute("discover.read",
                          "{\"docsdir\":\"" WT_DOCS "\",\"page\":\"quotes.md\","
                          "\"offset\":10,\"bytes\":16384}", out, cap));
        ASSERT(strstr(out, "\"next_offset\":16394") != NULL);
        ASSERT(!wt_execute("discover.read",
                           "{\"docsdir\":\"" WT_DOCS "\",\"page\":\"quotes.md\","
                           "\"bytes\":16385}", out, cap));
        ASSERT(!wt_execute("discover.read",
                           "{\"docsdir\":\"" WT_DOCS "\",\"page\":\"quotes.md\","
                           "\"offset\":\"1\"}", out, cap));
        const struct zcl_command_spec *d = zcl_command_registry_find(reg, "discover.docs", NULL);
        ASSERT(d != NULL);
        struct zcl_command_input_descriptor desc;
        ASSERT(zcl_command_registry_input_descriptor(d, "query", &desc));
        ASSERT(desc.required && desc.type == JSON_STR && desc.max_bytes == 256);
        ASSERT(zcl_command_registry_input_descriptor(d, "docsdir", &desc));
        ASSERT(desc.type == JSON_STR && desc.max_bytes == 512 && !desc.required);
        ASSERT(wt_execute("discover.docs",
                          "{\"docsdir\":\"" WT_DOCS "\",\"query\":\"root\"}", out, cap));
        ASSERT(strlen(out) <= (size_t)d->budget_bytes);
        ASSERT(!wt_execute("discover.docs", "{}", out, cap));
        ASSERT(!wt_execute("discover.docs", "{\"query\":23}", out, cap));
        ASSERT(!wt_execute("discover.docs", "{\"query\":\"root\",\"docsdir\":23}", out, cap));
        free(out);
        PASS();
    } _test_next:;
    return failures;
}

static const struct json_value *wt_next_input(const struct zcl_command_reply *r,
                                              size_t i, struct json_value *in)
{
    json_init(in);
    return i < r->next_count &&
                   json_read(in, r->next[i].input_json,
                             strlen(r->next[i].input_json))
               ? in : NULL;
}

/* Replays a `next` entry unchanged except for the fixture docs directory. */
static bool wt_follow(const struct zcl_command_reply *from,
                      struct zcl_command_reply *to)
{
    char with_docs[640];
    if (strcmp(from->next[0].command, "discover.wiki") != 0)
        return false;
    snprintf(with_docs, sizeof(with_docs), "{\"docsdir\":\"" WT_DOCS "\",%s",
             from->next[0].input_json + 1);
    return wt_run(zcl_native_handle_discover_wiki, with_docs,
                  "zcl.wiki_node.v1", to);
}

static bool wt_has_wiki_next(const struct zcl_command_reply *r)
{
    for (size_t i = 0; i < r->next_count; i++)
        if (!strcmp(r->next[i].command, "discover.wiki"))
            return true;
    return false;
}

static int wt_paging_next(void)
{
    int failures = 0;
    TEST("wiki tree: truncated pages carry an envelope next that resumes without overlap or gap") {
        struct zcl_command_reply r, r2;
        struct json_value in;
        ASSERT(wt_wiki("many", 0, &r));
        ASSERT(r.next_count >= 1);
        ASSERT_STR_EQ(r.next[0].command, "discover.wiki");
        ASSERT(wt_next_input(&r, 0, &in) != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(&in, "topic")), "many");
        ASSERT_EQ(json_get_int(json_get(&in, "after")),
                  json_get_int(json_get(&r.data, "next_after")));
        json_free(&in);
        ASSERT_STR_EQ(r.next[0].reason, "list the next children");
        ASSERT(wt_follow(&r, &r2));
        const struct json_value *kids = json_get(&r2.data, "children");
        ASSERT_EQ(json_size(kids), 2);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(kids, 0), "path")),
                      "many/p64.md");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(kids, 1), "path")),
                      "many/p65.md");
        ASSERT(wt_child(&r.data, "many/p64.md") == NULL);
        ASSERT(!wt_has_wiki_next(&r2));
        zcl_command_reply_free(&r2);
        zcl_command_reply_free(&r);
        ASSERT(wt_wiki("alpha", 0, &r));
        ASSERT(!wt_has_wiki_next(&r));
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

struct wt_plain_case {
    const char *in;
    size_t cap;
    const char *out;
};

static int wt_plain(void)
{
    static const struct wt_plain_case cases[] = {
        { "see [AGENTS.md](../../AGENTS.md) now", 64, "see AGENTS.md now" },
        { "**bold** and __also__ `code` a_b", 64, "bold and also code a_b" },
        { "[a [b] c](t) end", 64, "a [b] c end" },
        { "[x](https://e/a_(b)) y", 64, "x y" },
        { "see [open and more", 64, "see [open and more" },
        { "[text] alone", 64, "[text] alone" },
        { "[a](b", 64, "[a](b" },
        { "a [](x) b", 64, "a  b" },
        { "go [here](there)", 64, "go here" },
        { "ab[cdefgh](x)", 6, "abcde" },
        { "[ab](x)", 3, "ab" },
        { "[ab](x)", 2, "a" },
        { "\xc3\xa9[x](y)", 4, "\xc3\xa9x" },
        { "a\xc3\xa9", 3, "a" },
        { "", 8, "" },
    };
    int failures = 0;
    TEST("wiki tree: wk_plain renders links, emphasis and code as plain text") {
        char out[80];
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            size_t n = wk_plain(out, cases[i].cap, cases[i].in,
                                strlen(cases[i].in));
            ASSERT_STR_EQ(out, cases[i].out);
            ASSERT_EQ(n, strlen(cases[i].out));
        }
        memset(out, 'x', sizeof(out));
        ASSERT_EQ(wk_plain(out, 0, "abc", 3), 0);
        ASSERT_EQ(out[0], 'x');
        PASS();
    } _test_next:;
    return failures;
}

static int wt_summary_plain(void)
{
    int failures = 0;
    TEST("wiki tree: summaries drop link syntax; discover.read stays raw") {
        struct zcl_command_reply r;
        ASSERT(wt_wiki("", 0, &r));
        ASSERT_STR_EQ(json_get_str(json_get(wt_child(&r.data, "links.md"),
                                            "summary")),
                      "See AGENTS.md for rules and code.");
        zcl_command_reply_free(&r);
        ASSERT(wt_read("links.md", 0, 4096, &r));
        ASSERT(strstr(json_get_str(json_get(&r.data, "text")),
                      "[AGENTS.md](../../AGENTS.md)") != NULL);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

#define WT_EXE "build/bin/z23-dev"
#define WT_EXE_DEADLINE_MS 60000

static bool wt_mkpath(const char *base, const char *rel)
{
    char path[PATH_MAX + 128];
    size_t n = (size_t)snprintf(path, sizeof(path), "%s/%s", base, rel);
    for (size_t i = strlen(base) + 1; i <= n && n < sizeof(path); i++) {
        if (path[i] != '/' && path[i] != '\0')
            continue;
        char saved = path[i];
        path[i] = '\0';
        if (mkdir(path, 0700) != 0 && errno != EEXIST)
            return false;
        path[i] = saved;
    }
    return true;
}

static bool wt_copy_exe(const char *dst)
{
    FILE *in = fopen(WT_EXE, "rb"), *out = fopen(dst, "wb");
    char buf[65536];
    size_t got;
    bool ok = in && out;
    while (ok && (got = fread(buf, 1, sizeof(buf), in)) > 0)
        ok = fwrite(buf, 1, got, out) == got;
    if (in)
        fclose(in);
    ok = (out ? fclose(out) == 0 : false) && ok;
    return ok && chmod(dst, 0700) == 0;
}

/* Installs a copy of the CLI at <prefix>/bin and docs at <prefix>/<docs_rel>
 * (when non-NULL), as an installed layout without a checkout. */
static bool wt_install(const char *prefix, const char *docs_rel, char *exe,
                       size_t cap)
{
    char dir[PATH_MAX + 128];
    snprintf(dir, sizeof(dir), "%s/bin", prefix);
    snprintf(exe, cap, "%s/z23-dev", dir);
    if (!wt_mkpath(prefix, "bin") || !wt_copy_exe(exe))
        return false;
    if (!docs_rel)
        return true;
    snprintf(dir, sizeof(dir), "%s/%s", prefix, docs_rel);
    return wt_mkpath(prefix, docs_rel) &&
           wt_write(dir, "README.md", "# Installed docs\n\nFound by path.\n");
}

static void wt_install_drop(const char *prefix, const char *docs_rel)
{
    char path[PATH_MAX + 192];
    snprintf(path, sizeof(path), "%s/bin/z23-dev", prefix);
    TEST_DISCARD(unlink(path));
    snprintf(path, sizeof(path), "%s/bin", prefix);
    TEST_DISCARD(rmdir(path));
    if (docs_rel) {
        snprintf(path, sizeof(path), "%s/%s/README.md", prefix, docs_rel);
        TEST_DISCARD(unlink(path));
        for (char *p = path + strlen(path); p > path + strlen(prefix); p--) {
            if (*p != '/')
                continue;
            *p = '\0';
            TEST_DISCARD(rmdir(path));
        }
    }
    TEST_DISCARD(rmdir(prefix));
}

/* Runs the CLI copy from a scratch cwd with no source root configured. */
static bool wt_cli_title(const char *exe, const char *cwd, const char *docsdir,
                         char *title, size_t cap)
{
    char flag[PATH_MAX + 32], out[16384];
    const char *argv[] = { exe, "wiki", docsdir ? flag : NULL, NULL };
    struct json_value reply;
    bool timed_out = false;
    if (docsdir)
        snprintf(flag, sizeof(flag), "--docsdir=%s", docsdir);
    TEST_DISCARD(unsetenv("ZCL_DEV_SOURCE_ROOT"));
    int rc = zcl_spawn_capture_in_dir_observed(argv, cwd, out, sizeof(out),
                                               WT_EXE_DEADLINE_MS, &timed_out);
    json_init(&reply);
    bool ok = rc == 0 && !timed_out && json_read(&reply, out, strlen(out));
    const char *t = ok ? json_get_str(json_get(json_get(&reply, "data"),
                                               "title")) : NULL;
    snprintf(title, cap, "%s", t ? t : "");
    json_free(&reply);
    return t != NULL;
}

static bool wt_cli_search(const char *exe, const char *cwd)
{
    const char *argv[] = { exe, "discover", "docs", "installed", NULL };
    char out[16384];
    struct json_value reply;
    bool timed_out = false;
    int rc = zcl_spawn_capture_in_dir_observed(argv, cwd, out, sizeof(out),
                                               WT_EXE_DEADLINE_MS, &timed_out);
    json_init(&reply);
    bool ok = rc == 0 && !timed_out && json_read(&reply, out, strlen(out));
    const struct json_value *matches = json_get(json_get(&reply, "data"), "matches");
    const char *page = json_get_str(json_get(json_at(matches, 0), "page"));
    ok = ok && json_size(matches) == 1 && page && !strcmp(page, "README.md");
    json_free(&reply);
    return ok;
}

static int wt_exe_docs(void)
{
    int failures = 0;
    char base[PATH_MAX], beside[PATH_MAX + 32], shared[PATH_MAX + 32];
    char exe_a[PATH_MAX + 128], exe_b[PATH_MAX + 128], title[WK_TEXT_MAX + 1];
    char fixture[PATH_MAX + 64], cwd[PATH_MAX];
    bool made = false;
    TEST("wiki tree: an installed binary finds docs beside it or under share/z23; docsdir wins") {
        ASSERT(test_mkdtemp(base, sizeof(base), "wiki_exe") != NULL);
        made = true;
        snprintf(beside, sizeof(beside), "%s/a", base);
        snprintf(shared, sizeof(shared), "%s/p/q/r", base);
        ASSERT(wt_mkpath(base, "a") && wt_mkpath(base, "p/q/r"));
        ASSERT(wt_install(beside, "docs", exe_a, sizeof(exe_a)));
        ASSERT(wt_install(shared, "share/z23/docs", exe_b, sizeof(exe_b)));
        ASSERT(wt_cli_title(exe_a, base, NULL, title, sizeof(title)));
        ASSERT_STR_EQ(title, "Installed docs");
        ASSERT(wt_cli_title(exe_b, base, NULL, title, sizeof(title)));
        ASSERT_STR_EQ(title, "Installed docs");
        ASSERT(wt_cli_search(exe_a, base));
        ASSERT(wt_cli_search(exe_b, base));
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        snprintf(fixture, sizeof(fixture), "%s/" WT_DOCS, cwd);
        ASSERT(wt_cli_title(exe_a, base, fixture, title, sizeof(title)));
        ASSERT_STR_EQ(title, "Fixture root");
        PASS();
    } _test_next:;
    if (made) {
        wt_install_drop(beside, "docs");
        wt_install_drop(shared, "share/z23/docs");
        snprintf(beside, sizeof(beside), "%s/p/q", base);
        TEST_DISCARD(rmdir(beside));
        snprintf(beside, sizeof(beside), "%s/p", base);
        TEST_DISCARD(rmdir(beside));
        TEST_DISCARD(rmdir(base));
    }
    return failures;
}

/* Worst-case topic: a three-level topic path and WT_WC_PAGES pages, all with
 * maximal names, titles and summaries made of characters that JSON escapes.
 * The tree is built per run because names with quotes do not belong in the
 * repository. */
enum {
    WT_WC_PAGES = 28,
    WT_WC_NAME = 127,    /* WK_NAME_MAX - 1 */
    WT_WC_LEVEL = 100,
    WT_WC_OUT = 65536,
};

struct wt_wc {
    char base[PATH_MAX], docs[PATH_MAX + 8];
    char level[3][WT_WC_LEVEL + 1];
    char topic[3 * (WT_WC_LEVEL + 1)];
};

/* `prefix` followed by `"x` pairs up to `len` bytes, then `tail`. */
static void wt_wc_name(char *out, size_t len, const char *prefix,
                       const char *tail)
{
    size_t o = (size_t)snprintf(out, len + 1, "%s", prefix);
    size_t room = len - strlen(tail);
    for (; o + 1 < room; o += 2)
        memcpy(out + o, "\"x", 2);
    for (; o < room; o++)
        out[o] = 'x';
    snprintf(out + o, strlen(tail) + 1, "%s", tail);
}

static void wt_wc_page(int i, char *name)
{
    char prefix[8];
    snprintf(prefix, sizeof(prefix), "%02d", i);
    wt_wc_name(name, WT_WC_NAME, prefix, ".md");
}

static bool wt_wc_text(char *out, size_t cap, size_t chars)
{
    static const char unit[] = "a\"b\\c \xc3\xa9 ";
    size_t o = 0;
    while (o + sizeof(unit) < cap && o < chars) {
        memcpy(out + o, unit, sizeof(unit) - 1);
        o += sizeof(unit) - 1;
    }
    out[o] = '\0';
    return o > 0;
}

static bool wt_wc_make(struct wt_wc *w)
{
    char dir[PATH_MAX + 512];
    char name[WT_WC_NAME + 1];
    char title[400], summary[600], text[1100];
    if (!test_mkdtemp(w->base, sizeof(w->base), "wiki_worst"))
        return false;
    snprintf(w->docs, sizeof(w->docs), "%s/docs", w->base);
    bool ok = mkdir(w->docs, 0700) == 0 &&
              wt_write(w->docs, "README.md", "# Worst\n\nWorst case.\n");
    snprintf(dir, sizeof(dir), "%s", w->docs);
    w->topic[0] = '\0';
    for (int l = 0; ok && l < 3; l++) {
        char tag[4];
        snprintf(tag, sizeof(tag), "L%d", l);
        wt_wc_name(w->level[l], WT_WC_LEVEL, tag, "");
        snprintf(dir + strlen(dir), sizeof(dir) - strlen(dir), "/%s",
                 w->level[l]);
        snprintf(w->topic + strlen(w->topic), sizeof(w->topic) -
                 strlen(w->topic), "%s%s", l ? "/" : "", w->level[l]);
        ok = mkdir(dir, 0700) == 0 &&
             wt_write(dir, "README.md", "# Level\n\nLevel.\n");
    }
    ok = ok && wt_wc_text(title, sizeof(title), 300) &&
         wt_wc_text(summary, sizeof(summary), 500);
    snprintf(text, sizeof(text), "# %s\n\n%s\n", title, summary);
    for (int i = 0; ok && i < WT_WC_PAGES; i++) {
        wt_wc_page(i, name);
        ok = wt_write(dir, name, text);
    }
    return ok;
}

/* Request for one page of the worst-case topic, topic quotes escaped. */
static void wt_wc_input(const struct wt_wc *w, int64_t after, char *in,
                        size_t cap)
{
    size_t o = (size_t)snprintf(in, cap, "{\"docsdir\":\"%s\",\"topic\":\"",
                                w->docs);
    for (const char *p = w->topic; *p && o + 8 < cap; p++) {
        if (*p == '"')
            in[o++] = '\\';
        in[o++] = *p;
    }
    snprintf(in + o, cap - o, "\",\"after\":%lld}", (long long)after);
}

/* Records the pages of one reply; false when the reply breaks the contract. */
static bool wt_wc_page_ok(const struct json_value *root, int *seen, bool *more,
                          int64_t *next_after, size_t *count)
{
    const struct json_value *data = json_get(root, "data");
    const struct json_value *kids = json_get(data, "children");
    const struct json_value *next = json_get(root, "next");
    bool wiki_next = false;
    for (size_t i = 0; i < json_size(next); i++)
        wiki_next = wiki_next ||
            !strcmp(json_get_str(json_get(json_at(next, i), "command")),
                    "discover.wiki");
    for (size_t i = 0; i < json_size(kids); i++) {
        const char *p = strrchr(json_get_str(json_get(json_at(kids, i),
                                                      "path")), '/');
        int idx = p ? atoi(p + 1) : -1;
        if (idx < 0 || idx >= WT_WC_PAGES || seen[idx]++)
            return false;
    }
    *count = json_size(kids);
    *more = json_get(data, "next_after") != NULL;
    *next_after = json_get_int(json_get(data, "next_after"));
    return json_get_bool(json_get(root, "ok")) && *count > 0 &&
           wiki_next == *more;
}

static int wt_worst_case(void)
{
    int failures = 0;
    struct wt_wc w;
    bool made = false;
    TEST("wiki tree: worst-case pages fit the leaf budget and a walk lists each child once") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(
            zcl_command_catalog(), "discover.wiki", NULL);
        char *out = malloc(WT_WC_OUT);
        int seen[WT_WC_PAGES] = { 0 };
        int64_t after = 0;
        size_t pages = 0;
        bool more = true;
        ASSERT(out != NULL && spec != NULL);
        ASSERT_EQ(spec->budget_bytes, ZCL_COMMAND_EXTENDED_LIST_BUDGET);
        made = true;
        ASSERT(wt_wc_make(&w));
        while (more) {
            char in[2048];
            struct json_value root, input;
            size_t count = 0, len;
            int64_t next_after = 0;
            wt_wc_input(&w, after, in, sizeof(in));
            json_init(&input);
            ASSERT(json_read(&input, in, strlen(in)));
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            len = zcl_command_registry_execute_json(
                zcl_command_catalog(), spec, NULL, &input, false, NULL, NULL,
                0, 0, NULL, out, WT_WC_OUT, &code);
            json_free(&input);
            ASSERT(len > 0 && len <= (size_t)spec->budget_bytes);
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            json_init(&root);
            ASSERT(json_read(&root, out, len));
            bool ok = wt_wc_page_ok(&root, seen, &more, &next_after, &count);
            json_free(&root);
            ASSERT(ok);
            ASSERT(!more || next_after == after + (int64_t)count);
            after = next_after;
            pages++;
        }
        ASSERT(pages >= 3);
        for (size_t i = 0; i < WT_WC_PAGES; i++)
            ASSERT_EQ(seen[i], 1);
        free(out);
        PASS();
    } _test_next:;
    if (made)
        TEST_DISCARD(test_rm_rf_recursive(w.base));
    return failures;
}

static int wt_docs_search(void)
{
    int failures = 0;
    struct wt_escape e;
    bool made = false;
    TEST("docs search: ranked content, confinement, replay and fresh reads") {
        ASSERT(wt_escape_make(&e));
        made = true;
        ASSERT(wt_write(e.docs, "a.md", "# Recovery\n\nCopper recovery manual.\n"));
        ASSERT(wt_write(e.docs, "b.md", "# Recovery\n\nCopper recovery manual.\n"));
        char path[PATH_MAX + 64];
        snprintf(path, sizeof(path), "%s/cycle", e.docs);
        ASSERT(symlink(".", path) == 0);
        struct zcl_command_reply r;
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "copper", &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *hits = json_get(&r.data, "matches");
        ASSERT_EQ(json_size(hits), 2);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(hits, 0), "page")), "a.md");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(hits, 1), "page")), "b.md");
        ASSERT(r.next_count > 0);
        ASSERT_STR_EQ(r.next[0].command, "discover.read");
        struct json_value next;
        ASSERT(wt_next_input(&r, 0, &next) != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(&next, "docsdir")), e.docs);
        json_free(&next);
        struct zcl_command_reply read;
        ASSERT(wt_run(zcl_native_handle_discover_read, r.next[0].input_json,
                      "zcl.wiki_page.v1", &read));
        ASSERT_EQ(read.exit_code, ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&read);
        zcl_command_reply_free(&r);
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "outside secret", &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_size(json_get(&r.data, "matches")), 0);
        zcl_command_reply_free(&r);
        ASSERT(wt_write(e.docs, "a.md", "# Changed\n\nTin manual.\n"));
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "copper", &r));
        ASSERT_EQ(json_size(json_get(&r.data, "matches")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(json_get(&r.data, "matches"), 0),
                                            "page")), "b.md");
        zcl_command_reply_free(&r);
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "tmp", &r));
        ASSERT_EQ(json_size(json_get(&r.data, "matches")), 1);
        zcl_command_reply_free(&r);
        ASSERT(wt_write(e.docs, "a.md", "# Overview\n\nStartup migration instructions.\n"));
        ASSERT(wt_write(e.docs, "z.md", "# Startup migration\n\nOverview instructions.\n"));
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "startup migration", &r));
        ASSERT_STR_EQ(json_get_str(json_get(json_at(json_get(&r.data, "matches"), 0),
                                            "page")), "z.md");
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    if (made)
        TEST_DISCARD(test_rm_rf_recursive(e.base));
    return failures;
}

static int wt_docs_search_passages(void)
{
    int failures = 0;
    struct wt_escape e;
    bool made = false;
    TEST("docs search: long guide passage competes with short pages") {
        ASSERT(wt_escape_make(&e));
        made = true;
        char path[PATH_MAX + 64];
        snprintf(path, sizeof(path), "%s/guide.md", e.docs);
        FILE *fp = fopen(path, "wb");
        ASSERT(fp != NULL);
        ASSERT(fputs("# Maintainer guide\n\n", fp) >= 0);
        for (size_t i = 0; i < 4000; i++)
            ASSERT(fputs("Unrelated maintenance detail and reference.\n", fp) >= 0);
        for (size_t section = 0; section < 6; section++) {
            ASSERT(fputs("\n## Run focused tests\n\n", fp) >= 0);
            for (size_t j = 0; j < 32; j++)
                ASSERT(fputs("Run focused tests using the scoped test command.\n", fp) >= 0);
            for (size_t j = 0; j < 100; j++)
                ASSERT(fputs("Other maintenance reference information.\n", fp) >= 0);
        }
        ASSERT_EQ(fclose(fp), 0);
        ASSERT(wt_write(e.docs, "one.md", "# Overview\n\nRun focused tests.\n"));
        ASSERT(wt_write(e.docs, "two.md", "# Intro\n\nRun focused tests.\n"));
        ASSERT(wt_write(e.docs, "three.md", "# Notes\n\nRun focused tests.\n"));
        struct zcl_command_reply r;
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "run focused tests", &r));
        const struct json_value *hits = json_get(&r.data, "matches");
        ASSERT_EQ(json_size(hits), 3);
        const struct json_value *guide = NULL;
        for (size_t i = 0; i < json_size(hits); i++) {
            for (size_t j = 0; j < i; j++)
                ASSERT(strcmp(json_get_str(json_get(json_at(hits, i), "page")),
                              json_get_str(json_get(json_at(hits, j), "page"))) != 0);
            const struct json_value *row = json_at(hits, i);
            if (!strcmp(json_get_str(json_get(row, "page")), "guide.md"))
                guide = row;
        }
        ASSERT(guide != NULL);
        const struct json_value *input = json_get(json_get(guide, "read"), "input");
        ASSERT(json_get_int(json_get(input, "offset")) > 0);
        ASSERT_STR_EQ(json_get_str(json_get(input, "docsdir")), e.docs);
        char wire[2048];
        size_t n = json_write(input, wire, sizeof(wire));
        ASSERT(n < sizeof(wire));
        struct zcl_command_reply read;
        ASSERT(wt_run(zcl_native_handle_discover_read, wire, "zcl.wiki_page.v1", &read));
        ASSERT_EQ(read.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(json_get_str(json_get(&read.data, "text")), "focused tests") != NULL);
        zcl_command_reply_free(&read);
        zcl_command_reply_free(&r);
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "maintainer guide", &r));
        hits = json_get(&r.data, "matches");
        ASSERT(json_size(hits) > 0);
        const struct json_value *first = json_at(hits, 0);
        ASSERT_STR_EQ(json_get_str(json_get(first, "page")), "guide.md");
        input = json_get(json_get(first, "read"), "input");
        ASSERT_EQ(json_get_int(json_get(input, "offset")), 0);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    if (made)
        TEST_DISCARD(test_rm_rf_recursive(e.base));
    return failures;
}

static int wt_docs_search_passage_boundary(void)
{
    int failures = 0;
    struct wt_escape e;
    bool made = false;
    TEST("docs search: passage boundary retains words and UTF-8") {
        ASSERT(wt_escape_make(&e));
        made = true;
        char path[PATH_MAX + 64];
        snprintf(path, sizeof(path), "%s/boundary.md", e.docs);
        FILE *fp = fopen(path, "wb");
        ASSERT(fp != NULL);
        ASSERT(fputs("# Boundaries\n", fp) >= 0);
        for (size_t i = 0; i < 4080; i++)
            ASSERT(fputc(' ', fp) != EOF);
        ASSERT(fputs("caf\303\251 boundaryword\n", fp) >= 0);
        for (size_t i = 0; i < 5000; i++)
            ASSERT(fputc('x', fp) != EOF);
        ASSERT(fputs(".needle afteroversize\n", fp) >= 0);
        ASSERT_EQ(fclose(fp), 0);
        struct zcl_command_reply r;
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "boundaryword", &r));
        const struct json_value *rows = json_get(&r.data, "matches");
        ASSERT_EQ(json_size(rows), 1);
        const struct json_value *input = json_get(json_get(json_at(rows, 0), "read"), "input");
        char wire[2048];
        ASSERT(json_write(input, wire, sizeof(wire)) < sizeof(wire));
        struct zcl_command_reply read;
        ASSERT(wt_run(zcl_native_handle_discover_read, wire, "zcl.wiki_page.v1", &read));
        const char *text = json_get_str(json_get(&read.data, "text"));
        ASSERT(text != NULL && wt_utf8_ok(text));
        ASSERT(strstr(text, "boundaryword") != NULL);
        zcl_command_reply_free(&read);
        zcl_command_reply_free(&r);
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "needle", &r));
        rows = json_get(&r.data, "matches");
        ASSERT_EQ(json_size(rows), 1);
        input = json_get(json_get(json_at(rows, 0), "read"), "input");
        ASSERT(json_write(input, wire, sizeof(wire)) < sizeof(wire));
        ASSERT(wt_run(zcl_native_handle_discover_read, wire, "zcl.wiki_page.v1", &read));
        text = json_get_str(json_get(&read.data, "text"));
        ASSERT(text != NULL && wt_utf8_ok(text));
        ASSERT(strstr(text, "needle") != NULL);
        zcl_command_reply_free(&read);
        zcl_command_reply_free(&r);
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "afteroversize", &r));
        ASSERT_EQ(json_size(json_get(&r.data, "matches")), 1);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    if (made)
        TEST_DISCARD(test_rm_rf_recursive(e.base));
    return failures;
}

static int wt_docs_search_invalid_boundaries(void)
{
    int failures = 0;
    struct wt_escape e;
    bool made = false;
    TEST("docs search: short run and invalid UTF-8 boundaries make progress") {
        ASSERT(wt_escape_make(&e));
        made = true;
        char path[PATH_MAX + 64];
        snprintf(path, sizeof(path), "%s/short.md", e.docs);
        FILE *fp = fopen(path, "wb");
        ASSERT(fp != NULL);
        for (size_t i = 0; i < 3582; i++)
            ASSERT(fputc(' ', fp) != EOF);
        ASSERT(fputs("shortword.tailmarker ", fp) >= 0);
        for (size_t i = 0; i < 5000; i++)
            ASSERT(fputc(' ', fp) != EOF);
        ASSERT_EQ(fclose(fp), 0);
        snprintf(path, sizeof(path), "%s/invalid.md", e.docs);
        fp = fopen(path, "wb");
        ASSERT(fp != NULL);
        for (size_t i = 0; i < 10000; i++)
            ASSERT(fputc(0x80, fp) != EOF);
        ASSERT(fputs(" invalidtail\n", fp) >= 0);
        ASSERT_EQ(fclose(fp), 0);
        struct zcl_command_reply r, read;
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "tailmarker", &r));
        const struct json_value *rows = json_get(&r.data, "matches");
        ASSERT_EQ(json_size(rows), 1);
        const struct json_value *input = json_get(json_get(json_at(rows, 0), "read"), "input");
        char wire[2048];
        ASSERT(json_write(input, wire, sizeof(wire)) < sizeof(wire));
        ASSERT(wt_run(zcl_native_handle_discover_read, wire, "zcl.wiki_page.v1", &read));
        ASSERT(strstr(json_get_str(json_get(&read.data, "text")), "tailmarker") != NULL);
        zcl_command_reply_free(&read);
        zcl_command_reply_free(&r);
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "invalidtail", &r));
        ASSERT_EQ(json_size(json_get(&r.data, "matches")), 1);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    if (made)
        TEST_DISCARD(test_rm_rf_recursive(e.base));
    return failures;
}

static int wt_docs_search_bounds(void)
{
    int failures = 0;
    struct wt_escape e;
    bool made = false;
    TEST("docs search: deep text, bounded files and invalid queries") {
        ASSERT(wt_escape_make(&e));
        made = true;
        char path[PATH_MAX + 64];
        snprintf(path, sizeof(path), "%s/deep.md", e.docs);
        FILE *fp = fopen(path, "wb");
        ASSERT(fp != NULL);
        ASSERT(fputs("# Deep\n\n", fp) >= 0);
        for (size_t i = 0; i < 9000; i++)
            ASSERT(fputc(' ', fp) != EOF);
        ASSERT(fputs("\nbodyonlyneedle\n", fp) >= 0);
        ASSERT_EQ(fclose(fp), 0);
        struct zcl_command_reply r;
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "bodyonlyneedle", &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_size(json_get(&r.data, "matches")), 1);
        zcl_command_reply_free(&r);
        fp = fopen(path, "ab");
        ASSERT(fp != NULL);
        for (size_t i = 0; i < 300000; i++)
            ASSERT(fputc(' ', fp) != EOF);
        ASSERT_EQ(fclose(fp), 0);
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "bodyonlyneedle", &r));
        ASSERT(json_get_bool(json_get(&r.data, "partial")));
        zcl_command_reply_free(&r);
        const char *bad[] = { "", "  ", "???" };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", bad[i], &r));
            ASSERT(r.exit_code != ZCL_COMMAND_EXIT_OK);
            zcl_command_reply_free(&r);
        }
        PASS();
    } _test_next:;
    if (made)
        TEST_DISCARD(test_rm_rf_recursive(e.base));
    return failures;
}

static int wt_docs_search_scope(void)
{
    int failures = 0;
    struct wt_escape e;
    bool made = false;
    TEST("docs search: history aliases excluded and results capped") {
        ASSERT(wt_escape_make(&e));
        made = true;
        char dir[PATH_MAX + 64], link[PATH_MAX + 64];
        const char *history[] = { "archive", "experiments" };
        for (size_t i = 0; i < 2; i++) {
            snprintf(dir, sizeof(dir), "%s/%s", e.docs, history[i]);
            ASSERT_EQ(mkdir(dir, 0700), 0);
            ASSERT(wt_write(dir, "README.md", "# Historical\n\nretiredneedle\n"));
            snprintf(link, sizeof(link), "%s/alias%zu", e.docs, i);
            ASSERT_EQ(symlink(history[i], link), 0);
            snprintf(link, sizeof(link), "%s/file%zu.md", e.docs, i);
            char target[64];
            snprintf(target, sizeof(target), "%s/README.md", history[i]);
            ASSERT_EQ(symlink(target, link), 0);
        }
        struct zcl_command_reply r;
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "retiredneedle", &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_size(json_get(&r.data, "matches")), 0);
        zcl_command_reply_free(&r);
        for (size_t i = 0; i < 4; i++) {
            char name[32];
            snprintf(name, sizeof(name), "guide%zu.md", i);
            ASSERT(wt_write(e.docs, name, "# Guide\n\ncurrentneedle\n"));
        }
        ASSERT(wt_run_in(zcl_native_handle_discover_docs, &e, "query", "currentneedle", &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_size(json_get(&r.data, "matches")), 3);
        ASSERT_EQ(json_get_int(json_get(&r.data, "count")), 3);
        ASSERT(!json_get_bool(json_get(&r.data, "partial")));
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    if (made)
        TEST_DISCARD(test_rm_rf_recursive(e.base));
    return failures;
}

int test_wiki_tree(void)
{
    int failures = 0;
    failures += wt_escapes();
    failures += wt_root_node();
    failures += wt_nested();
    failures += wt_paging();
    failures += wt_paging_next();
    failures += wt_plain();
    failures += wt_summary_plain();
    failures += wt_summary_cut();
    failures += wt_tree_refusals();
    failures += wt_read_pages();
    failures += wt_read_offsets();
    failures += wt_read_refusals();
    failures += wt_registry();
    failures += wt_worst_case();
    failures += wt_exe_docs();
    failures += wt_docs_search();
    failures += wt_docs_search_passages();
    failures += wt_docs_search_passage_boundary();
    failures += wt_docs_search_invalid_boundaries();
    failures += wt_docs_search_bounds();
    failures += wt_docs_search_scope();
    return failures;
}
