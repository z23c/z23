/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * command/source_edits.h contract: a document is an array of 1..32 objects
 * of find (a non-empty string of at most 4096 bytes), replace (a string of
 * at most 16384 bytes, required) and, optionally, line (an integer of at
 * least 1), and nothing else; applied in order to a text, each find must
 * occur exactly once in the text as it stands when its edit comes due or,
 * when the edit names a line, exactly once starting on that line, and no
 * replace may grow the text past its capacity. A refusal names the edit,
 * counts its occurrences and the first lines they occur on; a drift says
 * where the find is now. */
#include "test/test_core.h"
#include "command/source_edits.h"
#include "util/safe_alloc.h"
#include <stdint.h>
#include <string.h>

/* Compose `edits` (JSON) over `base` into a generous buffer. */
static bool se_run(const char *base, const char *edits, char *out,
                   size_t cap, size_t *out_len, struct source_edits_refusal *r)
{
    struct json_value doc;
    json_init(&doc);
    bool ok = json_read(&doc, edits, strlen(edits));
    ok = ok && source_edits_compose(base, strlen(base), out, cap, out_len,
                                    &doc, r);
    json_free(&doc);
    return ok;
}

static int se_replace(void)
{
    int failures = 0;
    char out[128];
    size_t len = 1;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: a find that occurs once is replaced, and the result is the text with nothing else") {
        ASSERT(se_run("int a = 3;\nint b = 3;\n",
                      "[{\"find\":\"int b = 3;\",\"replace\":\"int b = 4;\"}]",
                      out, sizeof(out), &len, &r));
        ASSERT_EQ(len, strlen("int a = 3;\nint b = 4;\n"));
        ASSERT(strcmp(out, "int a = 3;\nint b = 4;\n") == 0);
        ASSERT(r.status == SOURCE_EDITS_OK);
    } TEST_END
    return failures;
}

static int se_in_order(void)
{
    int failures = 0;
    char out[128];
    size_t len = 0;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: edits apply in order, each find read in the text the earlier ones left") {
        /* The second find is text the first replace wrote. */
        ASSERT(se_run("return 1;\n",
                      "[{\"find\":\"return 1;\",\"replace\":\"return x;\"},"
                      "{\"find\":\"x;\",\"replace\":\"(a + b);\"}]",
                      out, sizeof(out), &len, &r));
        ASSERT(strcmp(out, "return (a + b);\n") == 0);
        /* Out of order, the second find is not there yet. */
        ASSERT(!se_run("return 1;\n",
                       "[{\"find\":\"x;\",\"replace\":\"(a + b);\"},"
                       "{\"find\":\"return 1;\",\"replace\":\"return x;\"}]",
                       out, sizeof(out), &len, &r));
        ASSERT(r.status == SOURCE_EDITS_ABSENT);
        ASSERT_EQ(r.index, 0);
        ASSERT_EQ(len, 0);
    } TEST_END
    return failures;
}

static int se_delete(void)
{
    int failures = 0;
    char out[64];
    size_t len = 0;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: an empty replace deletes its find; a multi-line find is one text") {
        ASSERT(se_run("int a;\nint b;\nint c;\n",
                      "[{\"find\":\"int b;\\n\",\"replace\":\"\"}]", out,
                      sizeof(out), &len, &r));
        ASSERT(strcmp(out, "int a;\nint c;\n") == 0);
        ASSERT_EQ(len, strlen("int a;\nint c;\n"));
    } TEST_END
    return failures;
}

static int se_absent(void)
{
    int failures = 0;
    char out[64];
    size_t len = 0;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: a find that occurs nowhere refuses its edit, counting nothing") {
        ASSERT(!se_run("int a;\n",
                       "[{\"find\":\"int a;\",\"replace\":\"int z;\"},"
                       "{\"find\":\"int q;\",\"replace\":\"int r;\"}]",
                       out, sizeof(out), &len, &r));
        ASSERT(r.status == SOURCE_EDITS_ABSENT);
        ASSERT_EQ(r.index, 1);
        ASSERT_EQ(r.occurrences, 0);
        ASSERT_EQ(r.num_lines, 0);
        ASSERT_EQ(len, 0);
    } TEST_END
    return failures;
}

static int se_ambiguous(void)
{
    int failures = 0;
    char out[128];
    size_t len = 0;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: a find that occurs more than once refuses its edit, counting them and naming their lines") {
        /* The find ends in a newline: the lines after it still count. */
        ASSERT(!se_run("int a;\nint b;\nint c;\nint b;\n",
                       "[{\"find\":\"int b;\\n\",\"replace\":\"\"}]", out,
                       sizeof(out), &len, &r));
        ASSERT(r.status == SOURCE_EDITS_AMBIGUOUS);
        ASSERT_EQ(r.index, 0);
        ASSERT_EQ(r.occurrences, 2);
        ASSERT_EQ(r.num_lines, 2);
        ASSERT_EQ(r.lines[0], 2);
        ASSERT_EQ(r.lines[1], 4);
    } TEST_END
    return failures;
}

static int se_lines_capped(void)
{
    int failures = 0;
    char out[128];
    size_t len = 0;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: six occurrences count six and name the first four lines") {
        ASSERT(!se_run("x\nx\nx\nx\nx\nx\n",
                       "[{\"find\":\"x\",\"replace\":\"y\"}]", out, sizeof(out),
                       &len, &r));
        ASSERT(r.status == SOURCE_EDITS_AMBIGUOUS);
        ASSERT_EQ(r.occurrences, 6);
        ASSERT_EQ(r.num_lines, 4);
        ASSERT_EQ(r.lines[0], 1);
        ASSERT_EQ(r.lines[3], 4);
        ASSERT(r.more_lines);
    } TEST_END
    return failures;
}

static int se_lines_one_line(void)
{
    int failures = 0;
    char out[128];
    size_t len = 0;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: three occurrences on one line name it once, and no more") {
        ASSERT(!se_run("x x x\n",
                       "[{\"find\":\"x\",\"replace\":\"y\"}]", out, sizeof(out),
                       &len, &r));
        ASSERT(r.status == SOURCE_EDITS_AMBIGUOUS);
        ASSERT_EQ(r.occurrences, 3);
        ASSERT_EQ(r.num_lines, 1);
        ASSERT_EQ(r.lines[0], 1);
        ASSERT(!r.more_lines);
    } TEST_END
    return failures;
}

static int se_lines_past_cap(void)
{
    int failures = 0;
    char out[128];
    size_t len = 0;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: a line past the fourth is more, once however many fall on it") {
        ASSERT(!se_run("x\nx\nx\nx\nx x\n",
                       "[{\"find\":\"x\",\"replace\":\"y\"}]", out, sizeof(out),
                       &len, &r));
        ASSERT(r.status == SOURCE_EDITS_AMBIGUOUS);
        ASSERT_EQ(r.occurrences, 6);
        ASSERT_EQ(r.num_lines, 4);
        ASSERT(r.more_lines);
    } TEST_END
    return failures;
}

static int se_too_large(void)
{
    int failures = 0;
    char out[16];
    size_t len = 0;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: a replace may fill the capacity exactly but not pass it; a shrinking one always fits") {
        /* 16 bytes of capacity: "abc" with b replaced by 13 bytes is 15. */
        ASSERT(se_run("abc", "[{\"find\":\"b\",\"replace\":\"abcdefghijklm\"}]",
                      out, sizeof(out), &len, &r));
        ASSERT_EQ(len, 15);
        ASSERT_EQ(strlen(out), 15);
        ASSERT(!se_run("abc", "[{\"find\":\"b\",\"replace\":\"abcdefghijklmn\"}]",
                       out, sizeof(out), &len, &r));
        ASSERT(r.status == SOURCE_EDITS_TOO_LARGE);
        ASSERT_EQ(r.index, 0);
        ASSERT_EQ(r.occurrences, 0);
        ASSERT_EQ(len, 0);
        /* A text already at the capacity shrinks fine. */
        ASSERT(se_run("abcdefghijklmno",
                      "[{\"find\":\"abcdefghijklmno\",\"replace\":\"a\"}]", out,
                      sizeof(out), &len, &r));
        ASSERT(strcmp(out, "a") == 0);
        /* A base past the capacity is refused before any edit is read. */
        ASSERT(!se_run("0123456789abcdefg",
                       "[{\"find\":\"a\",\"replace\":\"b\"}]", out, sizeof(out),
                       &len, &r));
        ASSERT(r.status == SOURCE_EDITS_TOO_LARGE);
        ASSERT_EQ(r.index, SIZE_MAX);
    } TEST_END
    return failures;
}

static int se_in_place(void)
{
    int failures = 0;
    char text[64];
    size_t len = 0;
    struct source_edits_refusal r;
    struct json_value doc;
    static const char edits[] = "[{\"find\":\"bb\",\"replace\":\"BBBB\"}]";
    TEST_CASE("source_edits: the output may be the base: the text is composed in place") {
        json_init(&doc);
        ASSERT(json_read(&doc, edits, strlen(edits)));
        snprintf(text, sizeof(text), "a bb c");
        ASSERT(source_edits_compose(text, strlen(text), text, sizeof(text),
                                    &len, &doc, &r));
        ASSERT(strcmp(text, "a BBBB c") == 0);
        ASSERT_EQ(len, 8);
        json_free(&doc);
    } TEST_END
    return failures;
}

static int se_anchor(void)
{
    int failures = 0;
    char out[128];
    size_t len = 0;
    struct source_edits_refusal r;
    static const char base[] = "int a;\nint b;\nint b;\n";
    TEST_CASE("source_edits: an edit anchored to a line finds its find there, once, wherever else it occurs") {
        ASSERT(se_run(base,
                      "[{\"line\":2,\"find\":\"int b;\",\"replace\":\"int c;\"}]",
                      out, sizeof(out), &len, &r));
        ASSERT(strcmp(out, "int a;\nint c;\nint b;\n") == 0);
        ASSERT(r.status == SOURCE_EDITS_OK);
        ASSERT_EQ(r.anchor, 2);
        /* The same find, bare, is ambiguous: the anchor is what made it
         * one edit. */
        ASSERT(!se_run(base, "[{\"find\":\"int b;\",\"replace\":\"int c;\"}]",
                       out, sizeof(out), &len, &r));
        ASSERT(r.status == SOURCE_EDITS_AMBIGUOUS);
        ASSERT_EQ(r.anchor, 0);
        ASSERT_EQ(r.occurrences, 2);
    } TEST_END
    return failures;
}

static int se_drift(void)
{
    int failures = 0;
    char out[128];
    size_t len = 0;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: an anchored find that moved is a drift naming the line it is on now; one that is nowhere is absent") {
        ASSERT(!se_run("int a;\nint b;\nint c;\n",
                       "[{\"line\":2,\"find\":\"int c;\",\"replace\":\"int z;\"}]",
                       out, sizeof(out), &len, &r));
        ASSERT(r.status == SOURCE_EDITS_DRIFT);
        ASSERT_EQ(r.index, 0);
        ASSERT_EQ(r.anchor, 2);
        ASSERT_EQ(r.occurrences, 1);
        ASSERT_EQ(r.num_lines, 1);
        ASSERT_EQ(r.lines[0], 3);
        ASSERT_EQ(len, 0);
        /* Found in two places instead: both are named, the count is honest. */
        ASSERT(!se_run("int a;\nint q;\nint r;\nint q;\n",
                       "[{\"line\":1,\"find\":\"int q;\",\"replace\":\"x\"}]",
                       out, sizeof(out), &len, &r));
        ASSERT(r.status == SOURCE_EDITS_DRIFT);
        ASSERT_EQ(r.occurrences, 2);
        ASSERT_EQ(r.num_lines, 2);
        ASSERT_EQ(r.lines[0], 2);
        ASSERT_EQ(r.lines[1], 4);
        /* Nowhere at all: absent, the anchor kept in the facts. */
        ASSERT(!se_run("int a;\n",
                       "[{\"line\":1,\"find\":\"int z;\",\"replace\":\"x\"}]",
                       out, sizeof(out), &len, &r));
        ASSERT(r.status == SOURCE_EDITS_ABSENT);
        ASSERT_EQ(r.anchor, 1);
        ASSERT_EQ(r.occurrences, 0);
        /* A line the text does not have is no line to find on. */
        ASSERT(!se_run("int a;\nint b;\n",
                       "[{\"line\":9,\"find\":\"int b;\",\"replace\":\"x\"}]",
                       out, sizeof(out), &len, &r));
        ASSERT(r.status == SOURCE_EDITS_DRIFT);
        ASSERT_EQ(r.lines[0], 2);
    } TEST_END
    return failures;
}

static int se_anchor_ambiguous(void)
{
    int failures = 0;
    char out[64];
    size_t len = 0;
    struct source_edits_refusal r;
    TEST_CASE("source_edits: a find that occurs twice on its anchored line is ambiguous, the line named once") {
        ASSERT(!se_run("f(1); f(2);\n",
                       "[{\"line\":1,\"find\":\"f(\",\"replace\":\"g(\"}]",
                       out, sizeof(out), &len, &r));
        ASSERT(r.status == SOURCE_EDITS_AMBIGUOUS);
        ASSERT_EQ(r.anchor, 1);
        ASSERT_EQ(r.occurrences, 2);
        ASSERT_EQ(r.num_lines, 1);
        ASSERT_EQ(r.lines[0], 1);
        ASSERT(!r.more_lines);
    } TEST_END
    return failures;
}

static int se_anchor_shift(void)
{
    int failures = 0;
    char out[128];
    size_t len = 0;
    struct source_edits_refusal r;
    /* The first edit adds a line, so the second's anchor, read in the text
         * as it stands then, is one short. */
    static const char grow[] =
        "[{\"line\":1,\"find\":\"int a;\",\"replace\":\"int a;\\nint new;\"},"
        "{\"line\":2,\"find\":\"int b;\",\"replace\":\"int z;\"}]";
    TEST_CASE("source_edits: lines are counted in the text as composed so far: an edit that adds a line shifts the anchors after it, and the drift says by how much") {
        ASSERT(!se_run("int a;\nint b;\nint c;\n", grow, out, sizeof(out),
                       &len, &r));
        ASSERT(r.status == SOURCE_EDITS_DRIFT);
        ASSERT_EQ(r.index, 1);
        ASSERT_EQ(r.anchor, 2);
        ASSERT_EQ(r.occurrences, 1);
        ASSERT_EQ(r.lines[0], 3);
        /* The same two edits, the growing one last, compose. */
        ASSERT(se_run("int a;\nint b;\nint c;\n",
                      "[{\"line\":2,\"find\":\"int b;\",\"replace\":\"int z;\"},"
                      "{\"line\":1,\"find\":\"int a;\",\"replace\":\"int a;\\nint new;\"}]",
                      out, sizeof(out), &len, &r));
        ASSERT(strcmp(out, "int a;\nint new;\nint z;\nint c;\n") == 0);
        /* An edit that changes no line count leaves the anchors alone. */
        ASSERT(se_run("int a;\nint b;\n",
                      "[{\"line\":1,\"find\":\"int a;\",\"replace\":\"long a;\"},"
                      "{\"line\":2,\"find\":\"int b;\",\"replace\":\"int z;\"}]",
                      out, sizeof(out), &len, &r));
        ASSERT(strcmp(out, "long a;\nint z;\n") == 0);
    } TEST_END
    return failures;
}


/* A document of `n` edits that each replace "a" with "b". */
static char *se_doc_n(size_t n)
{
    static const char item[] = "{\"find\":\"a\",\"replace\":\"b\"}";
    char *doc = zcl_malloc(n * (sizeof(item) + 1) + 3, "source_edits.test.doc");
    if (!doc)
        return NULL;
    size_t used = (size_t)snprintf(doc, 2, "[");
    for (size_t i = 0; i < n; i++) {
        if (i)
            doc[used++] = ',';
        memcpy(doc + used, item, sizeof(item) - 1);
        used += sizeof(item) - 1;
    }
    doc[used++] = ']';
    doc[used] = '\0';
    return doc;
}

/* A one-edit document whose find is `n` bytes of `f`. */
static void se_doc_find(char *doc, size_t n)
{
    static const char head[] = "[{\"find\":\"";
    static const char tail[] = "\",\"replace\":\"\"}]";
    memcpy(doc, head, sizeof(head) - 1);
    memset(doc + sizeof(head) - 1, 'f', n);
    memcpy(doc + sizeof(head) - 1 + n, tail, sizeof(tail));
}

/* A one-edit document whose replace is `n` bytes of `r`. */
static void se_doc_replace(char *doc, size_t n)
{
    static const char head[] = "[{\"find\":\"a\",\"replace\":\"";
    static const char tail[] = "\"}]";
    memcpy(doc, head, sizeof(head) - 1);
    memset(doc + sizeof(head) - 1, 'r', n);
    memcpy(doc + sizeof(head) - 1 + n, tail, sizeof(tail));
}

static bool se_shape(const char *doc, struct source_edits_refusal *r)
{
    struct json_value v;
    json_init(&v);
    bool ok = json_read(&v, doc, strlen(doc)) && source_edits_shape_ok(&v, r);
    json_free(&v);
    return ok;
}

static int se_anchor_shape(void)
{
    int failures = 0;
    struct source_edits_refusal r;
    static const struct { const char *doc; size_t index; } bad[] = {
        { "[{\"find\":\"a\",\"replace\":\"b\",\"line\":0}]", 0 },
        { "[{\"find\":\"a\",\"replace\":\"b\",\"line\":-1}]", 0 },
        { "[{\"find\":\"a\",\"replace\":\"b\",\"line\":\"2\"}]", 0 },
        { "[{\"find\":\"a\",\"replace\":\"b\",\"line\":2.5}]", 0 },
        { "[{\"find\":\"a\",\"replace\":\"b\",\"line\":2,\"where\":1}]", 0 },
        /* The lead's rule: a document without replace deletes nothing. */
        { "[{\"line\":2,\"find\":\"a\"}]", 0 },
        { "[{\"line\":1,\"find\":\"a\",\"replace\":\"b\"},{\"find\":\"c\"}]", 1 },
    };
    TEST_CASE("source_edits: line is an integer of at least 1, replace stays required, and no fourth key rides") {
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ASSERT(!se_shape(bad[i].doc, &r));
            ASSERT(r.status == SOURCE_EDITS_SHAPE);
            ASSERT_EQ(r.index, bad[i].index);
        }
        ASSERT(se_shape("[{\"find\":\"a\",\"replace\":\"\",\"line\":1}]", &r));
        ASSERT(se_shape("[{\"find\":\"a\",\"replace\":\"b\",\"line\":9223372036854775807}]",
                        &r));
    } TEST_END
    return failures;
}

static int se_shape_ok_cases(void)
{
    int failures = 0;
    struct source_edits_refusal r;
    static char doc[SOURCE_EDIT_REPLACE_MAX + 80];
    TEST_CASE("source_edits: in bound is one to 32 objects, a find of 1..4096 bytes, a replace of 0..16384") {
        ASSERT(se_shape("[{\"find\":\"a\",\"replace\":\"\"}]", &r));
        ASSERT(r.status == SOURCE_EDITS_OK);
        char *many = se_doc_n(SOURCE_EDITS_MAX_ITEMS);
        ASSERT(many != NULL);
        if (many) {
            ASSERT(se_shape(many, &r));
            free(many);
        }
        se_doc_find(doc, SOURCE_EDIT_FIND_MAX);
        ASSERT(se_shape(doc, &r));
        se_doc_replace(doc, SOURCE_EDIT_REPLACE_MAX);
        ASSERT(se_shape(doc, &r));
    } TEST_END
    return failures;
}

static int se_shape_refused(void)
{
    int failures = 0;
    struct source_edits_refusal r;
    static char doc[SOURCE_EDIT_REPLACE_MAX + 96];
    static const struct { const char *doc; size_t index; } bad[] = {
        { "\"x\"", SIZE_MAX },
        { "{}", SIZE_MAX },
        { "[]", SIZE_MAX },
        { "[1]", 0 },
        { "[{\"find\":\"a\"}]", 0 },
        { "[{\"find\":\"a\",\"replace\":\"\",\"extra\":1}]", 0 },
        { "[{\"find\":\"\",\"replace\":\"x\"}]", 0 },
        { "[{\"find\":1,\"replace\":\"x\"}]", 0 },
        { "[{\"find\":\"a\",\"replace\":2}]", 0 },
        { "[{\"find\":\"a\",\"replace\":\"b\"},{\"find\":\"\",\"replace\":\"c\"}]", 1 },
    };
    TEST_CASE("source_edits: anything else is a shape refusal naming the edit, or the document") {
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ASSERT(!se_shape(bad[i].doc, &r));
            ASSERT(r.status == SOURCE_EDITS_SHAPE);
            ASSERT_EQ(r.index, bad[i].index);
        }
        char *many = se_doc_n(SOURCE_EDITS_MAX_ITEMS + 1);
        ASSERT(many != NULL);
        if (many) {
            ASSERT(!se_shape(many, &r));
            ASSERT(r.status == SOURCE_EDITS_SHAPE);
            ASSERT_EQ(r.index, SIZE_MAX);
            free(many);
        }
        se_doc_find(doc, SOURCE_EDIT_FIND_MAX + 1);
        ASSERT(!se_shape(doc, &r));
        ASSERT_EQ(r.index, 0);
        se_doc_replace(doc, SOURCE_EDIT_REPLACE_MAX + 1);
        ASSERT(!se_shape(doc, &r));
        ASSERT_EQ(r.index, 0);
        /* The registry's member budget for the key charges these bounds six
         * escape bytes each plus 64 bytes of keys, a line number of any
         * length and punctuation per object
         * (command_registry_input_budget.c; test_dev_platform.c's registry
         * gate holds that budget to these numbers). Here: the overhead
         * covers a largest object in full — its separator, both empty
         * strings, and a 19-digit line — with room to spare. */
        {
            char item[80];
            int n = snprintf(item, sizeof(item),
                             ",{\"find\":\"\",\"replace\":\"\",\"line\":%lld}",
                             (long long)INT64_MAX);
            ASSERT(n > 0 && (size_t)n < 64u);
        }
    } TEST_END
    return failures;
}

int test_source_edits(void)
{
    return se_replace() + se_in_order() + se_delete() + se_absent() +
           se_ambiguous() + se_lines_capped() + se_lines_one_line() +
           se_lines_past_cap() + se_too_large() + se_in_place() +
           se_anchor() + se_drift() + se_anchor_ambiguous() + se_anchor_shift() +
           se_anchor_shape() + se_shape_ok_cases() + se_shape_refused();
}
