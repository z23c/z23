/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
/* Purpose: lab.check reduces lab.test's (or lab.run's) unchanged receipt to
 * one typed verdict and one fix; nothing is compiled or run twice. */
#include "test/test_core.h"
#include "test/test_package_fixture.h"
#include "command/lab_priv.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "kernel/command_registry.h"
#include "mcp/mcp_policy.h"
#include "util/file_tree_ops.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char check_directory[512], check_state[600], check_raw[131072];

/* Through the registry under `budget` bytes: 0 selects the leaf's own. */
static bool check_call_budget(const char *command, const struct json_value *input,
                              struct json_value *envelope, size_t budget)
{
    const struct zcl_command_registry *registry = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(registry, command, NULL);
    if (!spec)
        return false;
    struct zcl_command_context context = {
        .registry = registry, .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    enum zcl_command_exit code;
    size_t length = zcl_command_registry_execute_json(registry, spec, &context, input,
        false, spec->path, "normal", budget, 0, NULL, check_raw, sizeof(check_raw), &code);
    if (!length || length >= sizeof(check_raw))
        return false;
    check_raw[length] = '\0';
    return json_read(envelope, check_raw, length);
}

static bool check_call(const char *command, const struct json_value *input,
                       struct json_value *envelope)
{
    return check_call_budget(command, input, envelope, 0);
}

static const char *check_str(const struct json_value *o, const char *key)
{
    const struct json_value *v = o ? json_get(o, key) : NULL;
    return v && v->type == JSON_STR ? json_get_str(v) : "";
}

static int64_t check_int(const struct json_value *o, const char *key)
{
    const struct json_value *v = o ? json_get(o, key) : NULL;
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

static bool check_flag(const struct json_value *o, const char *key)
{
    const struct json_value *v = o ? json_get(o, key) : NULL;
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static bool check_ok(const struct json_value *envelope)
{
    return check_flag(envelope, "ok");
}

static bool check_refused(const struct json_value *envelope, const char *code)
{
    return !check_ok(envelope) &&
           strcmp(check_str(json_get(envelope, "error"), "code"), code) == 0;
}

/* Byte-for-byte JSON equality of two small values. */
static bool check_json_equal(const struct json_value *a, const struct json_value *b)
{
    char left[16384], right[16384];
    if (!a || !b)
        return false;
    size_t n = json_write(a, NULL, 0), m = json_write(b, NULL, 0);
    if (!n || !m || n >= sizeof(left) || m >= sizeof(right))
        return false;
    json_write(a, left, sizeof(left));
    json_write(b, right, sizeof(right));
    return n == m && strcmp(left, right) == 0;
}

static bool check_read(const char *fixture, char *buf, size_t cap)
{
    char path[600];
    snprintf(path, sizeof(path), "tests/fixtures/lab/%s", fixture);
    FILE *file = fopen(path, "rb");
    size_t n = file ? fread(buf, 1, cap - 1, file) : 0;
    int closed = file ? fclose(file) : -1;
    buf[n] = '\0';
    return file && closed == 0 && n > 0;
}

/* The program as `file` (a path) or as inline `source` text, with the
 * members of `extra` (a JSON object, NULL for none) merged in. The build is
 * plain unless `extra` brings its own `sanitize`. */
static bool check_input(struct json_value *input, const char *file,
                        const char *source, const char *extra)
{
    json_free(input);
    json_init(input);
    json_set_object(input);
    bool ok = true;
    if (file)
        ok = json_push_kv_str(input, "file", file);
    else if (source)
        ok = json_push_kv_str(input, "source", source);
    if (!extra || !strstr(extra, "\"sanitize\""))
        ok = ok && json_push_kv_bool(input, "sanitize", false);
    if (!ok || !extra)
        return ok;
    struct json_value more;
    json_init(&more);
    ok = json_read(&more, extra, strlen(extra)) && more.type == JSON_OBJ;
    for (size_t i = 0; ok && i < more.num_children; i++)
        ok = json_push_kv(input, more.keys[i], &more.children[i]);
    json_free(&more);
    return ok;
}

/* What one lab.check reply must say. */
struct check_want {
    const char *status, *kind;
    const char *fix;          /* brief.fix: exact, or a prefix with fix_prefix */
    const char *evidence;     /* substring of brief.evidence; NULL to skip */
    const char *line_text;    /* brief.at.line_text; NULL: no located line */
    const char *case_name;    /* first.case; NULL: no failing case */
    int line, index, passed, total;
    int findings;             /* exact sanitizer_findings, or -1 for one or more */
    bool fix_prefix;
};

/* Each part of a reply names the first member that did not match, so one
 * assertion per reply still says what missed. */
static const char *check_envelope(const struct json_value *envelope,
                                  const struct json_value *data)
{
    const struct json_value *root = json_get(data, "root");
    if (!check_ok(envelope))
        return "ok";
    if (!root || root->type != JSON_STR || strlen(json_get_str(root)) != LAB_ROOT_HEX)
        return "root";
    return NULL;
}

/* brief.next[0], when it is the one entry the contract promises. */
static const struct json_value *check_next_entry(const struct json_value *brief)
{
    const struct json_value *next = json_get(brief, "next");
    if (!next || next->type != JSON_ARR || next->num_children != 1)
        return NULL;
    return json_at(next, 0);
}

static const char *check_shape(const struct json_value *data)
{
    const struct json_value *verdict = json_get(data, "verdict");
    const struct json_value *brief = json_get(data, "brief");
    if (!verdict || !json_get(verdict, "first") || !brief || !json_get(brief, "at") ||
        !json_get(data, "body") || !json_get(check_next_entry(brief), "input"))
        return "shape";
    return NULL;
}

static const char *check_verdict_fields(const struct json_value *data,
                                        const struct check_want *w)
{
    const struct json_value *verdict = json_get(data, "verdict");
    if (strcmp(check_str(data, "kind"), w->kind) != 0)
        return "kind";
    if (strcmp(check_str(verdict, "status"), w->status) != 0)
        return "verdict.status";
    if (check_int(verdict, "cases_passed") != w->passed)
        return "verdict.cases_passed";
    if (check_int(verdict, "cases_total") != w->total)
        return "verdict.cases_total";
    if (w->findings >= 0 ? check_int(verdict, "sanitizer_findings") != w->findings
                         : check_int(verdict, "sanitizer_findings") < 1)
        return "verdict.sanitizer_findings";
    return NULL;
}

static const char *check_first_case(const struct json_value *first,
                                    const struct json_value *at,
                                    const struct check_want *w)
{
    if (strcmp(check_str(first, "case"), w->case_name) != 0)
        return "first.case";
    if (check_int(first, "index") != w->index || json_get(first, "line"))
        return "first.index";
    if (strcmp(check_str(at, "case"), w->case_name) != 0 ||
        check_int(at, "index") != w->index)
        return "at.case";
    const struct json_value *in = json_get(at, "input");
    if (!in || in->type != JSON_OBJ)
        return "at.input";
    return NULL;
}

/* at.input.args echoes the case's args, in order, as an array of strings. */
static bool check_args_echo(const struct json_value *envelope,
                            const char *const *want, size_t n)
{
    const struct json_value *at = json_get(json_get(json_get(envelope, "data"), "brief"), "at");
    const struct json_value *args = json_get(json_get(at, "input"), "args");
    if (!args || args->type != JSON_ARR || args->num_children != n)
        return false;
    for (size_t i = 0; i < n; i++) {
        if (json_at(args, i)->type != JSON_STR ||
            strcmp(json_get_str(json_at(args, i)), want[i]) != 0)
            return false;
    }
    return true;
}

static const char *check_first_line(const struct json_value *first,
                                    const struct json_value *at,
                                    const struct check_want *w)
{
    if (check_int(first, "line") != w->line || check_int(first, "col") < 1)
        return "first.line";
    if (strcmp(check_str(at, "line_text"), w->line_text) != 0 ||
        check_int(at, "line") != w->line ||
        check_int(at, "col") != check_int(first, "col"))
        return "at.line_text";
    return NULL;
}

/* first: the failing case, or the located line, or empty; at agrees. */
static const char *check_first_at(const struct json_value *verdict,
                                  const struct json_value *at,
                                  const struct check_want *w)
{
    const struct json_value *first = json_get(verdict, "first");
    if (w->case_name)
        return check_first_case(first, at, w);
    if (w->line > 0)
        return check_first_line(first, at, w);
    if (first->num_children != 0 || at->num_children != 0)
        return "first/at";
    return NULL;
}

static const char *check_brief_text(const struct json_value *brief,
                                    const struct json_value *entry,
                                    const struct check_want *w)
{
    const char *fix = check_str(brief, "fix");
    if (w->fix_prefix ? strncmp(fix, w->fix, strlen(w->fix)) != 0
                      : strcmp(fix, w->fix) != 0)
        return "brief.fix";
    if (w->evidence && !strstr(check_str(brief, "evidence"), w->evidence))
        return "brief.evidence";
    if (strcmp(check_str(entry, "command"), "lab.check") != 0)
        return "brief.next";
    return NULL;
}

/* brief.next[0].input: the request's own keys, `source` as its placeholder. */
static const char *check_echo(const struct json_value *echo,
                              const struct json_value *input)
{
    if (echo->num_children != input->num_children)
        return "brief.next";
    for (size_t i = 0; i < input->num_children; i++) {
        const struct json_value *mine = json_get(echo, input->keys[i]);
        if (!mine)
            return "next.input key";
        if (strcmp(input->keys[i], "source") == 0) {
            if (mine->type != JSON_STR || strcmp(json_get_str(mine), "<fixed source>") != 0)
                return "next.input.source";
        } else if (!check_json_equal(mine, &input->children[i])) {
            return "next.input value";
        }
    }
    return NULL;
}

static const char *check_parts(const struct json_value *data,
                               const struct json_value *input,
                               const struct check_want *w)
{
    const struct json_value *verdict = json_get(data, "verdict");
    const struct json_value *brief = json_get(data, "brief");
    const struct json_value *entry = check_next_entry(brief);
    const char *bad = check_verdict_fields(data, w);
    if (!bad)
        bad = check_first_at(verdict, json_get(brief, "at"), w);
    if (!bad)
        bad = check_brief_text(brief, entry, w);
    if (!bad)
        bad = check_echo(json_get(entry, "input"), input);
    if (!bad && strcmp(check_str(json_get(data, "body"), "root"),
                       json_get_str(json_get(data, "root"))) != 0)
        bad = "body.root";
    return bad;
}

/* The reply's verdict and brief, or the refusal in place of them. */
static void check_mismatch(const char *bad, const struct json_value *envelope)
{
    const struct json_value *data = json_get(envelope, "data");
    const struct json_value *error = json_get(envelope, "error");
    if (!data || data->type != JSON_OBJ) {
        printf("  lab.check: %s mismatch: refused %s: %s\n", bad,
               check_str(error, "code"), check_str(error, "message"));
        return;
    }
    char shown[2048];
    size_t n = json_write(json_get(data, "verdict"), shown, sizeof(shown));
    printf("  lab.check: %s mismatch: verdict=%.*s", bad, n < sizeof(shown) ? (int)n : 0, shown);
    n = json_write(json_get(data, "brief"), shown, sizeof(shown));
    printf(" brief=%.*s\n", n < sizeof(shown) ? (int)n : 0, shown);
}

static bool check_expect(const struct json_value *envelope, const struct json_value *input,
                         const struct check_want *w, const char **root_out)
{
    const struct json_value *data = json_get(envelope, "data");
    const char *bad = check_envelope(envelope, data);
    if (!bad)
        bad = check_shape(data);
    if (!bad)
        bad = check_parts(data, input, w);
    if (root_out)
        *root_out = bad ? NULL : json_get_str(json_get(data, "root"));
    if (bad)
        check_mismatch(bad, envelope);
    return bad == NULL;
}

/* The reply's verdict and brief as one line, for the measured record. */
static void check_show(const char *label, const struct json_value *envelope)
{
    const struct json_value *data = json_get(envelope, "data");
    char line[4096];
    size_t n = json_write(json_get(data, "verdict"), line, sizeof(line));
    if (n >= sizeof(line))
        n = sizeof(line) - 1;
    printf("[lab.check %s] %.*s", label, (int)n, line);
    n = json_write(json_get(data, "brief"), line, sizeof(line));
    if (n >= sizeof(line))
        n = sizeof(line) - 1;
    printf(" %.*s\n", (int)n, line);
}

/* 0: the lab confines here, run the scenarios; 1: unobserved, the refusal
 * matched; -1: unobserved and the refusal did not match. */
static int check_unconfined(void)
{
    if (lab_confinement_available())
        return 0;
    struct json_value input, envelope;
    json_init(&input);
    json_init(&envelope);
    bool called = check_input(&input, "tests/fixtures/lab/hello.c", NULL, NULL) &&
                  check_call("lab.check", &input, &envelope);
    const char *want =
#if defined(__linux__)
        "LAB_UNCONFINED";
#else
        "LAB_UNSUPPORTED";
#endif
    bool refused = called && check_refused(&envelope, want);
    json_free(&envelope);
    json_free(&input);
    if (!refused)
        printf("FAIL at %s:%d (lab.check on a host without confinement is not %s)\n",
               __FILE__, __LINE__, want);
    else
        printf("UNOBSERVED (lab_check: the confined run needs a Linux host)\n");
    return refused ? 1 : -1;
}

#define CHECK_HOST()                           \
    int host = check_unconfined();             \
    if (host < 0) {                            \
        failures++;                            \
        goto _test_next;                       \
    }

static int check_run_form(void)
{
    int failures = 0;
    TEST("lab check without cases is one run: pass, nonzero exit, timeout and crash each get their verdict") {
        static const struct {
            const char *fixture, *extra, *status, *fix;
            int passed;
        } scenes[] = {
            { "hello.c", "{\"stdin\":\"hi\\n\",\"args\":[\"one\"]}", "pass",
              "Nothing to fix: the program exited 0 with no sanitizer finding.", 1 },
            { "exit3.c", NULL, "case_failed", "Fix the program: it exited with code 3.", 0 },
            { "spin.c", "{\"timeout_ms\":300}", "timeout",
              "Fix the program: it timed out; make it finish sooner or raise timeout_ms.", 0 },
            { "crash.c", NULL, "crash",
              "Fix the program: it was killed by signal 11 (SIGSEGV).", 0 },
        };
        CHECK_HOST();
        if (!host) {
            for (size_t i = 0; i < sizeof(scenes) / sizeof(scenes[0]); i++) {
                struct json_value input, envelope;
                json_init(&input);
                json_init(&envelope);
                char path[600];
                snprintf(path, sizeof(path), "tests/fixtures/lab/%s", scenes[i].fixture);
                ASSERT(check_input(&input, path, NULL, scenes[i].extra));
                size_t compiles = lab_compile_count(), runs = lab_run_count();
                ASSERT(check_call("lab.check", &input, &envelope));
                struct check_want want = {
                    .status = scenes[i].status, .kind = "run", .fix = scenes[i].fix,
                    .passed = scenes[i].passed, .total = 1, .findings = 0,
                };
                if (strcmp(scenes[i].status, "pass") != 0)
                    want.case_name = "run";
                ASSERT(check_expect(&envelope, &input, &want, NULL));
                ASSERT_EQ(lab_compile_count() - compiles, 1);
                ASSERT_EQ(lab_run_count() - runs, 1);
                const struct json_value *run =
                    json_get(json_get(json_get(&envelope, "data"), "body"), "run");
                ASSERT(run && check_flag(run, "ran"));
                json_free(&envelope);
                json_free(&input);
            }
        }
        PASS();
    } _test_next:;
    return failures;
}

static const char check_bad_source[] =
    "#include <stdio.h>\n"
    "int main(void)\n"
    "{\n"
    "    int x = undefined_symbol;\n"
    "    return x;\n"
    "}\n";

static int check_compile(void)
{
    int failures = 0;
    TEST("lab check: a compile failure names line and column and quotes that exact source line") {
        static const struct {
            const char *file, *source, *extra, *kind, *line_text;
        } forms[] = {
            { "tests/fixtures/lab/compile_error.c", NULL, "{\"cases\":[{\"name\":\"any\"}]}",
              "test", "    return undefined_symbol;" },
            { NULL, check_bad_source, NULL, "run", "    int x = undefined_symbol;" },
        };
        CHECK_HOST();
        if (!host) {
            for (size_t i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
                struct json_value input, envelope;
                json_init(&input);
                json_init(&envelope);
                ASSERT(check_input(&input, forms[i].file, forms[i].source, forms[i].extra));
                size_t runs = lab_run_count();
                ASSERT(check_call("lab.check", &input, &envelope));
                struct check_want want = {
                    .status = "compile_failed", .kind = forms[i].kind,
                    .fix = "Fix line 4, column ", .fix_prefix = true,
                    .evidence = "undefined_symbol", .line_text = forms[i].line_text, .line = 4,
                    /* lab.test counts every case as failed when nothing
                     * built; the one run of lab.run did not happen. */
                    .total = i == 0 ? 1 : 0,
                };
                ASSERT(check_expect(&envelope, &input, &want, NULL));
                ASSERT(!check_flag(json_get(json_get(json_get(&envelope, "data"), "body"),
                                            "compile"), "ok"));
                ASSERT_EQ(lab_run_count(), runs);
                if (i == 1)
                    check_show("compile_failed", &envelope);
                json_free(&envelope);
                json_free(&input);
            }
        }
        PASS();
    } _test_next:;
    return failures;
}

static int check_cases(void)
{
    int failures = 0;
    TEST("lab check: cases pass, fail by name and input, time out or crash, and a sanitizer finding outranks a zero exit") {
        CHECK_HOST();
        if (!host) {
            struct json_value input, envelope;
            json_init(&input);
            json_init(&envelope);
            const char *adder = "tests/fixtures/lab/adder.c";
            /* every case passes */
            ASSERT(check_input(&input, adder, NULL,
                               "{\"cases\":[{\"name\":\"adds\",\"stdin\":\"2 3\\n\","
                               "\"expect_stdout\":\"5\\n\"},{\"name\":\"adds negative\","
                               "\"stdin\":\"-4 1\\n\",\"expect_stdout\":\"-3\\n\"}]}"));
            size_t compiles = lab_compile_count(), runs = lab_run_count();
            size_t parses = lab_cases_test_parse_count();
            ASSERT(check_call("lab.check", &input, &envelope));
            struct check_want pass = {
                .status = "pass", .kind = "test",
                .fix = "Nothing to fix: all 2 cases pass with no sanitizer finding.",
                .passed = 2, .total = 2,
            };
            ASSERT(check_expect(&envelope, &input, &pass, NULL));
            ASSERT_EQ(lab_cases_test_parse_count(), parses);
            ASSERT_EQ(lab_compile_count() - compiles, 1);
            ASSERT_EQ(lab_run_count() - runs, 2);
            json_free(&envelope);
            /* the cases file: its third case is the first to fail, and the
             * reply names that case with the input that produced the diff */
            ASSERT(check_input(&input, adder, NULL,
                               "{\"cases\":\"tests/fixtures/lab/adder_cases.json\"}"));
            compiles = lab_compile_count();
            runs = lab_run_count();
            parses = lab_cases_test_parse_count();
            ASSERT(check_call("lab.check", &input, &envelope));
            struct check_want failed = {
                .status = "case_failed", .kind = "test",
                .fix = "Fix case \"wrong expectation\" (index 2): ", .fix_prefix = true,
                .evidence = "expected", .case_name = "wrong expectation", .index = 2,
                .passed = 3, .total = 4,
            };
            ASSERT(check_expect(&envelope, &input, &failed, NULL));
            ASSERT_EQ(lab_cases_test_parse_count() - parses, 1);
            ASSERT_EQ(lab_compile_count() - compiles, 1);
            ASSERT_EQ(lab_run_count() - runs, 4);
            const struct json_value *at =
                json_get(json_get(json_get(&envelope, "data"), "brief"), "at");
            const struct json_value *in = json_get(at, "input");
            ASSERT(in && strcmp(check_str(in, "stdin"), "2 3\n") == 0);
            ASSERT(json_get(in, "args") && json_get(in, "args")->type == JSON_ARR &&
                   json_get(in, "args")->num_children == 0);
            check_show("case_failed", &envelope);
            /* A cache hit still reads the cases for the root, exactly once.
             * The brief must quote the same failing input as the fresh run. */
            struct json_value again;
            json_init(&again);
            parses = lab_cases_test_parse_count();
            ASSERT(check_call("lab.check", &input, &again));
            ASSERT(check_expect(&again, &input, &failed, NULL));
            ASSERT_EQ(lab_cases_test_parse_count() - parses, 1);
            ASSERT_EQ(lab_compile_count() - compiles, 1);
            ASSERT_EQ(lab_run_count() - runs, 4);
            const struct json_value *fresh = json_get(&envelope, "data");
            const struct json_value *cached = json_get(&again, "data");
            ASSERT(check_flag(json_get(json_get(cached, "body"), "cache"), "hit"));
            ASSERT_STR_EQ(check_str(fresh, "root"), check_str(cached, "root"));
            ASSERT(check_json_equal(json_get(fresh, "verdict"), json_get(cached, "verdict")));
            ASSERT(check_json_equal(json_get(fresh, "brief"), json_get(cached, "brief")));
            json_free(&again);
            json_free(&envelope);
            /* a timed-out case outranks a diff; so does a crash */
            ASSERT(check_input(&input, "tests/fixtures/lab/spin.c", NULL,
                               "{\"cases\":[{\"name\":\"slow\"}],\"timeout_ms\":300}"));
            ASSERT(check_call("lab.check", &input, &envelope));
            struct check_want timeout = {
                .status = "timeout", .kind = "test", .case_name = "slow", .passed = 0, .total = 1,
                .fix = "Fix case \"slow\" (index 0): it timed out; make it finish sooner "
                       "or raise timeout_ms.",
            };
            ASSERT(check_expect(&envelope, &input, &timeout, NULL));
            json_free(&envelope);
            /* a crash outranks a diff; the crashing case takes args, echoed */
            ASSERT(check_input(&input, "tests/fixtures/lab/crash.c", NULL,
                               "{\"cases\":[{\"name\":\"boom\",\"args\":[\"one\",\"two\"]}]}"));
            parses = lab_cases_test_parse_count();
            ASSERT(check_call("lab.check", &input, &envelope));
            ASSERT_EQ(lab_cases_test_parse_count(), parses);
            struct check_want crash = {
                .status = "crash", .kind = "test", .case_name = "boom", .passed = 0, .total = 1,
                .fix = "Fix case \"boom\" (index 0): it was killed by signal 11 (SIGSEGV).",
            };
            ASSERT(check_expect(&envelope, &input, &crash, NULL));
            static const char *const two[] = { "one", "two" };
            ASSERT(check_args_echo(&envelope, two, 2));
            json_free(&envelope);
            /* one sanitizer finding fails a case whose exit code is 0 */
            ASSERT(check_input(&input, "tests/fixtures/lab/ub.c", NULL,
                               "{\"cases\":[{\"name\":\"ub\"}],\"sanitize\":true}"));
            ASSERT(check_call("lab.check", &input, &envelope));
            const struct json_value *body = json_get(json_get(&envelope, "data"), "body");
            const struct json_value *row = json_at(json_get(body, "cases"), 0);
            ASSERT(row && check_flag(row, "pass") && check_int(row, "exit_code") == 0);
            if (strcmp(check_str(json_get(body, "sanitizer"), "status"), "unavailable") == 0) {
                struct check_want plain = {
                    .status = "pass", .kind = "test", .passed = 1, .total = 1,
                    .fix = "Nothing to fix: the case passes with no sanitizer finding.",
                };
                ASSERT(check_expect(&envelope, &input, &plain, NULL));
            } else {
                struct check_want ub = {
                    .status = "sanitizer_failed", .kind = "test", .fix_prefix = true,
                    .fix = "Fix line 9, column ", .evidence = "runtime error",
                    .line_text = "    x += argc;", .line = 9, .passed = 1, .total = 1,
                    .findings = -1,
                };
                ASSERT(check_expect(&envelope, &input, &ub, NULL));
            }
            json_free(&envelope);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int check_parity(void)
{
    int failures = 0;
    TEST("lab check shares lab.test's root and stored receipt for file and inline source; lab.show answers it; two calls are byte-identical with no second compile or run") {
        CHECK_HOST();
        if (!host) {
            static const char cases[] =
                "{\"cases\":[{\"name\":\"hi\",\"expect_stdout\":\"hello, lab\\n\"}]}";
            char hello[8192];
            ASSERT(check_read("hello.c", hello, sizeof(hello)));
            for (unsigned form = 0; form < 2; form++) {
                struct json_value input, envelope, test, again, show_input, show;
                json_init(&input);
                json_init(&envelope);
                json_init(&test);
                json_init(&again);
                json_init(&show_input);
                json_init(&show);
                ASSERT(check_input(&input, form ? NULL : "tests/fixtures/lab/hello.c",
                                   form ? hello : NULL, cases));
                /* lab.test stores the receipt; lab.check reduces exactly that */
                size_t compiles = lab_compile_count(), runs = lab_run_count();
                ASSERT(check_call("lab.test", &input, &test));
                ASSERT(check_ok(&test));
                ASSERT_EQ(lab_compile_count() - compiles, 1);
                ASSERT_EQ(lab_run_count() - runs, 1);
                compiles = lab_compile_count();
                runs = lab_run_count();
                ASSERT(check_call("lab.test", &input, &test));
                ASSERT(check_flag(json_get(json_get(&test, "data"), "cache"), "hit"));
                const char *root = NULL, *again_root = NULL;
                struct check_want want = {
                    .status = "pass", .kind = "test", .passed = 1, .total = 1,
                    .fix = "Nothing to fix: the case passes with no sanitizer finding.",
                };
                ASSERT(check_call("lab.check", &input, &envelope));
                ASSERT(check_expect(&envelope, &input, &want, &root));
                ASSERT(strcmp(root, check_str(json_get(&test, "data"), "root")) == 0);
                ASSERT(check_json_equal(json_get(json_get(&envelope, "data"), "body"),
                                        json_get(&test, "data")));
                /* determinism: the same receipt yields the same verdict and brief */
                ASSERT(check_call("lab.check", &input, &again));
                ASSERT(check_expect(&again, &input, &want, &again_root));
                ASSERT(strcmp(root, again_root) == 0);
                ASSERT(check_json_equal(json_get(json_get(&envelope, "data"), "verdict"),
                                        json_get(json_get(&again, "data"), "verdict")));
                ASSERT(check_json_equal(json_get(json_get(&envelope, "data"), "brief"),
                                        json_get(json_get(&again, "data"), "brief")));
                ASSERT_EQ(lab_compile_count(), compiles);
                ASSERT_EQ(lab_run_count(), runs);
                /* lab.show answers the root with the stored receipt */
                json_set_object(&show_input);
                ASSERT(json_push_kv_str(&show_input, "root", root));
                ASSERT(check_call("lab.show", &show_input, &show));
                ASSERT(check_ok(&show));
                ASSERT(strcmp(check_str(json_get(&show, "data"), "root"), root) == 0);
                ASSERT(json_get(json_get(json_get(&show, "data"), "receipt"), "cases"));
                json_free(&show);
                json_free(&show_input);
                json_free(&again);
                json_free(&test);
                json_free(&envelope);
                json_free(&input);
            }
        }
        PASS();
    } _test_next:;
    return failures;
}

/* ── deps: the installed-package path lab.test takes ─────────────────── */

static char check_deps_datadir[1024], check_deps_old_datadir[512];

/* The program under deps: it includes the installed public header and links
 * the installed archive; its one case expects the package's count. */
#define CHECK_DEP_SOURCE                                                   \
    "#include <stdio.h>\n"                                                 \
    "#include <labcount/labcount.h>\n"                                     \
    "int main(void){ struct labcount c; labcount_init(&c);\n"              \
    "  labcount_next(&c);\n"                                               \
    "  printf(\"count %zu\\n\", labcount_next(&c)); return 0; }\n"
#define CHECK_DEPS "[\"" TPF_COUNT_NAME "\"]"
#define CHECK_DEP_CASES "[{\"name\":\"count\",\"expect_stdout\":\"count 2\\n\"}]"
/* Nine names is one over the count bound. */
#define CHECK_DEPS_NINE "[\"a\",\"b\",\"c\",\"d\",\"e\",\"f\",\"g\",\"h\",\"i\"]"

/* A throwaway datadir for the package store, as test_lab_deps binds one. */
static bool check_deps_open(void)
{
    if (!test_mkdtemp(check_deps_datadir, sizeof(check_deps_datadir), "lab_check_deps"))
        return false;
    snprintf(check_deps_old_datadir, sizeof(check_deps_old_datadir), "%s",
             zcl_native_command_datadir());
    zcl_native_bridge_bind_rpc(check_deps_datadir, zcl_native_command_rpc_port());
    return true;
}

static void check_deps_close(void)
{
    zcl_native_bridge_bind_rpc(check_deps_old_datadir,
                               zcl_native_command_rpc_port());
    tpf_rm_rf(check_deps_datadir);
}

/* lab.check's body is the leaf's whole reply data, root included. */
static bool check_same_receipt(const struct json_value *envelope, const struct json_value *leaf)
{
    return check_json_equal(json_get(json_get(envelope, "data"), "body"), json_get(leaf, "data"));
}

/* The receipt's deps member holds exactly the one installed root. */
static bool check_deps_named(const struct json_value *envelope, const struct tpf_installed *fx)
{
    const struct json_value *deps = json_get(json_get(json_get(envelope, "data"), "body"), "deps");
    return deps && deps->type == JSON_ARR && deps->num_children == 1 &&
           strcmp(check_str(json_at(deps, 0), "name"), fx->name) == 0 &&
           strcmp(check_str(json_at(deps, 0), "root"), fx->root_hex) == 0;
}

/* (a) admitted and passed through: the leaf (lab.test with cases, lab.run
 * without) builds the receipt on the installed package and lab.check reduces
 * exactly that: the leaf's root, a receipt naming the installed root, and
 * no second compile or run. Each helper names the step that failed. */

/* The leaf's own receipt on the installed package: one compile, one run.
 * NULL, or the step that failed (a refusal is printed with its code). */
static const char *check_deps_leaf(const char *leaf_command, const char *extra,
                                   struct json_value *input, struct json_value *leaf,
                                   size_t *compiles, size_t *runs)
{
    *compiles = lab_compile_count();
    *runs = lab_run_count();
    if (!check_input(input, NULL, CHECK_DEP_SOURCE, extra) ||
        !check_call(leaf_command, input, leaf))
        return "the leaf could not be called";
    if (!check_ok(leaf)) {
        printf("  lab.check: deps: %s refused it: %s: %s\n", leaf_command,
               check_str(json_get(leaf, "error"), "code"),
               check_str(json_get(leaf, "error"), "message"));
        return "the leaf refused it";
    }
    if (lab_compile_count() != *compiles + 1 || lab_run_count() != *runs + 1)
        return "the leaf did not compile and run exactly once";
    *compiles = lab_compile_count();
    *runs = lab_run_count();
    /* The same request again is the stored receipt lab.check reduces; it
     * replaces the fresh reply, whose cache.hit is the one differing byte. */
    struct json_value again;
    json_init(&again);
    bool stored = check_call(leaf_command, input, &again) && check_ok(&again) &&
                  check_flag(json_get(json_get(&again, "data"), "cache"), "hit") &&
                  lab_compile_count() == *compiles && lab_run_count() == *runs;
    if (!stored) {
        json_free(&again);
        return "the leaf's repeat was not the stored receipt";
    }
    json_free(leaf);
    *leaf = again;
    return NULL;
}

/* lab.check on the same request: the leaf's root and receipt, naming the
 * installed root, with no second compile or run. NULL, or the step that
 * failed (the two sizes are printed when the body differs). */
static const char *check_deps_reduce(const struct tpf_installed *fx,
                                     const struct json_value *input,
                                     const struct json_value *leaf,
                                     const struct check_want *want)
{
    struct json_value envelope;
    json_init(&envelope);
    const char *root = NULL, *bad = NULL;
    size_t compiles = lab_compile_count(), runs = lab_run_count();
    if (!check_call("lab.check", input, &envelope))
        bad = "lab.check could not be called";
    else if (!check_expect(&envelope, input, want, &root))
        bad = "the reply is not the expected reduction";
    else if (strcmp(root, check_str(json_get(leaf, "data"), "root")) != 0)
        bad = "the root is not the leaf's";
    else if (!check_same_receipt(&envelope, leaf))
        bad = "body is not the leaf's receipt";
    else if (!check_deps_named(&envelope, fx))
        bad = "the receipt does not name the installed root";
    else if (lab_compile_count() != compiles || lab_run_count() != runs)
        bad = "lab.check compiled or ran again";
    if (bad && strcmp(bad, "body is not the leaf's receipt") == 0)
        printf("  lab.check: deps: body %zu bytes, leaf receipt %zu bytes\n",
               json_write(json_get(json_get(&envelope, "data"), "body"), NULL, 0),
               json_write(json_get(leaf, "data"), NULL, 0));
    if (!bad)
        check_show("deps", &envelope);
    json_free(&envelope);
    return bad;
}

static const char *check_deps_form(const struct tpf_installed *fx, const char *leaf_command,
                                   const char *extra, const struct check_want *want)
{
    static char note[160];
    struct json_value input, leaf;
    json_init(&input);
    json_init(&leaf);
    size_t compiles, runs;
    const char *bad = check_deps_leaf(leaf_command, extra, &input, &leaf, &compiles, &runs);
    if (!bad)
        bad = check_deps_reduce(fx, &input, &leaf, want);
    json_free(&leaf);
    json_free(&input);
    if (!bad)
        return NULL;
    snprintf(note, sizeof(note), "%s form: %s", leaf_command, bad);
    return note;
}

static const char *check_deps_test_form(const struct tpf_installed *fx)
{
    struct check_want want = {
        .status = "pass", .kind = "test", .passed = 1, .total = 1,
        .fix = "Nothing to fix: the case passes with no sanitizer finding.",
    };
    return check_deps_form(fx, "lab.test",
                           "{\"deps\":" CHECK_DEPS ",\"cases\":" CHECK_DEP_CASES "}", &want);
}

static const char *check_deps_run_form(const struct tpf_installed *fx)
{
    struct check_want want = {
        .status = "pass", .kind = "run", .passed = 1, .total = 1,
        .fix = "Nothing to fix: the program exited 0 with no sanitizer finding.",
    };
    return check_deps_form(fx, "lab.run", "{\"deps\":" CHECK_DEPS "}", &want);
}

/* The refusal text up to the registry's key list: that list names the
 * command's own keys, so it is compared as present on both sides or neither,
 * never as text. */
static bool check_same_refusal_text(const char *a, const char *b)
{
    static const char list[] = "; accepted input keys:";
    const char *xa = strstr(a, list), *xb = strstr(b, list);
    size_t na = xa ? (size_t)(xa - a) : strlen(a);
    size_t nb = xb ? (size_t)(xb - b) : strlen(b);
    return (xa != NULL) == (xb != NULL) && na == nb && memcmp(a, b, na) == 0;
}

/* Both leaves refuse `extra` the same way before any compile: the same error
 * code and refusal text; `code` when the refusal is the leaf's own. */
static bool check_same_refusal(const char *extra, const char *code, const char *named)
{
    struct json_value input, test, envelope;
    json_init(&input);
    json_init(&test);
    json_init(&envelope);
    size_t compiles = lab_compile_count();
    bool ok = check_input(&input, NULL, CHECK_DEP_SOURCE, extra) &&
              check_call("lab.test", &input, &test) && check_call("lab.check", &input, &envelope);
    ok = ok && !check_ok(&test) && !check_ok(&envelope);
    ok = ok && strcmp(check_str(json_get(&test, "error"), "code"),
                      check_str(json_get(&envelope, "error"), "code")) == 0;
    ok = ok && check_same_refusal_text(check_str(json_get(&test, "error"), "message"),
                                       check_str(json_get(&envelope, "error"), "message"));
    ok = ok && (!code || check_refused(&envelope, code));
    ok = ok && strstr(check_str(json_get(&envelope, "error"), "message"), named) != NULL;
    ok = ok && json_get(json_get(&envelope, "data"), "root") == NULL &&
         lab_compile_count() == compiles;
    if (!ok)
        printf("  lab.check: deps refusal differs: lab.test %s: %s | lab.check %s: %s\n",
               check_str(json_get(&test, "error"), "code"),
               check_str(json_get(&test, "error"), "message"),
               check_str(json_get(&envelope, "error"), "code"),
               check_str(json_get(&envelope, "error"), "message"));
    json_free(&envelope);
    json_free(&test);
    json_free(&input);
    return ok;
}

/* (b) a missing name is LAB_DEP_MISSING before any compile, exactly as
 * lab.test refuses it. */
static const char *check_deps_missing(void)
{
    if (check_same_refusal("{\"deps\":[\"publisher/nope\"],\"cases\":" CHECK_DEP_CASES "}",
                           "LAB_DEP_MISSING", "publisher/nope"))
        return NULL;
    return "a missing deps name is not LAB_DEP_MISSING as lab.test gives it";
}

/* (c) an over-count or over-long deps array is the registry's refusal,
 * before any handler, exactly as lab.test refuses it. */
static const char *check_deps_registry(void)
{
    char long_name[160], extra[256];
    memcpy(long_name, "publisher/", 10);
    memset(long_name + 10, 'x', 118); /* 128 bytes: one over the bound */
    long_name[128] = '\0';
    snprintf(extra, sizeof(extra), "{\"deps\":[\"%s\"]}", long_name);
    if (!check_same_refusal("{\"deps\":" CHECK_DEPS_NINE "}", NULL, "deps"))
        return "an over-count deps array is not refused as lab.test refuses it";
    if (!check_same_refusal(extra, NULL, "deps"))
        return "an over-long deps name is not refused as lab.test refuses it";
    return NULL;
}

static int check_deps(void)
{
    int failures = 0;
    struct tpf_installed fx;
    TEST("lab check passes deps through to lab.test's computation: an installed package gives the leaf's own root and receipt with cases or without, a missing name is LAB_DEP_MISSING like lab.test, and an over-count or over-long deps array is the registry's refusal like lab.test") {
        CHECK_HOST();
        if (!host) {
            ASSERT(check_deps_open());
            ASSERT(tpf_install_labcount(check_deps_datadir, 1700000000, &fx));
            const char *bad = check_deps_test_form(&fx);
            if (!bad)
                bad = check_deps_run_form(&fx);
            if (!bad)
                bad = check_deps_missing();
            if (!bad)
                bad = check_deps_registry();
            if (bad)
                printf("  lab.check: deps: %s\n", bad);
            check_deps_close();
            ASSERT(bad == NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* lab.check's row is lab.test's row: the same authority, cost and budget. */
static bool check_same_authority(const struct zcl_command_spec *spec,
                                 const struct zcl_command_spec *test)
{
    return spec->budget_bytes == test->budget_bytes &&
           spec->layer == test->layer && spec->effect == test->effect &&
           spec->risk == test->risk && spec->scope == test->scope &&
           spec->authority == test->authority && spec->mode == test->mode &&
           spec->latency == test->latency && spec->cost == test->cost &&
           spec->confirmation == test->confirmation;
}

/* ... and the same surface: capabilities, lanes, traits and transports. */
static bool check_same_surface(const struct zcl_command_spec *spec,
                               const struct zcl_command_spec *test)
{
    return spec->required_capabilities == test->required_capabilities &&
           spec->allowed_lanes == test->allowed_lanes &&
           spec->traits == test->traits &&
           spec->transports == test->transports;
}

/* One typed refusal before any work: ok is false with the named code, or
 * the named text in the raw reply; no root, no compile, no run. Returns
 * NULL, or what missed. */
static const char *check_refusal(const char *extra, const char *code, const char *text)
{
    struct json_value input, envelope;
    json_init(&input);
    json_init(&envelope);
    const char *bad = NULL;
    size_t compiles = lab_compile_count(), runs = lab_run_count();
    if (!check_input(&input, NULL, NULL, extra) || !check_call("lab.check", &input, &envelope))
        bad = "call";
    else if (check_ok(&envelope))
        bad = "ok";
    else if (code && !check_refused(&envelope, code))
        bad = code;
    else if (text && !strstr(check_raw, text))
        bad = text;
    else if (json_get(json_get(&envelope, "data"), "root"))
        bad = "root";
    else if (lab_compile_count() != compiles || lab_run_count() != runs)
        bad = "work";
    json_free(&envelope);
    json_free(&input);
    return bad;
}

/* ── the reply budget ───────────────────────────────────────────────── */

/* One of the check_* parts above, naming the member that missed. */
#define CHECK_PART(call) do {                      \
    const char *bad_ = (call);                     \
    if (bad_) printf("  lab.check: %s mismatch\n", bad_); \
    ASSERT(bad_ == NULL);                          \
} while (0)

/* `cases` for hello.c: `count` cases named c00.., each fed `stdin_bytes`
 * bytes the program never reads; the last one also gets `arg_words` words
 * of 165 bytes and expects a line the program does not print, so the
 * verdict names it with its own input. */
static bool check_many_cases(struct json_value *input, unsigned count,
                        size_t stdin_bytes, unsigned arg_words)
{
    struct json_value cases, one, args, word;
    json_init(&cases);
    json_init(&one);
    json_init(&args);
    json_init(&word);
    json_set_array(&cases);
    if (stdin_bytes >= 2561 || arg_words > LAB_ARGS_MAX) {
        json_free(&cases);
        return false;
    }
    char fill[2561], text[192];
    memset(fill, 'x', 2560);
    fill[stdin_bytes] = '\0';
    bool ok = true;
    for (unsigned i = 0; ok && i < count; i++) {
        char name[16];
        snprintf(name, sizeof(name), "c%02u", i);
        json_init(&one);
        json_set_object(&one);
        ok = json_push_kv_str(&one, "name", name) &&
             json_push_kv_str(&one, "stdin", fill);
        if (ok && i + 1 == count) {
            json_set_array(&args);
            for (unsigned a = 0; ok && a < arg_words; a++) {
                snprintf(text, sizeof(text), "word%02u%0160llu", a, 0ull);
                json_init(&word);
                json_set_str(&word, text);
                ok = json_push_back(&args, &word);
                json_free(&word);
            }
            ok = ok && json_push_kv_str(&one, "expect_stdout", "not printed\n") &&
                 json_push_kv(&one, "args", &args);
        }
        ok = ok && json_push_back(&cases, &one);
        json_free(&one);
    }
    ok = ok && json_push_kv(input, "cases", &cases);
    json_free(&args);
    json_free(&cases);
    return ok;
}

/* next[0].carry_over is exactly `names`, a JSON array of key names. */
static bool check_carry_is(const struct json_value *entry, const char *names)
{
    struct json_value want;
    json_init(&want);
    bool ok = json_read(&want, names, strlen(names)) &&
              check_json_equal(json_get(entry, "carry_over"), &want);
    json_free(&want);
    return ok;
}

/* Two receipts agree: every member byte for byte but the per-call `cache`
 * marker, which lab.test's returned data carries and the stored receipt
 * (lab.show's answer) does not. */
static bool check_receipt_agrees(const struct json_value *a, const struct json_value *b)
{
    if (!a || !b || a->type != JSON_OBJ || b->type != JSON_OBJ)
        return false;
    size_t na = a->num_children - (json_get(a, "cache") ? 1 : 0);
    size_t nb = b->num_children - (json_get(b, "cache") ? 1 : 0);
    if (na != nb)
        return false;
    for (size_t i = 0; i < a->num_children; i++) {
        if (strcmp(a->keys[i], "cache") == 0)
            continue;
        if (!check_json_equal(&a->children[i], json_get(b, a->keys[i])))
            return false;
    }
    return true;
}

/* The registry's reply budget is real for lab.check: the leaf's own 64 KiB,
 * or the caller's smaller one. The handler measures what it composed against
 * the registry's allowance and only when that would not fit composes the
 * next step down, each one named in the reply. */
static int check_budget_carry(void)
{
    int failures = 0;
    TEST("lab check answers a request whose echoed cases would overflow the 64 KiB reply: the verdict and the receipt whole, the cases carried over by name, and next.input plus the cases again gives the same verdict") {
        CHECK_HOST();
        if (!host) {
            struct json_value input, envelope, test, again_input, again;
            json_init(&input);
            json_init(&envelope);
            json_init(&test);
            json_init(&again_input);
            json_init(&again);
            /* 32 cases with 2.5 KiB of stdin each echo to about 83 KiB; the
             * budget is the leaf's own, passed by number */
            const struct zcl_command_spec *leaf
                = zcl_command_registry_find(zcl_command_catalog(), "lab.check", NULL);
            ASSERT(check_input(&input, "tests/fixtures/lab/hello.c", NULL, NULL));
            ASSERT(check_many_cases(&input, 32, 2560, 0));
            printf("[lab.check budget] echoed cases %zu bytes\n",
                   json_write(json_get(&input, "cases"), NULL, 0));
            ASSERT(leaf && leaf->budget_bytes == 65536);
            ASSERT(check_call_budget("lab.check", &input, &envelope,
                                     (size_t)leaf->budget_bytes));
            printf("[lab.check budget] reply %zu bytes\n", strlen(check_raw));
            if (!check_ok(&envelope))
                check_mismatch("reply", &envelope);
            ASSERT(check_ok(&envelope));
            const struct json_value *data = json_get(&envelope, "data");
            const struct json_value *brief = json_get(data, "brief");
            const struct json_value *entry = check_next_entry(brief);
            const struct json_value *echo = entry ? json_get(entry, "input") : NULL;
            ASSERT(entry && echo);
            ASSERT(json_get(echo, "cases") == NULL);
            ASSERT(check_carry_is(entry, "[\"cases\"]"));
            struct check_want big = {
                .status = "case_failed", .kind = "test", .fix_prefix = true,
                .fix = "Fix case \"c31\" (index 31): ", .case_name = "c31",
                .index = 31, .passed = 31, .total = 32, .findings = 0,
            };
            CHECK_PART(check_verdict_fields(data, &big));
            CHECK_PART(check_first_at(json_get(data, "verdict"), json_get(brief, "at"), &big));
            CHECK_PART(check_brief_text(brief, entry, &big));
            /* the verdict is the leaf's own: lab.test's receipt says the same */
            ASSERT(check_call("lab.test", &input, &test));
            ASSERT(check_ok(&test));
            ASSERT(check_receipt_agrees(json_get(data, "body"), json_get(&test, "data")));
            /* the pointer runs: its input with the carried-over cases */
            json_set_object(&again_input);
            for (size_t i = 0; i < echo->num_children; i++)
                ASSERT(json_push_kv(&again_input, echo->keys[i], &echo->children[i]));
            ASSERT(json_push_kv(&again_input, "cases", json_get(&input, "cases")));
            ASSERT(check_call("lab.check", &again_input, &again));
            ASSERT(check_ok(&again));
            ASSERT(strcmp(check_str(json_get(&again, "data"), "root"),
                          check_str(data, "root")) == 0);
            ASSERT(check_json_equal(json_get(json_get(&again, "data"), "verdict"),
                                    json_get(data, "verdict")));
            json_free(&again);
            json_free(&again_input);
            json_free(&test);
            json_free(&envelope);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int check_budget_stored(void)
{
    int failures = 0;
    TEST("lab check under a smaller budget holds the receipt by reference for lab.show: body is ref and stored, the verdict and the carried-over cases unchanged") {
        CHECK_HOST();
        if (!host) {
            struct json_value input, whole, envelope, show_input, show;
            json_init(&input);
            json_init(&whole);
            json_init(&envelope);
            json_init(&show_input);
            json_init(&show);
            const char *root = NULL;
            ASSERT(check_input(&input, "tests/fixtures/lab/hello.c", NULL, NULL));
            ASSERT(check_many_cases(&input, 24, 0, 0));
            struct check_want many = {
                .status = "case_failed", .kind = "test", .fix_prefix = true,
                .fix = "Fix case \"c23\" (index 23): ", .case_name = "c23",
                .index = 23, .passed = 23, .total = 24, .findings = 0,
            };
            ASSERT(check_call("lab.check", &input, &whole));
            ASSERT(check_expect(&whole, &input, &many, &root));
            printf("[lab.check budget] whole reply %zu bytes, body %zu bytes\n",
                   strlen(check_raw),
                   json_write(json_get(json_get(&whole, "data"), "body"), NULL, 0));
            /* 2048 bytes: the 24 rows do not fit, the reference does */
            ASSERT(check_call_budget("lab.check", &input, &envelope, 2048));
            printf("[lab.check budget] reply at 2048 %zu bytes\n", strlen(check_raw));
            if (!check_ok(&envelope))
                check_mismatch("reply at 2048", &envelope);
            ASSERT(check_ok(&envelope));
            const struct json_value *data = json_get(&envelope, "data");
            const struct json_value *brief = json_get(data, "brief");
            const struct json_value *entry = check_next_entry(brief);
            const struct json_value *body = json_get(data, "body");
            ASSERT(entry && body);
            ASSERT(body->num_children == 2 && check_flag(body, "stored"));
            ASSERT(strcmp(check_str(body, "ref"), root) == 0);
            ASSERT(check_carry_is(entry, "[\"cases\"]"));
            CHECK_PART(check_verdict_fields(data, &many));
            CHECK_PART(check_first_at(json_get(data, "verdict"), json_get(brief, "at"), &many));
            CHECK_PART(check_brief_text(brief, entry, &many));
            /* the reference is real: lab.show answers it with the receipt */
            json_set_object(&show_input);
            ASSERT(json_push_kv_str(&show_input, "root", check_str(body, "ref")));
            ASSERT(check_call("lab.show", &show_input, &show));
            ASSERT(check_ok(&show));
            ASSERT(check_receipt_agrees(json_get(json_get(&whole, "data"), "body"),
                                        json_get(json_get(&show, "data"), "receipt")));
            json_free(&show);
            json_free(&show_input);
            json_free(&envelope);
            json_free(&whole);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int check_budget_refused(void)
{
    int failures = 0;
    TEST("lab check refuses a verdict that fits no step with RESPONSE_BUDGET_EXCEEDED and names the cause") {
        CHECK_HOST();
        if (!host) {
            struct json_value input, envelope;
            json_init(&input);
            json_init(&envelope);
            /* the failing case's 24 words make brief.at alone about 4 KiB,
             * past 3072 bytes even with the receipt by reference */
            ASSERT(check_input(&input, "tests/fixtures/lab/hello.c", NULL, NULL));
            ASSERT(check_many_cases(&input, 4, 0, 24));
            ASSERT(check_call_budget("lab.check", &input, &envelope, 3072));
            if (check_ok(&envelope))
                check_mismatch("refusal at 3072", &envelope);
            ASSERT(check_refused(&envelope, "RESPONSE_BUDGET_EXCEEDED"));
            const char *message = check_str(json_get(&envelope, "error"), "message");
            printf("[lab.check budget] refusal: %s\n", message);
            ASSERT(strstr(message, "carried over") != NULL);
            ASSERT(strstr(message, "held by reference") != NULL);
            json_free(&envelope);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Use the registry's current envelope allowance, including timing widths. */
static size_t check_exact_limit(const struct json_value *data)
{
    const struct zcl_command_spec *leaf =
        zcl_command_registry_find(zcl_command_catalog(), "lab.check", NULL);
    if (!leaf || !data) return 0;
    struct zcl_command_budget_fixture budget = { .budget_bytes = (size_t)leaf->budget_bytes };
    struct zcl_command_reply empty;
    zcl_command_reply_init(&empty, leaf->output_schema);
    size_t available = 0, wire = 0;
    bool ok = zcl_command_registry_test_success_budget(leaf, &empty, &budget, &available,
                                                       check_raw, sizeof check_raw, &wire);
    zcl_command_reply_free(&empty);
    size_t bytes = json_write(data, NULL, 0);
    if (!ok || !bytes || bytes > available || available > budget.budget_bytes) return 0;
    return budget.budget_bytes - available + bytes;
}

/* The last byte of a whole retry must fit. One byte less should carry
 * only the cases and keep the same receipt. Compare warm requests. */
static bool check_retry_boundary(const struct json_value *input)
{
    struct json_value warm = {0}, exact = {0}, reduced = {0};
    bool ok = check_call("lab.check", input, &warm) && check_ok(&warm);
    const struct json_value *data = json_get(&warm, "data");
    size_t limit = check_exact_limit(data);
    ok = ok && limit > 1 && check_call_budget("lab.check", input, &exact, limit) &&
         check_ok(&exact) && check_json_equal(data, json_get(&exact, "data")) &&
         check_call_budget("lab.check", input, &reduced, limit - 1) && check_ok(&reduced);
    const struct json_value *small = json_get(&reduced, "data");
    const struct json_value *next = check_next_entry(json_get(small, "brief"));
    ok = ok && next && check_carry_is(next, "[\"cases\"]") &&
         check_json_equal(json_get(data, "body"), json_get(small, "body"));
    json_free(&warm);
    json_free(&exact);
    json_free(&reduced);
    return ok;
}

static int check_budget_pin(void)
{
    int failures = 0;
    TEST("lab check composes a reply that fits as before: every request key echoed, no carry_over, the receipt whole") {
        CHECK_HOST();
        if (!host) {
            struct json_value input, envelope;
            json_init(&input);
            json_init(&envelope);
            ASSERT(check_input(&input, "tests/fixtures/lab/hello.c", NULL,
                               "{\"cases\":[{\"name\":\"hi\","
                               "\"expect_stdout\":\"hello, lab\\n\"}]}"));
            struct check_want small = {
                .status = "pass", .kind = "test", .passed = 1, .total = 1, .findings = 0,
                .fix = "Nothing to fix: the case passes with no sanitizer finding.",
            };
            ASSERT(check_call("lab.check", &input, &envelope));
            ASSERT(check_expect(&envelope, &input, &small, NULL));
            const struct json_value *data = json_get(&envelope, "data");
            ASSERT(json_get(check_next_entry(json_get(data, "brief")), "carry_over") == NULL);
            ASSERT(json_get(json_get(data, "body"), "stored") == NULL);
            printf("[lab.check pin] %s\n", check_raw);
            ASSERT(check_retry_boundary(&input));
            json_free(&envelope);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int check_budget(void)
{
    return check_budget_carry() + check_budget_stored() + check_budget_refused() +
           check_budget_pin();
}

static int check_registry(void)
{
    int failures = 0;
    TEST("lab check is a READY leaf with lab.test's keys and authority; unknown keys, bad cases and a missing or doubled program are typed refusals before any work; MCP admits it with a key") {
        const struct zcl_command_registry *registry = zcl_command_catalog();
        const struct zcl_command_spec *spec = zcl_command_registry_find(registry, "lab.check", NULL);
        const struct zcl_command_spec *test = zcl_command_registry_find(registry, "lab.test", NULL);
        ASSERT(spec && test);
        ASSERT(spec->availability == ZCL_COMMAND_READY && spec->handler);
        ASSERT_STR_EQ(spec->input_keys,
                      "file,source,deps,cases,stdin,args,sanitize,timeout_ms,mem_mb,fresh,idempotency_key");
        ASSERT_STR_EQ(spec->output_schema, "zcl.lab_check.v1");
        ASSERT_STR_EQ(spec->input_schema, "zcl.lab_check_input.v1");
        ASSERT(check_same_authority(spec, test));
        ASSERT(check_same_surface(spec, test));
        static const struct { const char *extra, *code, *text; } refusals[] = {
            { "{\"file\":\"tests/fixtures/lab/hello.c\",\"zzz\":1}", NULL, "unknown input key 'zzz'" },
            { "{\"file\":\"tests/fixtures/lab/hello.c\",\"cases\":[]}", "LAB_BAD_CASES", NULL },
            { "{\"file\":\"tests/fixtures/lab/hello.c\",\"cases\":\"[{\"}", "LAB_BAD_CASES", NULL },
            { "{\"cases\":[{\"name\":\"c\"}]}", "LAB_BAD_INPUT", NULL },
            { "{\"file\":\"tests/fixtures/lab/hello.c\",\"source\":\"int main(void){return 0;}\"}",
              "LAB_BAD_INPUT", NULL },
        };
        for (size_t i = 0; i < sizeof(refusals) / sizeof(refusals[0]); i++) {
            const char *bad = check_refusal(refusals[i].extra, refusals[i].code, refusals[i].text);
            if (bad)
                printf("  lab.check: refusal %zu is not as expected: %s\n", i, bad);
            ASSERT(bad == NULL);
        }
        struct stat state;
        ASSERT(stat(check_state, &state) != 0 && errno == ENOENT);
        /* MCP: the same leaf, admitted with an idempotency key like lab.test */
        struct json_value input;
        struct mcp_refusal why = {0};
        json_init(&input);
        ASSERT(check_input(&input, "tests/fixtures/lab/hello.c", NULL,
                           "{\"idempotency_key\":\"probe-1\"}"));
        ASSERT(mcp_policy_allows(spec, registry, &input, &why));
        ASSERT(check_input(&input, "tests/fixtures/lab/hello.c", NULL, NULL));
        ASSERT(!mcp_policy_allows(spec, registry, &input, &why));
        ASSERT(why.code && strcmp(why.code, "IDEMPOTENCY_KEY_REQUIRED") == 0);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

int test_lab_check(void)
{
    test_fmt_tmpdir(check_directory, sizeof(check_directory), "lab-check", "fixture");
    snprintf(check_state, sizeof(check_state), "%s/state", check_directory);
    if (!test_ensure_tmproot() || mkdir(check_directory, 0700) != 0 ||
        setenv("Z23_LAB_DIR", check_state, 1) != 0)
        return 1;
    int failures = check_run_form();
    (void)zcl_tree_remove(check_state);
    failures += check_compile();
    (void)zcl_tree_remove(check_state);
    failures += check_cases();
    (void)zcl_tree_remove(check_state);
    failures += check_parity();
    (void)zcl_tree_remove(check_state);
    failures += check_deps();
    (void)zcl_tree_remove(check_state);
    failures += check_budget();
    (void)zcl_tree_remove(check_state);
    failures += check_registry();
    (void)unsetenv("Z23_LAB_DIR");
    (void)zcl_tree_remove(check_directory);
    return failures;
}
