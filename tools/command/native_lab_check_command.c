/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: lab.check. One call from source to a verdict and the next fix.
 * lab.test (or lab.run, when `cases` is absent) computes its unchanged
 * receipt through its own handler; this leaf then reduces that receipt in
 * memory to one typed verdict, the first failure under a fixed precedence and
 * one deterministic fix sentence with the evidence quoted. No second compile,
 * no second run and no model: the same receipt yields the same bytes.
 * A reply the registry's budget could not carry gives up its bulk in named
 * steps, never its verdict: the echoed cases and stdin first, then the
 * receipt, which lab.show answers by root. */
#include "command/lab_priv.h"
#include "command/native_command.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    LAB_CHECK_TEXT = 200, /* one quoted source line or case input, in bytes */
    LAB_CHECK_FIX = 640,  /* the fix sentence */
    LAB_CHECK_ELLIPSIS = 3,
};

/* Verdict statuses in precedence order: the first that applies wins. */
static const char *const lab_check_status[] = {
    "pass", "compile_failed", "sanitizer_failed", "timeout", "crash", "case_failed",
};
enum {
    LAB_CHECK_PASS, LAB_CHECK_COMPILE_FAILED, LAB_CHECK_SANITIZER_FAILED,
    LAB_CHECK_TIMEOUT, LAB_CHECK_CRASH, LAB_CHECK_CASE_FAILED,
};

/* `source` in brief.next[0].input: the fix replaces the program text, and the
 * 64 KiB reply cannot carry a 256 KiB program beside the receipt. */
#define LAB_CHECK_SOURCE "<fixed source>"
/* The one run of a request without cases, named where a case would be. */
#define LAB_CHECK_RUN "run"
/* lab.test's own refusal text, for the same validator. */
#define LAB_CHECK_USAGE \
    "usage: lab check <file.c> --cases=<json file or array>, or source as " \
    "input text instead of file"

struct lab_check_first {
    unsigned status;
    int line, col;            /* lab-source location; 0 when none */
    const char *name;         /* failing case; NULL when none */
    size_t index;
    const char *evidence;     /* diagnostic message, finding text or diff */
    int signal, exit_code;    /* exit_code is -1 when the program never ran */
    int64_t cases_total;
};

/* ── receipt readers ────────────────────────────────────────────────── */

static const char *check_str(const struct json_value *o, const char *key)
{
    const struct json_value *v = o ? json_get(o, key) : NULL;
    return v && v->type == JSON_STR ? json_get_str(v) : "";
}

static int64_t check_int(const struct json_value *o, const char *key)
{
    const struct json_value *v = o ? json_get(o, key) : NULL;
    return v && v->type == JSON_INT ? json_get_int(v) : 0;
}

static bool check_flag(const struct json_value *o, const char *key)
{
    const struct json_value *v = o ? json_get(o, key) : NULL;
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

/* Copy at most LAB_CHECK_TEXT bytes into dst (LAB_CHECK_TEXT + 1 bytes),
 * ending in "..." when text was longer. */
static void check_bounded(char *dst, const char *text, size_t len)
{
    size_t keep = LAB_CHECK_TEXT - LAB_CHECK_ELLIPSIS;
    if (len <= LAB_CHECK_TEXT) {
        memcpy(dst, text, len);
        dst[len] = '\0';
        return;
    }
    memcpy(dst, text, keep);
    memcpy(dst + keep, "...", LAB_CHECK_ELLIPSIS + 1);
}

/* One quoted text as a lossy UTF-8 JSON string of at most LAB_CHECK_TEXT
 * bytes, through the lab's presenter (never cut: a byte costs at most 3). */
static bool check_text(struct json_value *obj, const char *key,
                        const char *text, size_t len)
{
    char shown[LAB_CHECK_TEXT + 1];
    check_bounded(shown, text, len);
    bool cut = false;
    return lab_json_text(obj, key, shown, strlen(shown), LAB_CHECK_TEXT * 3 + 1, &cut);
}

static const char *check_line(const char *text, char *out)
{
    check_bounded(out, text, strcspn(text, "\n"));
    return out;
}

/* ── location ───────────────────────────────────────────────────────── */

/* The run of digits ending just before `stop`, or NULL when there is none. */
static const char *check_digits_before(const char *first, const char *stop)
{
    const char *c = stop;
    while (c > first && c[-1] >= '0' && c[-1] <= '9')
        c--;
    return c == stop ? NULL : c;
}

/* "<name>:<line>:<col>: runtime error: ..." is the one sanitizer report
 * shape that names a lab-source line; name ends in the compiler-visible
 * basename. AddressSanitizer frames print module offsets, so they carry none. */
static bool check_finding_location(const char *first, const char *base,
                                    int *line, int *col)
{
    static const char mark[] = ": runtime error:";
    size_t name = strlen(base);
    const char *at = strstr(first, mark);
    if (!at)
        return false;
    const char *c = check_digits_before(first, at); /* the column */
    if (!c || c <= first + 1 || c[-1] != ':')
        return false;
    const char *l = check_digits_before(first, c - 1); /* the line */
    if (!l || l <= first || l[-1] != ':')
        return false;
    if ((size_t)(l - 1 - first) < name) /* the basename before that ':' */
        return false;
    const char *n = l - 1 - name;
    if (strncmp(n, base, name) != 0 || (n != first && n[-1] != '/'))
        return false;
    *line = (int)strtol(l, NULL, 10);
    *col = (int)strtol(c, NULL, 10);
    return true;
}

/* Line `line` (one-based) of the loaded program: its bytes, without the
 * line break, or NULL when the program has no such line. */
static const char *check_source_line(const struct lab_source *src, int line,
                                      size_t *len)
{
    const char *p = (const char *)src->bytes, *end = p + src->len;
    if (line < 1 || !p)
        return NULL;
    for (int n = 1; n < line; n++) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        if (!nl)
            return NULL;
        p = nl + 1;
    }
    if (p >= end)
        return NULL;
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    size_t n = nl ? (size_t)(nl - p) : (size_t)(end - p);
    while (n && p[n - 1] == '\r')
        n--;
    *len = n;
    return p;
}

/* ── find the first failure ─────────────────────────────────────────── */

/* The diagnostic to fix first: the first error that names a line, else the
 * first diagnostic that names a line, else the first diagnostic; with no
 * row, the compiler detail or its raw tail. */
static void check_compile(const struct json_value *compile,
                           struct lab_check_first *f)
{
    const struct json_value *rows = compile ? json_get(compile, "diagnostics") : NULL;
    const struct json_value *first = NULL, *located = NULL, *error = NULL;
    for (size_t i = 0; rows && i < rows->num_children; i++) {
        const struct json_value *d = &rows->children[i];
        if (!first)
            first = d;
        if (check_int(d, "line") > 0) {
            if (!located)
                located = d;
            if (!error && strcmp(check_str(d, "severity"), "error") == 0)
                error = d;
        }
    }
    const struct json_value *pick = error ? error : located ? located : first;
    f->status = LAB_CHECK_COMPILE_FAILED;
    if (pick) {
        f->line = (int)check_int(pick, "line");
        f->col = (int)check_int(pick, "col");
        f->evidence = check_str(pick, "message");
    }
    if (!f->evidence[0])
        f->evidence = check_str(compile, "detail");
    if (!f->evidence[0])
        f->evidence = check_str(compile, "raw_tail");
}

/* Case rows: the first timeout, else the first signalled case, else the
 * first failing case. A timed-out case is signalled too (the process group
 * is killed), so its diff text is what tells the two apart. */
static void check_cases(const struct json_value *body, struct lab_check_first *f)
{
    const struct json_value *rows = json_get(body, "cases");
    const struct json_value *hit[3] = { NULL, NULL, NULL };
    size_t at[3] = { 0, 0, 0 };
    for (size_t i = 0; rows && i < rows->num_children; i++) {
        const struct json_value *row = &rows->children[i];
        const char *diff = check_str(row, "diff");
        size_t kind = strncmp(diff, LAB_TIMED_OUT_TEXT,
                              sizeof(LAB_TIMED_OUT_TEXT) - 1) == 0 ? 0
                      : check_int(row, "signal") != 0 ? 1
                      : !check_flag(row, "pass") ? 2 : 3;
        if (kind < 3 && !hit[kind]) {
            hit[kind] = row;
            at[kind] = i;
        }
    }
    size_t kind = hit[0] ? 0 : hit[1] ? 1 : hit[2] ? 2 : 3;
    if (kind == 3) {
        f->status = LAB_CHECK_PASS;
        return;
    }
    static const unsigned status[3] = { LAB_CHECK_TIMEOUT, LAB_CHECK_CRASH,
                                        LAB_CHECK_CASE_FAILED };
    f->status = status[kind];
    f->name = check_str(hit[kind], "name");
    f->index = at[kind];
    f->evidence = check_str(hit[kind], "diff");
    f->signal = (int)check_int(hit[kind], "signal");
    f->exit_code = (int)check_int(hit[kind], "exit_code");
}

/* The one run of a request without cases passes when it exits 0: the
 * program is its own test, as lab.run's receipt has no expectation. */
static void check_run(const struct json_value *body, struct lab_check_first *f)
{
    const struct json_value *run = json_get(body, "run");
    bool ran = check_flag(run, "ran");
    f->cases_total = ran ? 1 : 0;
    if (!ran) {
        f->status = LAB_CHECK_CASE_FAILED;
        f->evidence = "did not run";
        f->exit_code = -1; /* no exit code to quote: it never started */
    } else if (check_flag(run, "timed_out")) {
        f->status = LAB_CHECK_TIMEOUT;
        f->evidence = "timed out";
    } else if (check_int(run, "signal") != 0) {
        f->status = LAB_CHECK_CRASH;
        f->signal = (int)check_int(run, "signal");
        f->evidence = check_str(run, "signal_name");
    } else if (check_int(run, "exit_code") != 0) {
        f->status = LAB_CHECK_CASE_FAILED;
        f->exit_code = (int)check_int(run, "exit_code");
        f->evidence = "exit code";
    } else {
        f->status = LAB_CHECK_PASS;
        return;
    }
    f->name = LAB_CHECK_RUN;
}

static void check_find(const struct json_value *body, bool test_form,
                        const char *base, struct lab_check_first *f)
{
    memset(f, 0, sizeof(*f));
    if (test_form)
        f->cases_total = check_int(body, "passed") + check_int(body, "failed");
    const struct json_value *compile = json_get(body, "compile");
    if (!check_flag(compile, "ok")) {
        check_compile(compile, f);
        return;
    }
    const struct json_value *sanitizer = json_get(body, "sanitizer");
    if (check_int(sanitizer, "findings") > 0) {
        f->status = LAB_CHECK_SANITIZER_FAILED;
        f->evidence = check_str(sanitizer, "first");
        if (!check_finding_location(f->evidence, base, &f->line, &f->col)) {
            f->line = 0;
            f->col = 0;
        }
        return;
    }
    if (test_form)
        check_cases(body, f);
    else
        check_run(body, f);
}

/* ── reply ──────────────────────────────────────────────────────────── */

static void check_end(char *fix, size_t cap)
{
    size_t n = strlen(fix);
    if (n + 1 < cap && n && fix[n - 1] != '.') {
        fix[n] = '.';
        fix[n + 1] = '\0';
    }
}

/* The first failure's message as one quoted line. A located sanitizer
 * finding drops the "name:line:col:" its sentence already names. */
static void check_evidence_text(char text[LAB_CHECK_TEXT + 1],
                                const struct lab_check_first *f)
{
    const char *message = f->evidence ? f->evidence : "";
    if (f->status == LAB_CHECK_SANITIZER_FAILED && f->line > 0) {
        const char *mark = strstr(message, ": runtime error:");
        if (mark)
            message = mark + 1;
        while (*message == ' ')
            message++;
    }
    check_line(message, text);
}

/* A compile failure or a sanitizer finding: the located line when the
 * diagnostic names one, else the kind of failure. */
static void check_fix_located(char *fix, size_t cap,
                              const struct lab_check_first *f, const char *text)
{
    if (f->line > 0) {
        snprintf(fix, cap, "Fix line %d, column %d: %s", f->line, f->col, text);
        return;
    }
    snprintf(fix, cap, "Fix the %s: %s",
             f->status == LAB_CHECK_COMPILE_FAILED ? "compile failure"
                                                   : "sanitizer finding",
             text);
}

/* Without cases the program is its own test: one run, one exit. */
static void check_fix_run(char *fix, size_t cap, const struct lab_check_first *f)
{
    if (f->status == LAB_CHECK_PASS)
        snprintf(fix, cap, "Nothing to fix: the program exited 0 with no sanitizer finding");
    else if (f->status == LAB_CHECK_TIMEOUT)
        snprintf(fix, cap, "Fix the program: it timed out; make it finish sooner or "
                 "raise timeout_ms");
    else if (f->status == LAB_CHECK_CRASH)
        snprintf(fix, cap, "Fix the program: it was killed by signal %d (%s)",
                 f->signal, lab_signal_name(f->signal));
    else if (f->exit_code < 0)
        snprintf(fix, cap, "Fix the program: it did not run");
    else
        snprintf(fix, cap, "Fix the program: it exited with code %d", f->exit_code);
}

/* With cases the first failing case is the one to fix, by name and index. */
static void check_fix_case(char *fix, size_t cap, const struct lab_check_first *f,
                           const char *text)
{
    if (f->status == LAB_CHECK_PASS) {
        if (f->cases_total == 1)
            snprintf(fix, cap, "Nothing to fix: the case passes with no sanitizer finding");
        else
            snprintf(fix, cap, "Nothing to fix: all %lld cases pass with no sanitizer finding",
                     (long long)f->cases_total);
    } else if (f->status == LAB_CHECK_TIMEOUT) {
        snprintf(fix, cap, "Fix case \"%s\" (index %zu): it timed out; make it finish "
                 "sooner or raise timeout_ms", f->name, f->index);
    } else if (f->status == LAB_CHECK_CRASH) {
        snprintf(fix, cap, "Fix case \"%s\" (index %zu): it was killed by signal %d (%s)",
                 f->name, f->index, f->signal, lab_signal_name(f->signal));
    } else {
        snprintf(fix, cap, "Fix case \"%s\" (index %zu): %s", f->name, f->index, text);
    }
}

/* One sentence from the first failure; the caller bounds and ends it. */
static void check_fix(char *fix, size_t cap, const struct lab_check_first *f,
                      bool test_form)
{
    char text[LAB_CHECK_TEXT + 1];
    check_evidence_text(text, f);
    if (f->status == LAB_CHECK_COMPILE_FAILED || f->status == LAB_CHECK_SANITIZER_FAILED)
        check_fix_located(fix, cap, f, text);
    else if (test_form)
        check_fix_case(fix, cap, f, text);
    else
        check_fix_run(fix, cap, f);
    fix[cap - 1] = '\0';
    check_end(fix, cap);
}

static bool check_verdict(struct json_value *d, const struct json_value *body,
                          const struct lab_check_first *f, bool test_form)
{
    struct json_value verdict, first;
    json_init(&verdict);
    json_init(&first);
    json_set_object(&verdict);
    json_set_object(&first);
    bool ran = test_form || check_flag(json_get(body, "run"), "ran");
    bool ok = true;
    if (f->name)
        ok = json_push_kv_str(&first, "case", f->name) &&
             json_push_kv_int(&first, "index", (int64_t)f->index);
    else if (f->line > 0)
        ok = json_push_kv_int(&first, "line", f->line) &&
             json_push_kv_int(&first, "col", f->col);
    int64_t passed = test_form ? check_int(body, "passed")
                    : ran && f->status <= LAB_CHECK_SANITIZER_FAILED ? 1 : 0;
    ok = ok && json_push_kv_str(&verdict, "status", lab_check_status[f->status]) &&
         json_push_kv_int(&verdict, "cases_passed", passed) &&
         json_push_kv_int(&verdict, "cases_total", f->cases_total) &&
         json_push_kv_int(&verdict, "sanitizer_findings",
                          check_int(json_get(body, "sanitizer"), "findings")) &&
         json_push_kv(&verdict, "first", &first) &&
         json_push_kv(d, "verdict", &verdict);
    json_free(&first);
    json_free(&verdict);
    return ok;
}

/* The failing case's own input: its stdin and each argv word, through the
 * bounded presenter, as the request named them. */
static bool check_at_input(struct json_value *in, const struct json_value *case_input)
{
    struct json_value args, one;
    json_init(&args);
    json_init(&one);
    json_set_object(in);
    json_set_array(&args);
    bool ok = true;
    const struct json_value *argv = case_input ? json_get(case_input, "args") : NULL;
    for (size_t i = 0; ok && argv && i < argv->num_children; i++) {
        if (argv->children[i].type != JSON_STR) {
            ok = false;
            break;
        }
        json_set_object(&one);
        ok = check_text(&one, "arg", json_get_str(&argv->children[i]),
                        strlen(json_get_str(&argv->children[i]))) &&
             json_push_back(&args, json_get(&one, "arg"));
        json_free(&one);
    }
    const char *stdin_data = check_str(case_input, "stdin");
    ok = ok && check_text(in, "stdin", stdin_data, strlen(stdin_data)) &&
         json_push_kv(in, "args", &args);
    json_free(&args);
    json_free(&one);
    return ok;
}

static bool check_at_case(struct json_value *at, const struct lab_check_first *f,
                          const struct json_value *case_input)
{
    struct json_value in;
    json_init(&in);
    bool ok = check_at_input(&in, case_input) &&
              json_push_kv_str(at, "case", f->name) &&
              json_push_kv_int(at, "index", (int64_t)f->index) &&
              json_push_kv(at, "input", &in);
    json_free(&in);
    return ok;
}

static bool check_at_line(struct json_value *at, const struct lab_check_first *f,
                          const struct lab_source *src)
{
    struct json_value text;
    json_init(&text);
    json_set_object(&text);
    size_t len = 0;
    const char *line = check_source_line(src, f->line, &len);
    bool ok = json_push_kv_int(at, "line", f->line) &&
              json_push_kv_int(at, "col", f->col) &&
              check_text(&text, "line_text", line ? line : "", line ? len : 0) &&
              json_push_kv(at, "line_text", json_get(&text, "line_text"));
    json_free(&text);
    return ok;
}

/* Where to look: the failing case with its input, or the located line with
 * its exact source text; an empty object when neither applies. */
static bool check_at(struct json_value *at, const struct lab_check_first *f,
                      const struct lab_source *src,
                      const struct json_value *case_input)
{
    if (f->name)
        return check_at_case(at, f, case_input);
    if (f->line > 0)
        return check_at_line(at, f, src);
    return true;
}

/* How much of the request and the receipt a reply carries, in the order
 * the handler gives them up when the registry's allowance says the reply
 * would not fit: everything, then the two request keys that may carry
 * 64 KiB each, then the receipt itself, which lab.show answers by root. */
enum check_level {
    CHECK_WHOLE,   /* every request key echoed; the receipt as `body` */
    CHECK_CARRY,   /* cases and stdin left to the caller, named in carry_over */
    CHECK_STORED,  /* and `body` is the receipt's root by reference */
};

/* The keys carried over first, in the order carry_over names them. */
static const char *const check_carried[] = { "cases", "stdin" };

static bool check_is_carried(const char *key)
{
    for (size_t k = 0; k < sizeof(check_carried) / sizeof(check_carried[0]); k++)
        if (strcmp(key, check_carried[k]) == 0)
            return true;
    return false;
}

/* An array of the carried keys the request names, in check_carried order;
 * `any` is false when it names none, so the reply then carries no carry_over. */
static bool check_carried_names(struct json_value *arr, const struct json_value *input,
                                bool *any)
{
    struct json_value one;
    json_set_array(arr);
    *any = false;
    bool ok = true;
    for (size_t k = 0; ok && input && k < sizeof(check_carried) / sizeof(check_carried[0]); k++) {
        if (!json_get(input, check_carried[k]))
            continue;
        json_init(&one);
        json_set_str(&one, check_carried[k]);
        ok = one.type == JSON_STR && json_push_back(arr, &one);
        json_free(&one);
        *any = true;
    }
    return ok;
}

/* Append a separately owned local value. A null key appends to an array.
 * Reserve an empty slot first so failure leaves the local owner intact. */
static bool check_transfer(struct json_value *dest, const char *key,
                           struct json_value *value)
{
    struct json_value empty;
    json_init(&empty);
    bool ok = key ? json_push_kv(dest, key, &empty) : json_push_back(dest, &empty);
    if (!ok)
        return false;
    dest->children[dest->num_children - 1] = *value;
    json_init(value);
    return true;
}

/* The fix-and-retry pointer is the same call: the caller's document under
 * the same keys, with `source` as its placeholder. From CHECK_CARRY on, the
 * carried keys are not echoed: the caller has them in its own request, and
 * carry_over names the ones it merges back. */
static bool check_next(struct json_value *brief, const struct json_value *input,
                       enum check_level level)
{
    struct json_value next, entry, echo, carried;
    json_init(&next);
    json_init(&entry);
    json_init(&echo);
    json_init(&carried);
    json_set_array(&next);
    json_set_object(&entry);
    json_set_object(&echo);
    bool ok = true;
    for (size_t i = 0; ok && input && i < input->num_children; i++) {
        if (strcmp(input->keys[i], "source") == 0)
            ok = json_push_kv_str(&echo, "source", LAB_CHECK_SOURCE);
        else if (level < CHECK_CARRY || !check_is_carried(input->keys[i]))
            ok = json_push_kv(&echo, input->keys[i], &input->children[i]);
    }
    ok = ok && json_push_kv_str(&entry, "command", "lab.check") &&
         check_transfer(&entry, "input", &echo);
    if (ok && level >= CHECK_CARRY) {
        bool any = false;
        ok = check_carried_names(&carried, input, &any) &&
             (!any || check_transfer(&entry, "carry_over", &carried));
    }
    ok = ok && check_transfer(&next, NULL, &entry) && check_transfer(brief, "next", &next);
    json_free(&next);
    json_free(&entry);
    json_free(&echo);
    json_free(&carried);
    return ok;
}

static bool check_brief(struct json_value *d, const struct lab_check_first *f,
                         const struct lab_source *src,
                         const struct json_value *case_input,
                         const struct json_value *input, bool test_form,
                         enum check_level level)
{
    struct json_value brief, at;
    char fix[LAB_CHECK_FIX];
    json_init(&brief);
    json_init(&at);
    json_set_object(&brief);
    json_set_object(&at);
    check_fix(fix, sizeof(fix), f, test_form);
    bool ok = check_at(&at, f, src, case_input) &&
              json_push_kv_str(&brief, "fix", fix) &&
              json_push_kv(&brief, "at", &at) &&
              json_push_kv_str(&brief, "evidence", f->evidence ? f->evidence : "") &&
              check_next(&brief, input, level) &&
              check_transfer(d, "brief", &brief);
    json_free(&brief);
    json_free(&at);
    return ok;
}

/* The failing case's own input, for the reply: a pointer borrowed from
 * `snapshot`, which the caller frees once the reply is built. The inner
 * leaf validated the cases; file-form cases are parsed again into the
 * snapshot, and an inline array is the request's own value. NULL when the
 * index is out of range, which the inner leaf's own run rules out. */
static const struct json_value *check_case_input(const struct zcl_command_request *request,
                                                 const struct lab_check_first *f,
                                                 struct lab_case_snapshot *snapshot)
{
    struct zcl_command_reply scratch;
    const struct json_value *input = NULL;
    zcl_command_reply_init(&scratch, "zcl.lab_check.v1");
    if (lab_cases_snapshot(request, snapshot, &scratch)) {
        const struct json_value *arr = snapshot->parsed.type == JSON_ARR
                                     ? &snapshot->parsed : snapshot->value;
        if (arr && arr->type == JSON_ARR && f->index < arr->num_children)
            input = json_at(arr, f->index);
    }
    zcl_command_reply_free(&scratch);
    return input;
}

/* `body`: the receipt itself, byte for byte; or, from CHECK_STORED on, its
 * root for lab.show, which answers with the receipt as stored. */
static bool check_body(struct json_value *d, const struct json_value *body,
                       enum check_level level)
{
    if (level < CHECK_STORED)
        return json_push_kv(d, "body", body);
    struct json_value ref;
    json_init(&ref);
    json_set_object(&ref);
    bool ok = json_push_kv_str(&ref, "ref", check_str(body, "root")) &&
              json_push_kv_bool(&ref, "stored", true) &&
              json_push_kv(d, "body", &ref);
    json_free(&ref);
    return ok;
}

/* root, kind and file from the receipt; the verdict and the brief from the
 * first failure; the receipt as `body`, whole or by reference. */
static bool check_reply(struct json_value *d, const struct json_value *body,
                        const struct lab_check_first *f, const struct lab_source *src,
                        const struct json_value *case_input,
                        const struct json_value *input, bool test_form,
                        enum check_level level)
{
    json_set_object(d);
    return json_push_kv_str(d, "root", check_str(body, "root")) &&
           json_push_kv_str(d, "kind", check_str(body, "kind")) &&
           json_push_kv_str(d, "file", check_str(body, "file")) &&
           check_verdict(d, body, f, test_form) &&
           check_brief(d, f, src, case_input, input, test_form, level) &&
           check_body(d, body, level);
}

/* The registry's allowance for this reply's data, which it measured with
 * this call's envelope; SIZE_MAX when a direct caller supplied none. */
static size_t check_allowance(const struct zcl_command_request *request)
{
    return request->success_data_budget_provided ? request->success_data_budget
                                                 : SIZE_MAX;
}

/* The whole retry echoes every inline case. Its strings alone can already
 * exceed the allowance before JSON escaping and the receipt are added. */
static bool check_inline_over(const struct json_value *input, size_t left)
{
    const struct json_value *cases = input ? json_get(input, "cases") : NULL;
    if (!cases || cases->type != JSON_ARR || left == SIZE_MAX)
        return false;
    for (size_t i = 0; i < cases->num_children; i++) {
        const struct json_value *row = &cases->children[i];
        for (size_t j = 0; j < row->num_children; j++) {
            const struct json_value *value = &row->children[j];
            if (value->type != JSON_STR)
                continue;
            size_t len = strlen(json_get_str(value));
            if (len >= left)
                return true;
            left -= len;
        }
    }
    return false;
}

/* Compose `d` at the first level that fits the allowance: whole, and only
 * when that would not fit, the next step down. A reply that fits is
 * composed exactly as before. Returns the composed size; `ok` is false
 * when a composition failed. */
static size_t check_compose(struct json_value *d, const struct json_value *body,
                            const struct lab_check_first *f, const struct lab_source *src,
                            const struct json_value *case_input,
                            const struct json_value *input, bool test_form,
                            const struct zcl_command_request *request, bool *ok)
{
    size_t allowance = check_allowance(request), need = 0;
    enum check_level level = check_inline_over(input, allowance) ? CHECK_CARRY : CHECK_WHOLE;
    for (;;) {
        *ok = check_reply(d, body, f, src, case_input, input, test_form, level);
        need = *ok ? json_write(d, NULL, 0) : 0;
        if (!*ok || need <= allowance || level == CHECK_STORED)
            break;
        json_free(d);
        json_init(d);
        level = (enum check_level)(level + 1);
    }
    return need;
}

/* A composition that failed, or a verdict with everything else given up
 * that is still a real oversize: refused, the second in the registry's own
 * words for one, with the cause named. */
static void check_refuse(struct zcl_command_reply *reply, bool ok, size_t need,
                         size_t allowance)
{
    if (reply->status != ZCL_COMMAND_STATUS_PASSED)
        return;
    if (!ok) {
        lab_fail(reply, "LAB_ALLOC", "serialize", "The check result could not be prepared for display. Try again; if this continues, close unused apps to free memory.");
        return;
    }
    char message[256];
    snprintf(message, sizeof(message),
             "the reply still needs %zu bytes of data after the bulky request keys "
             "are carried over and the receipt is held by reference; the budget "
             "leaves room for %zu", need, allowance);
    lab_fail(reply, "RESPONSE_BUDGET_EXCEEDED", "serialize", message);
}

void zcl_native_handle_lab_check(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply)
{
    const struct json_value *input = request->input;
    const struct json_value *cases = input ? json_get(input, "cases") : NULL;
    /* Without cases the one run's input is the request's own. */
    const struct json_value *case_input = cases ? NULL : input;
    struct zcl_command_reply inner;
    struct lab_ctx ctx;
    struct lab_case_snapshot snapshot;
    struct lab_check_first first;
    struct json_value d;
    const char *file, *source;
    size_t need;
    bool ok, loaded = false;
    memset(&snapshot, 0, sizeof(snapshot));
    zcl_command_reply_init(&inner, "zcl.lab_check.v1");
    /* Given a caller-owned ctx, both inner leaves expect the source loaded,
     * as lab.promote loads it for lab.test. The shared validator names file
     * or source; the inner leaf then applies lab.test's (or lab.run's) own
     * validation of the limits and cases, in its own order, on those bytes,
     * so every refusal is the inner leaf's. */
    if (lab_in_program(request, &file, &source, &inner, LAB_CHECK_USAGE))
        loaded = source ? lab_ctx_read_inline(&ctx, source, &inner)
                        : lab_ctx_read(&ctx, file, &inner);
    if (loaded) {
        if (cases)
            lab_test_context(request, &ctx, &inner, NULL);
        else
            lab_run_context(request, &ctx, &inner);
    }
    if (inner.status != ZCL_COMMAND_STATUS_PASSED) {
        zcl_command_reply_free(reply);
        *reply = inner;
        if (loaded)
            lab_ctx_close(&ctx);
        return;
    }
    const struct json_value *body = &inner.data;
    check_find(body, cases != NULL, ctx.src.base, &first);
    if (cases && first.name)
        case_input = check_case_input(request, &first, &snapshot);
    json_init(&d);
    need = check_compose(&d, body, &first, &ctx.src, case_input, input,
                         cases != NULL, request, &ok);
    json_free(&snapshot.parsed);
    free(snapshot.file_text);
    lab_ctx_close(&ctx);
    zcl_command_reply_free(&inner);
    size_t allowance = check_allowance(request);
    if (!ok || need > allowance) {
        json_free(&d);
        check_refuse(reply, ok, need, allowance);
        return;
    }
    json_free(&reply->data);
    reply->data = d;
}
