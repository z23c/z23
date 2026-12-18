/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: lab.test. Compile one C23 file once, run each case confined, and
 * report pass or fail per case with the first differing line. */
#include "command/lab_priv.h"
#include "command/native_command.h"

#include "base/safe_alloc.h"
#include "util/util.h"
#include "util/workpool.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <io.h>
#endif

enum {
    LAB_CASES_FILE_MAX = 1024 * 1024,
    LAB_NAME_MAX = 64,
    LAB_DIFF_CASE = 512,
    LAB_DIFF_TOTAL = 16 * 1024,
    LAB_STDERR_CASE = 512,
    LAB_LINE_SHOW = 150,
    LAB_CONTEXT_BYTES = 24,
    LAB_CONTEXT_SHOW = LAB_CONTEXT_BYTES * 4 + 7,
};

struct lab_case {
    const char *name;
    const char *stdin_data;
    const char *args[LAB_ARGS_MAX];
    size_t n_args;
    const char *expect_stdout;
    bool has_exit;
    int expect_exit;
};

struct lab_cases {
    char *file_text;
    struct json_value doc; /* owns the parsed array when it came from text */
    const struct json_value *arr;
    struct lab_case *items;
    size_t n;
};

/* ── cases ──────────────────────────────────────────────────────────── */

#if defined(_WIN32)
static bool lab_fd_owned_by_self(int fd)
{
    HANDLE handle = (HANDLE)_get_osfhandle(fd);
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    HANDLE token = NULL;
    TOKEN_USER *user = NULL;
    DWORD need = 0;
    bool owned = false;
    if (handle == INVALID_HANDLE_VALUE)
        return false;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                        &owner, NULL, NULL, NULL, &sd) != ERROR_SUCCESS)
        return false;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        LocalFree(sd);
        return false;
    }
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &need);
    user = need ? (TOKEN_USER *)LocalAlloc(LPTR, need) : NULL;
    if (user && GetTokenInformation(token, TokenUser, user, need, &need) &&
        owner && EqualSid(owner, user->User.Sid))
        owned = true;
    if (user)
        LocalFree(user);
    CloseHandle(token);
    LocalFree(sd);
    return owned;
}
#endif

static bool lab_fd_owner_is_self(int fd, const struct stat *st)
{
#if defined(_WIN32)
    (void)st;
    return lab_fd_owned_by_self(fd);
#else
    (void)fd;
    return st->st_uid == geteuid();
#endif
}

static bool lab_cases_read_extent(int fd, char *buf, size_t size)
{
    size_t used = 0;
    while (used <= size) {
        ssize_t count = read(fd, buf + used, size + 1 - used);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return count == 0 && used == size;
        used += (size_t)count;
    }
    return false;
}

#if defined(ZCL_TESTING)
static _Thread_local size_t lab_case_parse_calls;
size_t lab_cases_test_parse_count(void)
{
    return lab_case_parse_calls;
}
#endif

static bool lab_cases_json_read(struct json_value *value, const char *text, size_t size)
{
#if defined(ZCL_TESTING)
    lab_case_parse_calls++;
#endif
    return json_read(value, text, size);
}


static bool lab_cases_read_file(const char *path, struct lab_cases *cs)
{
    struct stat st;
    int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
#if defined(_WIN32)
    flags |= _O_BINARY;
#else
    flags |= O_NONBLOCK; /* Inspect special files without waiting for a writer. */
#endif
    int fd = open(path, flags);
    if (fd < 0)
        return false;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        !lab_fd_owner_is_self(fd, &st) || st.st_size <= 0 ||
        st.st_size > LAB_CASES_FILE_MAX) {
        close(fd);
        return false;
    }
    size_t size = (size_t)st.st_size;
    char *buf = zcl_malloc(size + 1, "lab.cases");
    bool complete = buf && lab_cases_read_extent(fd, buf, size);
    int closed = close(fd);
    if (!complete || closed != 0 || memchr(buf, 0, size) ||
        !lab_cases_json_read(&cs->doc, buf, size)) {
        free(buf);
        return false;
    }
    buf[size] = 0;
    cs->file_text = buf;
    return true;
}

static bool lab_cases_text(const char *text, struct lab_cases *cs)
{
    const char *p = text;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    if (*p == '[')
        return lab_cases_json_read(&cs->doc, text, strlen(text));
    return lab_cases_read_file(text, cs);
}

static bool lab_case_args(const struct json_value *v, struct lab_case *c)
{
    if (!v)
        return true;
    if (v->type != JSON_ARR || v->num_children > LAB_ARGS_MAX)
        return false;
    for (size_t i = 0; i < v->num_children; i++) {
        if (v->children[i].type != JSON_STR)
            return false;
        c->args[c->n_args++] = json_get_str(&v->children[i]);
    }
    return true;
}

static bool lab_case_known_keys(const struct json_value *o)
{
    static const char *const known[] = { "name", "stdin", "args",
                                         "expect_stdout", "expect_exit" };
    bool seen[sizeof(known) / sizeof(known[0])] = {false};
    for (size_t i = 0; i < o->num_children; i++) {
        bool found = false;
        for (size_t k = 0; k < sizeof(known) / sizeof(known[0]); k++) {
            if (strcmp(o->keys[i], known[k]) != 0)
                continue;
            if (seen[k])
                return false;
            seen[k] = true;
            found = true;
            break;
        }
        if (!found)
            return false;
    }
    return true;
}

static bool lab_case_name_ok(const struct json_value *name)
{
    return name && name->type == JSON_STR && json_get_str(name)[0] &&
           strlen(json_get_str(name)) <= LAB_NAME_MAX;
}

static bool lab_case_fields_ok(const struct json_value *o)
{
    const struct json_value *name = json_get(o, "name");
    const struct json_value *in = json_get(o, "stdin");
    const struct json_value *out = json_get(o, "expect_stdout");
    const struct json_value *ex = json_get(o, "expect_exit");
    if (!lab_case_name_ok(name))
        return false;
    if (in && (in->type != JSON_STR || strlen(json_get_str(in)) > LAB_STDIN_MAX))
        return false;
    if (out && out->type != JSON_STR)
        return false;
    return !ex || (ex->type == JSON_INT && json_get_int(ex) >= 0 &&
                   json_get_int(ex) <= 255);
}

static bool lab_case_parse(const struct json_value *o, struct lab_case *c)
{
    memset(c, 0, sizeof(*c));
    if (o->type != JSON_OBJ || !lab_case_known_keys(o) || !lab_case_fields_ok(o))
        return false;
    const struct json_value *in = json_get(o, "stdin");
    const struct json_value *out = json_get(o, "expect_stdout");
    const struct json_value *ex = json_get(o, "expect_exit");
    c->name = json_get_str(json_get(o, "name"));
    c->stdin_data = in ? json_get_str(in) : "";
    c->expect_stdout = out ? json_get_str(out) : NULL;
    c->has_exit = ex != NULL;
    c->expect_exit = ex ? (int)json_get_int(ex) : 0;
    return lab_case_args(json_get(o, "args"), c);
}

static bool lab_cases_open(const struct zcl_command_request *rq,
                           struct lab_cases *cs)
{
    const struct json_value *v = rq->input ? json_get(rq->input, "cases") : NULL;
    memset(cs, 0, sizeof(*cs));
    json_init(&cs->doc);
    if (v && v->type == JSON_ARR)
        cs->arr = v;
    else if (v && v->type == JSON_STR && lab_cases_text(json_get_str(v), cs))
        cs->arr = &cs->doc;
    if (!cs->arr || cs->arr->type != JSON_ARR || cs->arr->num_children == 0 ||
        cs->arr->num_children > LAB_CASES_MAX)
        return false;
    cs->n = cs->arr->num_children;
    return true;
}

static bool lab_cases_parse(const struct lab_cases *cs)
{
    struct lab_case scratch;
    for (size_t i = 0; i < cs->n; i++)
        if (!lab_case_parse(&cs->arr->children[i], cs->items ? &cs->items[i] : &scratch))
            return false;
    return true;
}

static bool lab_cases_load(const struct zcl_command_request *rq, struct lab_cases *cs,
                           const struct json_value *parsed)
{
    if (parsed) {
        memset(cs, 0, sizeof(*cs));
        json_init(&cs->doc);
        cs->arr = parsed;
        if (parsed->type != JSON_ARR || parsed->num_children == 0 ||
            parsed->num_children > LAB_CASES_MAX)
            return false;
        cs->n = parsed->num_children;
    } else if (!lab_cases_open(rq, cs)) {
        return false;
    }
    cs->items = zcl_calloc(cs->n, sizeof(*cs->items), "lab.cases");
    return cs->items && lab_cases_parse(cs);
}

static void lab_cases_free(struct lab_cases *cs)
{
    free(cs->items);
    free(cs->file_text);
    json_free(&cs->doc);
}

static void lab_cases_guidance(struct zcl_command_reply *reply)
{
    snprintf(reply->error.next_action, sizeof(reply->error.next_action),
             "Start with cases=[{\"name\":\"hello\",\"expect_exit\":0}]. "
             "Use 1..256 named cases; a cases file must be a regular "
             "file you own, not a symlink, and at most 1 MiB.");
}

bool lab_cases_snapshot(const struct zcl_command_request *request,
                        struct lab_case_snapshot *cases, struct zcl_command_reply *reply)
{
    struct lab_cases cs;
    memset(cases, 0, sizeof(*cases));
    if (!lab_cases_open(request, &cs) || !lab_cases_parse(&cs)) {
        lab_cases_free(&cs);
        lab_fail(reply, "LAB_BAD_CASES", "normalize", "cases must be a valid nonempty case array");
        lab_cases_guidance(reply);
        return false;
    }
    cases->parsed = cs.doc;
    json_init(&cs.doc);
    if (cs.file_text) {
        cases->file_text = cs.file_text;
        cs.file_text = NULL;
        cases->file_view.type = JSON_STR;
        cases->file_view.val.s = cases->file_text;
        cases->value = &cases->file_view;
    } else {
        cases->value = json_get(request->input, "cases");
    }
    lab_cases_free(&cs);
    return true;
}

static void lab_hash_case(struct lab_hasher *h, const struct lab_case *c)
{
    lab_hasher_field(h, "case", c->name, strlen(c->name));
    lab_hasher_field(h, "stdin", c->stdin_data, strlen(c->stdin_data));
    lab_hasher_u64(h, "argc", c->n_args);
    for (size_t i = 0; i < c->n_args; i++)
        lab_hasher_field(h, "arg", c->args[i], strlen(c->args[i]));
    lab_hasher_u64(h, "has_stdout", c->expect_stdout != NULL);
    if (c->expect_stdout)
        lab_hasher_field(h, "expect_stdout", c->expect_stdout,
                         strlen(c->expect_stdout));
    lab_hasher_u64(h, "has_exit", c->has_exit);
    lab_hasher_u64(h, "expect_exit", (uint64_t)c->expect_exit);
}

static bool lab_root_test(struct lab_ctx *ctx, const struct lab_cases *cs,
                          bool sanitize, uint32_t timeout_ms, uint32_t mem_mb,
                           const struct lab_deps *deps)
{
    struct lab_hasher *h = lab_hasher_new("test.diff.v2");
    if (!h)
        return false;
    lab_hasher_field(h, "source", ctx->src.bytes, ctx->src.len);
    lab_hasher_u64(h, "sanitize", sanitize);
    lab_hasher_u64(h, "timeout_ms", timeout_ms);
    lab_hasher_u64(h, "mem_mb", mem_mb);
    lab_deps_hash(h, deps);
    lab_hasher_u64(h, "cases", cs->n);
    for (size_t i = 0; i < cs->n; i++)
        lab_hash_case(h, &cs->items[i]);
    return lab_root_named(ctx, h);
}

/* ── verdict ────────────────────────────────────────────────────────── */

/* Next line of s[*pos..len): its length, and whether a newline ended it. */
static size_t lab_next_line(const char *s, size_t len, size_t *pos, bool *nl)
{
    size_t start = *pos, i = start;
    while (i < len && s[i] != '\n')
        i++;
    *nl = i < len;
    *pos = i < len ? i + 1 : i;
    return i - start;
}

static void lab_show_line(char *dst, size_t cap, const char *line, size_t n,
                          bool nl, bool eof)
{
    if (eof) {
        snprintf(dst, cap, "<end of output>");
        return;
    }
    snprintf(dst, cap, "%.*s%s%s", (int)(n < LAB_LINE_SHOW ? n : LAB_LINE_SHOW),
             line, n > LAB_LINE_SHOW ? "..." : "", nl ? "\\n" : "");
}

static bool lab_line_plain(const char *line, size_t length)
{
    if (length > LAB_LINE_SHOW)
        return false;
    for (size_t index = 0; index < length; index++) {
        unsigned byte = (unsigned char)line[index];
        if (byte < 0x20 || byte > 0x7e)
            return false;
    }
    return true;
}

/* A small window around the differing byte; every escape is exactly two hex
 * digits. Neither NUL nor a malformed UTF-8 byte can hide the remainder. */
static void lab_show_context(char output[LAB_CONTEXT_SHOW], const char *line,
                              size_t length, size_t column)
{
    size_t center = column < length ? column : length;
    size_t start = center > 8 ? center - 8 : 0;
    size_t count = length - start < LAB_CONTEXT_BYTES ? length - start : LAB_CONTEXT_BYTES;
    size_t used = 0;
    if (start) {
        memcpy(output, "...", 3);
        used = 3;
    }
    for (size_t index = start; index < start + count; index++) {
        unsigned byte = (unsigned char)line[index];
        if (byte >= 0x20 && byte <= 0x7e && byte != '\\' && byte != '"') {
            output[used++] = (char)byte;
        } else {
            snprintf(output + used, 5, "\\x%02X", byte);
            used += 4;
        }
    }
    if (start + count < length) {
        memcpy(output + used, "...", 3);
        used += 3;
    }
    output[used] = '\0';
}

static void lab_show_byte(char output[5], const char *line, size_t length,
                           size_t column, bool newline)
{
    if (column < length)
        snprintf(output, 5, "\\x%02X", (unsigned)(unsigned char)line[column]);
    else
        snprintf(output, 5, "%s", newline ? "LF" : "EOF");
}

static void lab_diff_bytes(const char *want, size_t wn, bool wnl,
                            const char *got, size_t gn, bool gnl,
                            size_t line, char *diff, size_t cap)
{
    size_t column = 0;
    while (column < wn && column < gn && want[column] == got[column])
        column++;
    char expected[5], actual[5], want_context[LAB_CONTEXT_SHOW], got_context[LAB_CONTEXT_SHOW];
    lab_show_byte(expected, want, wn, column, wnl);
    lab_show_byte(actual, got, gn, column, gnl);
    lab_show_context(want_context, want, wn, column);
    lab_show_context(got_context, got, gn, column);
    snprintf(diff, cap, "line %zu, byte %zu: expected %s got %s; context \"%s\" / \"%s\"",
             line, column + 1, expected, actual, want_context, got_context);
}

static void lab_diff_text(const char *want, size_t wl, const char *got,
                          size_t gl, char *diff, size_t cap)
{
    size_t wp = 0, gp = 0;
    for (size_t line = 1;; line++) {
        size_t ws = wp, gs = gp;
        bool wnl, gnl, weof = wp >= wl, geof = gp >= gl;
        size_t wn = lab_next_line(want, wl, &wp, &wnl);
        size_t gn = lab_next_line(got, gl, &gp, &gnl);
        if (weof && geof)
            return;
        if (weof != geof || wn != gn || wnl != gnl ||
            memcmp(want + ws, got + gs, wn) != 0) {
            if (!lab_line_plain(want + ws, wn) || !lab_line_plain(got + gs, gn)) {
                lab_diff_bytes(want + ws, wn, wnl, got + gs, gn, gnl, line, diff, cap);
                return;
            }
            char w[LAB_LINE_SHOW + 8], g[LAB_LINE_SHOW + 8];
            lab_show_line(w, sizeof(w), want + ws, wn, wnl, weof);
            lab_show_line(g, sizeof(g), got + gs, gn, gnl, geof);
            if (strcmp(w, g) == 0) {
                lab_diff_bytes(want + ws, wn, wnl, got + gs, gn, gnl, line, diff, cap);
            } else {
                snprintf(diff, cap, "line %zu: expected \"%s\" got \"%s\"", line, w, g);
            }
            return;
        }
    }
}

static bool lab_case_verdict(const struct lab_case *c, const struct lab_proc *p,
                             uint32_t timeout_ms, char *diff, size_t cap)
{
    diff[0] = '\0';
    if (p->launch != LAB_LAUNCHED)
        snprintf(diff, cap, "did not run: %s", p->detail);
    else if (p->timed_out)
        snprintf(diff, cap, LAB_TIMED_OUT_TEXT "%u ms", (unsigned)timeout_ms);
    else if (p->term_signal)
        snprintf(diff, cap, "killed by signal %d %s", p->term_signal,
                 lab_signal_name(p->term_signal));
    else if (p->exit_code != c->expect_exit)
        snprintf(diff, cap, "exit code: expected %d, got %d", c->expect_exit,
                 p->exit_code);
    else if (c->expect_stdout && p->out_cut)
        snprintf(diff, cap, "stdout exceeded %d bytes", LAB_CAPTURE_MAX);
    else if (c->expect_stdout)
        lab_diff_text(c->expect_stdout, strlen(c->expect_stdout), p->out,
                      p->out_len, diff, cap);
    return diff[0] == '\0';
}

/* ── receipt rows ───────────────────────────────────────────────────── */

struct lab_tally {
    size_t passed, failed, findings, diffs_omitted;
    size_t diff_left;
    char first[LAB_FIRST_MAX + 1];
    struct lab_case_fail *fail; /* optional: the first failing case */
};

/* Reserve added row framing inside the existing diagnostic allowance. Text
 * is charged after UTF-8 repair and JSON escaping, excluding string quotes. */
static void lab_diagnostic_budget(struct lab_tally *t, size_t cases)
{
    t->diff_left = LAB_DIFF_TOTAL - cases *
        (sizeof(",\"stderr\":\"\",\"stderr_status\":\"not_retained\"") - 1);
}

static bool lab_case_text(struct json_value *row, const char *key,
                           const char *text, size_t len, size_t cap,
                           struct lab_tally *t, bool *cut)
{
    size_t allowance = cap < t->diff_left ? cap : t->diff_left;
    if (!lab_json_text(row, key, text, len, allowance, cut))
        return false;
    size_t used = json_write(json_get(row, key), NULL, 0) - 2;
    t->diff_left -= used;
    return true;
}

static bool lab_case_stderr(struct json_value *row, const struct lab_proc *p,
                            bool pass, struct lab_tally *t)
{
    bool cut = p->err_cut;
    if (!lab_case_text(row, "stderr", pass ? "" : p->err,
                       pass ? 0 : p->err_len, LAB_STDERR_CASE, t, &cut))
        return false;
    const struct json_value *err = json_get(row, "stderr");
    const char *status = pass ? "not_retained"
        : cut && err && !json_get_str(err)[0] && p->err_len ? "omitted"
        : cut ? "truncated" : "complete";
    return json_push_kv_str(row, "stderr_status", status);
}

static bool lab_case_row(struct json_value *rows, const struct lab_case *c,
                         const struct lab_proc *p, bool pass, const char *diff,
                         struct lab_tally *t)
{
    struct json_value row;
    bool cut = false;
    json_init(&row);
    json_set_object(&row);
    bool ok = json_push_kv_str(&row, "name", c->name) &&
              json_push_kv_bool(&row, "pass", pass) &&
              json_push_kv_int(&row, "exit_code",
                               p->launch == LAB_LAUNCHED ? p->exit_code : -1) &&
              json_push_kv_int(&row, "signal", p->term_signal) &&
              json_push_kv_int(&row, "wall_us", p->wall_us) &&
              lab_case_text(&row, "diff", diff, strlen(diff), LAB_DIFF_CASE,
                            t, &cut) &&
              lab_case_stderr(&row, p, pass, t);
    t->diffs_omitted += cut;
    ok = ok && json_push_back(rows, &row);
    json_free(&row);
    return ok;
}

struct lab_run_source {
    const char *binary;
    bool ok, sanitized;
};

static bool lab_record_case_outcome(struct json_value *rows,
                                    const struct lab_case *c,
                                    const struct lab_proc *proc, bool pass,
                                    const char *diff, size_t findings,
                                    const char first[LAB_FIRST_MAX + 1],
                                    struct lab_tally *t)
{
    if (!pass && t->fail && t->failed == 0) {
        snprintf(t->fail->name, sizeof(t->fail->name), "%s", c->name);
        snprintf(t->fail->diff, sizeof(t->fail->diff), "%s", diff);
    }
    t->passed += pass;
    t->failed += !pass;
    if (findings && t->findings == 0)
        memcpy(t->first, first, LAB_FIRST_MAX + 1);
    t->findings += findings;
    return !rows || lab_case_row(rows, c, proc, pass, diff, t);
}

static enum lab_check lab_run_cases_seq(struct lab_ctx *ctx,
                                        const struct lab_cases *cs,
                                        const struct lab_run_source *source,
                                        uint32_t timeout_ms, uint32_t mem_mb,
                                        struct json_value *rows,
                                        struct lab_tally *t)
{
    struct lab_proc proc;
    char diff[LAB_DIFF_CASE * 2];
    enum lab_check result = LAB_CHECK_RAN;
    if (!lab_proc_init(&proc))
        return LAB_CHECK_ALLOC;
    for (size_t i = 0; i < cs->n; i++) {
        const struct lab_case *c = &cs->items[i];
        struct lab_inputs in = { .stdin_data = c->stdin_data,
            .stdin_len = strlen(c->stdin_data), .args = c->args,
            .n_args = c->n_args, .sanitize = source->sanitized,
            .timeout_ms = timeout_ms, .mem_mb = mem_mb };
        lab_proc_reset(&proc);
        if (source->ok)
            lab_run_binary(&ctx->dirs, source->binary, source->sanitized, &in, &proc);
        else
            snprintf(proc.detail, sizeof(proc.detail), "compile failed");
        if (proc.launch == LAB_LAUNCH_UNCONFINED) {
            result = LAB_CHECK_UNCONFINED;
            break;
        }
        bool pass = source->ok && lab_case_verdict(c, &proc, timeout_ms, diff, sizeof(diff));
        if (!source->ok)
            snprintf(diff, sizeof(diff), "compile failed");
        char first[LAB_FIRST_MAX + 1] = {0};
        size_t findings = source->sanitized
            ? lab_scan_sanitizer(proc.err, proc.err_len, first, sizeof(first))
            : 0;
        if (!lab_record_case_outcome(rows, c, &proc, pass, diff, findings,
                                     first, t)) {
            result = LAB_CHECK_ALLOC;
            break;
        }
    }
    lab_proc_free(&proc);
    return result;
}

enum {
    LAB_CASE_WORKERS_MAX = 16,
    /* Keep 3 lookahead bytes past LAB_STDERR_CASE so a 4-byte UTF-8 sequence
     * starting at byte LAB_STDERR_CASE - 3 is never split into U+FFFD. */
    LAB_STDERR_HEAD = LAB_STDERR_CASE + 3,
};

struct lab_case_job {
    const struct lab_dirs *dirs;
    const struct lab_run_source *source;
    const struct lab_case *c;
    const struct lab_proc *slab;
    _Atomic uint32_t *slot_mask;
    int workers;
    uint32_t timeout_ms;
    uint32_t mem_mb;
    struct lab_proc proc;
    char err_head[LAB_STDERR_HEAD + 1];
    char diff[LAB_DIFF_CASE * 2];
    char first[LAB_FIRST_MAX + 1];
    size_t findings;
    bool pass;
    bool ran;
};

static int lab_case_workers(size_t n)
{
#if defined(__linux__)
    if (n <= 1)
        return 1;
    int cores = GetNumCores();
    if (cores < 1)
        cores = 1;
    if (cores > LAB_CASE_WORKERS_MAX)
        cores = LAB_CASE_WORKERS_MAX;
    return n < (size_t)cores ? (int)n : cores;
#else
    (void)n;
    return 1;
#endif
}

static size_t lab_slot_acquire(_Atomic uint32_t *mask, int workers)
{
    for (int s = 0; s < workers; s++) {
        uint32_t bit = 1u << (unsigned)s;
        if ((atomic_fetch_or_explicit(mask, bit, memory_order_acquire) & bit) == 0)
            return (size_t)s;
    }
    return 0;
}

static void lab_slot_release(_Atomic uint32_t *mask, size_t slot)
{
    atomic_fetch_and_explicit(mask, ~(1u << (unsigned)slot),
                              memory_order_release);
}

static bool lab_case_worker(void *arg)
{
    struct lab_case_job *j = arg;
    size_t slot = lab_slot_acquire(j->slot_mask, j->workers);
    struct lab_proc proc;
    lab_proc_slice(j->slab, slot, &proc);
    struct lab_inputs in = {
        .stdin_data = j->c->stdin_data,
        .stdin_len = strlen(j->c->stdin_data),
        .args = j->c->args,
        .n_args = j->c->n_args,
        .sanitize = j->source->sanitized,
        .timeout_ms = j->timeout_ms,
        .mem_mb = j->mem_mb,
    };
    lab_run_binary(j->dirs, j->source->binary, j->source->sanitized, &in, &proc);
    j->ran = true;
    j->proc = proc;
    j->proc.out = NULL;
    j->proc.err = NULL;
    if (proc.launch == LAB_LAUNCH_UNCONFINED) {
        lab_slot_release(j->slot_mask, slot);
        return false;
    }
    j->pass = lab_case_verdict(j->c, &proc, j->timeout_ms, j->diff,
                               sizeof(j->diff));
    if (j->source->sanitized)
        j->findings = lab_scan_sanitizer(proc.err, proc.err_len,
                                         j->first, sizeof(j->first));
    if (!j->pass) {
        size_t keep = proc.err_len < LAB_STDERR_HEAD
            ? proc.err_len : LAB_STDERR_HEAD;
        memcpy(j->err_head, proc.err, keep);
        j->err_head[keep] = '\0';
        j->proc.err = j->err_head;
        j->proc.err_len = keep;
        j->proc.err_cut = proc.err_cut || proc.err_len > LAB_STDERR_HEAD;
    }
    lab_slot_release(j->slot_mask, slot);
    return true;
}

static enum lab_check lab_collect_parallel_cases(const struct lab_case_job *jobs,
                                                 size_t n,
                                                 struct json_value *rows,
                                                 struct lab_tally *t)
{
    for (size_t i = 0; i < n; i++)
        if (jobs[i].ran && jobs[i].proc.launch == LAB_LAUNCH_UNCONFINED)
            return LAB_CHECK_UNCONFINED;
    for (size_t i = 0; i < n; i++) {
        const struct lab_case_job *j = &jobs[i];
        if (!lab_record_case_outcome(rows, j->c, &j->proc, j->pass, j->diff,
                                     j->findings, j->first, t))
            return LAB_CHECK_ALLOC;
    }
    return LAB_CHECK_RAN;
}

static enum lab_check lab_run_cases(struct lab_ctx *ctx, const struct lab_cases *cs,
                                    const struct lab_run_source *source, uint32_t timeout_ms,
                                    uint32_t mem_mb, struct json_value *rows,
                                    struct lab_tally *t)
{
    int workers = source->ok ? lab_case_workers(cs->n) : 1;
    if (workers <= 1 || cs->n > LAB_CASES_MAX)
        return lab_run_cases_seq(ctx, cs, source, timeout_ms, mem_mb, rows, t);
    (void)lab_pidns_available();
    struct lab_proc slab;
    if (!lab_proc_init_slab(&slab, (size_t)workers))
        return LAB_CHECK_ALLOC;
    struct lab_case_job *jobs = zcl_calloc(cs->n, sizeof(*jobs), "lab.jobs");
    if (!jobs) {
        lab_proc_free(&slab);
        return LAB_CHECK_ALLOC;
    }
    _Atomic uint32_t slot_mask = 0;
    void *ptrs[LAB_CASES_MAX];
    for (size_t i = 0; i < cs->n; i++) {
        jobs[i].dirs = &ctx->dirs;
        jobs[i].source = source;
        jobs[i].c = &cs->items[i];
        jobs[i].slab = &slab;
        jobs[i].slot_mask = &slot_mask;
        jobs[i].workers = workers;
        jobs[i].timeout_ms = timeout_ms;
        jobs[i].mem_mb = mem_mb;
        ptrs[i] = &jobs[i];
    }
    struct workpool wp;
    bool pool_ok = workpool_init(&wp, workers, cs->n, lab_case_worker);
    enum lab_check result = LAB_CHECK_RAN;
    if (pool_ok) {
        (void)workpool_run(&wp, ptrs, cs->n);
        workpool_destroy(&wp);
        result = lab_collect_parallel_cases(jobs, cs->n, rows, t);
    }
    lab_proc_free(&slab);
    free(jobs);
    return pool_ok ? result
                   : lab_run_cases_seq(ctx, cs, source, timeout_ms, mem_mb,
                                       rows, t);
}

static bool lab_build_test(struct json_value *d, const struct lab_ctx *ctx,
                           const struct lab_compile *comp, bool requested,
                           const struct lab_deps *deps,
                           const struct lab_tally *t, struct json_value *rows)
{
    return lab_head(d, ctx, "test", deps, comp) &&
           json_push_kv_int(d, "passed", (int64_t)t->passed) &&
           json_push_kv_int(d, "failed", (int64_t)t->failed) &&
           json_push_kv_int(d, "diffs_omitted", (int64_t)t->diffs_omitted) &&
           json_push_kv(d, "cases", rows) &&
           lab_tail(d, comp, requested, comp->ok, t->findings, t->first);
}

enum lab_check lab_cases_check_cases(const struct zcl_command_request *rq,
                               struct lab_ctx *ctx, const char *binary,
                               uint32_t timeout_ms, uint32_t mem_mb,
                               size_t *passed, size_t *failed,
                               struct lab_case_fail *fail,
                               const struct json_value *parsed)
{
    struct lab_cases cs;
    struct lab_run_source source = { .binary = binary, .ok = true };
    struct lab_tally t = { .diff_left = LAB_DIFF_TOTAL, .fail = fail };
    enum lab_check res = LAB_CHECK_NO_CASES;
    if (lab_cases_load(rq, &cs, parsed)) {
        res = lab_run_cases(ctx, &cs, &source, timeout_ms, mem_mb, NULL, &t);
        *passed = t.passed;
        *failed = t.failed;
    }
    lab_cases_free(&cs);
    return res;
}

struct lab_test_req {
    bool sanitize, fresh;
    uint32_t timeout_ms, mem_mb;
    struct lab_deps *deps; /* resolved; NULL when the request names none */
};

static void lab_test_execute(struct lab_ctx *ctx, const struct lab_cases *cs,
                             const struct lab_test_req *r,
                             struct zcl_command_reply *reply)
{
    struct lab_compile *comp = zcl_reply_alloc(reply, sizeof(*comp), "lab.compile");
    struct lab_tally t = { .diff_left = LAB_DIFF_TOTAL };
    struct json_value rows;
    json_init(&rows);
    json_set_array(&rows);
    lab_diagnostic_budget(&t, cs->n);
    if (!comp) {
        lab_fail(reply, "LAB_ALLOC", "run", "the lab could not allocate");
        return;
    }
    lab_compile_source(&ctx->dirs, &ctx->tc, &ctx->src, ctx->root, r->sanitize,
                       r->deps, comp);
    struct lab_run_source source = { .binary = comp->binary, .ok = comp->ok,
                                     .sanitized = comp->sanitized };
    enum lab_check result = comp->unconfined ? LAB_CHECK_UNCONFINED :
        lab_run_cases(ctx, cs, &source, r->timeout_ms, r->mem_mb, &rows, &t);
    if (result == LAB_CHECK_UNCONFINED)
        lab_unconfined(reply);
    else if (result == LAB_CHECK_ALLOC)
        lab_fail(reply, "LAB_ALLOC", "run", "the lab could not allocate case results");
    else if ((!lab_build_test(&reply->data, ctx, comp, r->sanitize, r->deps, &t, &rows) ||
              !lab_publish(ctx, reply)) && reply->status == ZCL_COMMAND_STATUS_PASSED)
        lab_fail(reply, "LAB_ALLOC", "serialize", "the receipt could not be built");
    lab_compile_cleanup(&ctx->dirs, ctx->root);
    json_free(&rows);
}

/* The integer members, the program pair and deps, each refusing in the
 * reply; an absent deps member (lab promote never sends one) resolves to
 * nothing. */
static bool lab_test_normalize(const struct zcl_command_request *request,
                               struct lab_test_req *r, const char **file,
                               const char **source,
                               struct zcl_command_reply *reply)
{
    bool ok = lab_in_uint(request, "timeout_ms", LAB_TIMEOUT_DEFAULT_MS,
                          LAB_TIMEOUT_MAX_MS, &r->timeout_ms) &&
              lab_in_uint(request, "mem_mb", LAB_MEM_DEFAULT_MB, LAB_MEM_MAX_MB,
                          &r->mem_mb);
    if (!lab_in_program(request, file, source, reply,
                        "usage: lab test <file.c> --cases=<json file or array>, "
                        "or source as input text instead of file"))
        return false;
    if (!ok) {
        lab_fail(reply, "LAB_BAD_INPUT", "normalize",
                 "timeout_ms is 1..60000, mem_mb 1..2048");
        return false;
    }
    return lab_deps_resolve(zcl_native_command_datadir(), lab_in_deps(request),
                            &r->deps, reply);
}

static bool lab_test_read(struct lab_ctx *ctx, const char *source,
                           const char *file, struct zcl_command_reply *reply)
{
    return source ? lab_ctx_read_inline(ctx, source, reply)
                  : lab_ctx_read(ctx, file, reply);
}

void lab_test_context(const struct zcl_command_request *request,
                            struct lab_ctx *ctx, struct zcl_command_reply *reply,
                            const struct json_value *parsed)
{
    struct lab_test_req r = { .sanitize = lab_in_bool(request, "sanitize", true),
                              .fresh = lab_in_bool(request, "fresh", false) };
    struct lab_cases cs;
    struct lab_ctx local;
    bool own_ctx = ctx == NULL;
    const char *file, *source;
    if (own_ctx)
        ctx = &local;
    if (!lab_test_normalize(request, &r, &file, &source, reply))
        return;
    if (!lab_cases_load(request, &cs, parsed)) {
        lab_fail(reply, "LAB_BAD_CASES", "normalize",
                 "cases is a JSON array of 1..256 objects with name, and "
                 "optional stdin, args, expect_stdout, expect_exit (0..255)");
        lab_cases_guidance(reply);
    } else if (!own_ctx || lab_test_read(ctx, source, file, reply)) {
        if (!lab_root_test(ctx, &cs, r.sanitize, r.timeout_ms, r.mem_mb, r.deps))
            lab_fail(reply, "LAB_ALLOC", "root", "the lab could not allocate");
        else if (r.fresh || !lab_cache_serve(ctx, reply)) {
            if (lab_ctx_prepare(ctx, reply)) {
                if (!lab_confinement_available())
                    lab_unconfined(reply);
                else
                    lab_test_execute(ctx, &cs, &r, reply);
            }
        }
        /* Preserve the document that supplied both the root and the run.
         * The request itself owns a directly supplied array. */
        if (ctx->case_doc_out && cs.arr == &cs.doc) {
            *ctx->case_doc_out = cs.doc;
            json_init(&cs.doc);
        }
        if (own_ctx)
            lab_ctx_close(ctx);
    }
    lab_cases_free(&cs);
    lab_deps_free(r.deps);
}

enum lab_check lab_cases_check(const struct zcl_command_request *rq,
                               struct lab_ctx *ctx, const char *binary,
                               uint32_t timeout_ms, uint32_t mem_mb,
                               size_t *passed, size_t *failed,
                               struct lab_case_fail *fail)
{
    return lab_cases_check_cases(rq, ctx, binary, timeout_ms, mem_mb,
                                 passed, failed, fail, NULL);
}

void zcl_native_handle_lab_test(const struct zcl_command_request *request,
                                struct zcl_command_reply *reply)
{
    lab_test_context(request, NULL, reply, NULL);
}
