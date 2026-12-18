/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: The one-file lab: lab.run, lab.test and lab.show against the
 * fixtures in tests/fixtures/lab. A host that cannot confine a child (no
 * Landlock or seccomp) is asserted to refuse with LAB_UNCONFINED; it is never
 * skipped and the program is never run unconfined. */

#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "command/app_toolchain.h"
#include "command/lab.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "util/file_tree_ops.h"
#include "platform/os_sandbox.h"
#include "platform/resident_launch.h"
#include "platform/process_lifecycle.h"
#include "command/lab_exec.h"
#include "sha3/sha3.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define LT_FIX "tests/fixtures/lab/"

typedef void (*lt_handler)(const struct zcl_command_request *,
                           struct zcl_command_reply *);

static char g_lt_dir[512];

static bool lt_open(void)
{
    test_fmt_tmpdir(g_lt_dir, sizeof(g_lt_dir), "lab", "state");
    if (!test_ensure_tmproot() ||
        (mkdir(g_lt_dir, 0700) != 0 && errno != EEXIST))
        return false;
    return setenv("Z23_LAB_DIR", g_lt_dir, 1) == 0;
}

static void lt_close(void)
{
    (void)zcl_tree_remove(g_lt_dir);
    (void)unsetenv("Z23_LAB_DIR");
}

static bool lt_call(lt_handler handler, const char *input_json,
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

static const struct json_value *lt_at(const struct json_value *root,
                                      const char *a, const char *b)
{
    const struct json_value *x = json_get(root, a);
    return x && b ? json_get(x, b) : x;
}

static bool lt_streq(const struct json_value *v, const char *want)
{
    return v && v->type == JSON_STR && strcmp(json_get_str(v), want) == 0;
}

static int64_t lt_int(const struct json_value *root, const char *a,
                      const char *b)
{
    const struct json_value *v = lt_at(root, a, b);
    return v && v->type == JSON_INT ? json_get_int(v) : -9999;
}

static bool lt_flag(const struct json_value *root, const char *a, const char *b)
{
    const struct json_value *v = lt_at(root, a, b);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static bool lt_has(const struct json_value *root, const char *a, const char *b,
                   const char *needle)
{
    const struct json_value *v = lt_at(root, a, b);
    return v && v->type == JSON_STR && strstr(json_get_str(v), needle) != NULL;
}

static bool lt_failed_with(const struct zcl_command_reply *r, const char *code)
{
    return r->status == ZCL_COMMAND_STATUS_FAILED &&
           strcmp(r->error.code, code) == 0;
}

/* One run request for a fixture; extra is a JSON member list or "". */
static bool lt_run(const char *fixture, const char *extra,
                   struct zcl_command_reply *reply)
{
    char input[1024];
    (void)snprintf(input, sizeof(input), "{\"file\":\"" LT_FIX "%s\"%s%s}",
                   fixture, extra[0] ? "," : "", extra);
    return lt_call(zcl_native_handle_lab_run, input, "zcl.lab_run.v1", reply);
}

/* On a host that cannot confine, the only legal answer is the refusal. */
static bool lt_refused_or_ok(const struct zcl_command_reply *r)
{
    if (lab_confinement_available())
        return r->status == ZCL_COMMAND_STATUS_PASSED;
    return lt_failed_with(r, "LAB_UNCONFINED");
}

static int test_lab_hello(void)
{
    int failures = 0;
    TEST("lab run: hello compiles and runs confined, stdout and exit 0") {
        struct zcl_command_reply r;
        ASSERT(lt_run("hello.c", "", &r));
        ASSERT(lt_refused_or_ok(&r));
        if (lab_confinement_available()) {
            ASSERT(lt_flag(&r.data, "compile", "ok"));
            ASSERT(lt_flag(&r.data, "run", "ran"));
            ASSERT_EQ(lt_int(&r.data, "run", "exit_code"), 0);
            ASSERT_EQ(lt_int(&r.data, "run", "signal"), 0);
            ASSERT(lt_streq(lt_at(&r.data, "run", "stdout"), "hello, lab\n"));
            ASSERT(lt_streq(lt_at(&r.data, "confinement", "network"), "denied"));
            ASSERT(lt_flag(&r.data, "confinement", "landlock"));
            ASSERT(lt_flag(&r.data, "confinement", "seccomp"));
            ASSERT(lt_flag(&r.data, "confinement", "pidns") == lab_pidns_available());
            ASSERT(!lt_flag(&r.data, "cache", "hit"));
            ASSERT_EQ(strlen(json_get_str(json_get(&r.data, "root"))), LAB_ROOT_HEX);
        }
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_link_error(void)
{
    int failures = 0;
    TEST("lab run: source-located linker errors have structured diagnostics") {
        char path[600], input[1024];
        struct zcl_command_reply r;
        ASSERT(snprintf(path, sizeof(path), "%s/missing-link.c", g_lt_dir) > 0);
        FILE *f = fopen(path, "wb");
        ASSERT(f != NULL);
        ASSERT(fputs("extern int missing_helper(void);\n"
                     "int main(void) { return missing_helper(); }\n", f) >= 0);
        ASSERT_EQ(fclose(f), 0);
        ASSERT(snprintf(input, sizeof(input), "{\"file\":\"%s\",\"compile_only\":true}",
                        path) > 0);
        ASSERT(lt_call(zcl_native_handle_lab_run, input, "zcl.lab_run.v1", &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(!lt_flag(&r.data, "compile", "ok"));
        if (lt_has(&r.data, "compile", "raw_tail", ":(.text+") &&
            lt_has(&r.data, "compile", "raw_tail", "undefined reference to")) {
            const struct json_value *diag = lt_at(&r.data, "compile", "diagnostics");
            ASSERT(diag && diag->num_children > 0);
            ASSERT_EQ(lt_int(&diag->children[0], "line", NULL), 2);
            ASSERT_EQ(lt_int(&diag->children[0], "col", NULL), 0);
            ASSERT(lt_streq(json_get(&diag->children[0], "severity"), "error"));
            ASSERT(lt_has(&diag->children[0], "message", NULL, "missing_helper"));
            ASSERT(lt_has(&diag->children[0], "message", NULL, "undefined reference to"));
        }
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}


static int test_lab_sanitizer_identifier(void)
{
    int failures = 0;
    TEST("lab compile: source identifier does not trigger sanitizer retry") {
        struct zcl_command_reply probe;
        ASSERT(lt_run("hello.c", "", &probe));
        ASSERT(lt_refused_or_ok(&probe));
        bool sanitizer_available = lt_flag(&probe.data, "sanitizer", "enabled");
        zcl_command_reply_free(&probe);
        char path[600], input[1024];
        struct zcl_command_reply r;
        ASSERT(snprintf(path, sizeof(path), "%s/sanitize-source.c", g_lt_dir) > 0);
        FILE *f = fopen(path, "wb");
        ASSERT(f != NULL);
        ASSERT(fputs("int main(void) { return sanitize_value; }\n", f) >= 0);
        ASSERT_EQ(fclose(f), 0);
        ASSERT(snprintf(input, sizeof(input),
                        "{\"file\":\"%s\",\"compile_only\":true,\"fresh\":true}", path) > 0);
        size_t before = lab_compile_count();
        ASSERT(lt_call(zcl_native_handle_lab_run, input, "zcl.lab_run.v1", &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(!lt_flag(&r.data, "compile", "ok"));
        if (sanitizer_available)
            ASSERT_EQ(lab_compile_count(), before + 1);
        else
            ASSERT(lab_compile_count() == before + 1 || lab_compile_count() == before + 2);
        const struct json_value *diag = lt_at(&r.data, "compile", "diagnostics");
        ASSERT(diag && diag->num_children > 0);
        ASSERT(lt_has(&diag->children[0], "message", NULL, "sanitize_value"));
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}


static int test_lab_compile_error(void)
{
    int failures = 0;
    TEST("lab run: a compile error is parsed to line, column and severity") {
        struct zcl_command_reply r;
        const char *extra = "\"compile_only\":true,\"stdin\":\"hello\\n\","
                            "\"args\":[\"two words\",\"quoted\\\"arg\"]";
        ASSERT(lt_run("compile_error.c", extra, &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(!lt_flag(&r.data, "compile", "ok"));
        ASSERT(!lt_flag(&r.data, "run", "ran"));
        const struct json_value *diag = lt_at(&r.data, "compile", "diagnostics");
        ASSERT(diag && diag->num_children >= 1);
        ASSERT_EQ(lt_int(&diag->children[0], "line", NULL), 4);
        ASSERT_EQ(lt_int(&diag->children[0], "col", NULL), 12);
        ASSERT(lt_streq(json_get(&diag->children[0], "severity"), "error"));
        ASSERT(lt_has(&diag->children[0], "message", NULL, "undefined_symbol"));
        ASSERT(lt_has(&r.data, "compile", "raw_tail", "compile_error.c:4:12"));
        ASSERT_EQ(r.next_count, 0);
        ASSERT(lt_has(&r.data, "next_action", NULL, "Fix the source"));
        zcl_command_reply_free(&r);
        ASSERT(lt_run("compile_error.c", extra, &r));
        ASSERT(lt_flag(&r.data, "cache", "hit"));
        ASSERT_EQ(r.next_count, 0);
        ASSERT(lt_has(&r.data, "next_action", NULL, "repeat your lab run command"));
        zcl_command_reply_free(&r);
        char large[700];
        ASSERT(snprintf(large, sizeof(large),
                        "\"compile_only\":true,\"stdin\":\"%0600d\"", 0) > 0);
        ASSERT(lt_run("compile_error.c", large, &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(!lt_flag(&r.data, "compile", "ok"));
        ASSERT_EQ(r.next_count, 0);
        ASSERT(lt_has(&r.data, "next_action", NULL, "Fix the source"));
        zcl_command_reply_free(&r);
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(reg, "lab.run", NULL);
        ASSERT(spec);
        struct zcl_command_context ctx = {
            .registry = reg, .granted_capabilities = ~(uint64_t)0,
            .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
        };
        struct json_value input, envelope;
        json_init(&input);
        json_init(&envelope);
        const char *request = "{\"file\":\"" LT_FIX "compile_error.c\",\"compile_only\":true}";
        ASSERT(json_read(&input, request, strlen(request)));
        char output[8192];
        enum zcl_command_exit code;
        size_t n = zcl_command_registry_execute_json(reg, spec, &ctx, &input,
            false, spec->path, "normal", 0, 0, NULL, output, sizeof(output), &code);
        ASSERT(n > 0 && n < sizeof(output));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&envelope, output, n));
        ASSERT(lt_flag(&envelope, "ok", NULL));
        ASSERT(lt_has(&envelope, "data", "next_action", "Fix the source"));
        json_free(&envelope);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_exit_and_stderr(void)
{
    int failures = 0;
    TEST("lab run: a nonzero exit and stderr are reported as they happened") {
        struct zcl_command_reply r;
        ASSERT(lt_run("exit3.c", "", &r));
        ASSERT(lt_refused_or_ok(&r));
        if (lab_confinement_available()) {
            ASSERT_EQ(lt_int(&r.data, "run", "exit_code"), 3);
            ASSERT(lt_streq(lt_at(&r.data, "run", "stderr"), "about to fail\n"));
            ASSERT(!lt_flag(&r.data, "run", "timed_out"));
        }
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_crash(void)
{
    int failures = 0;
    TEST("lab run: a crash reports the signal; a sanitized crash reports a finding") {
        struct zcl_command_reply r;
        ASSERT(lt_run("crash.c", "\"sanitize\":false", &r));
        ASSERT(lt_refused_or_ok(&r));
        if (lab_confinement_available()) {
            ASSERT_EQ(lt_int(&r.data, "run", "signal"), SIGSEGV);
            ASSERT(lt_streq(lt_at(&r.data, "run", "signal_name"), "SIGSEGV"));
            ASSERT(lt_streq(lt_at(&r.data, "sanitizer", "status"), "disabled"));
        }
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

/* Sanitizers present: findings are counted. Absent: the state is reported. */
static bool lt_sanitizer_state_ok(const struct json_value *data,
                                  const char *needle)
{
    if (lt_flag(data, "sanitizer", "enabled"))
        return lt_int(data, "sanitizer", "findings") >= 1 &&
               lt_has(data, "sanitizer", "first", needle);
    return lt_streq(lt_at(data, "sanitizer", "status"), "unavailable") &&
           lt_int(data, "sanitizer", "findings") == 0;
}

static int test_lab_sanitizers(void)
{
    int failures = 0;
    TEST("lab run: UBSan and ASan findings are counted, or unavailability is reported") {
        struct zcl_command_reply ub, asan;
        ASSERT(lt_run("ub.c", "", &ub));
        ASSERT(lt_run("crash.c", "", &asan));
        ASSERT(lt_refused_or_ok(&ub));
        ASSERT(lt_refused_or_ok(&asan));
        if (lab_confinement_available()) {
            ASSERT(lt_sanitizer_state_ok(&ub.data, "signed integer overflow"));
            ASSERT(lt_sanitizer_state_ok(&asan.data, "AddressSanitizer"));
        }
        zcl_command_reply_free(&ub);
        zcl_command_reply_free(&asan);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_timeout(void)
{
    int failures = 0;
    TEST("lab run: a spinning program is killed at timeout_ms") {
        struct zcl_command_reply r;
        ASSERT(lt_run("spin.c", "\"sanitize\":false,\"timeout_ms\":300", &r));
        ASSERT(lt_refused_or_ok(&r));
        if (lab_confinement_available()) {
            ASSERT(lt_flag(&r.data, "run", "timed_out"));
            ASSERT_EQ(lt_int(&r.data, "run", "signal"), SIGKILL);
        }
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_denials(void)
{
    int failures = 0;
    TEST("lab run: a socket is denied and writes outside the workdir fail") {
        struct zcl_command_reply sock, fs;
        struct stat st;
        char probe[512], args[640];
        (void)snprintf(probe, sizeof(probe), "%s/escape_probe", g_lt_dir);
        (void)snprintf(args, sizeof(args), "\"args\":[\"%s\"]", probe);
        (void)unlink(probe);
        ASSERT(lt_run("socket_probe.c", "\"sanitize\":false", &sock));
        ASSERT(lt_run("fs_probe.c", args, &fs));
        ASSERT(lt_refused_or_ok(&sock));
        ASSERT(lt_refused_or_ok(&fs));
        if (lab_confinement_available()) {
            ASSERT_EQ(lt_int(&sock.data, "run", "signal"), SIGSYS);
            ASSERT(lt_streq(lt_at(&sock.data, "run", "stdout"), ""));
            ASSERT(lt_streq(lt_at(&fs.data, "run", "stdout"),
                            "workdir=allowed\noutside_write=denied\n"
                            "outside_read=denied\n"));
            ASSERT(stat(probe, &st) != 0);
        }
        zcl_command_reply_free(&sock);
        zcl_command_reply_free(&fs);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_resource_caps(void)
{
    int failures = 0;
    TEST("lab run: a disk filler is killed at the workdir cap; a program that closes stdout still times out") {
        struct zcl_command_reply fill, spin;
        ASSERT(lt_run("fill_disk.c", "\"sanitize\":false", &fill));
        ASSERT(lt_run("close_and_spin.c", "\"sanitize\":false,\"timeout_ms\":300", &spin));
        ASSERT(lt_refused_or_ok(&fill));
        ASSERT(lt_refused_or_ok(&spin));
        if (lab_confinement_available()) {
            ASSERT(lt_flag(&fill.data, "run", "disk_exceeded"));
            ASSERT_EQ(lt_int(&fill.data, "run", "signal"), SIGKILL);
            ASSERT(!lt_has(&fill.data, "run", "stdout", "filled"));
            ASSERT(lt_flag(&spin.data, "run", "timed_out"));
        }
        zcl_command_reply_free(&fill);
        zcl_command_reply_free(&spin);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_stdin_args(void)
{
    int failures = 0;
    TEST("lab run: stdin and args reach the program") {
        struct zcl_command_reply r;
        ASSERT(lt_run("echo.c", "\"stdin\":\"line one\\nline two\\n\","
                                "\"args\":[\"a\",\"b c\"]", &r));
        ASSERT(lt_refused_or_ok(&r));
        if (lab_confinement_available()) {
            ASSERT(lt_streq(lt_at(&r.data, "run", "stdout"),
                            "args=2 [a] [b c]\nline one\nline two\n"));
            struct zcl_command_reply again;
            size_t runs = lab_run_count();
            ASSERT(lt_run("echo.c", "\"stdin\":\"changed\","
                                    "\"args\":[\"a\",\"b c\"]", &again));
            ASSERT_EQ(again.status, ZCL_COMMAND_STATUS_PASSED);
            ASSERT_EQ(lab_run_count(), runs + 1);
            ASSERT(!lt_flag(&again.data, "cache", "hit"));
            ASSERT(!lt_streq(json_get(&again.data, "root"),
                             json_get_str(json_get(&r.data, "root"))));
            ASSERT(lt_streq(lt_at(&again.data, "run", "stdout"),
                            "args=2 [a] [b c]\nchanged"));
            zcl_command_reply_free(&again);
        }
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static bool lt_archive_copy(const char *root, const char *base)
{
    struct lab_dirs source, archive;
    struct json_value saved;
    char dir[700];
    if (lab_dirs_resolve(&source) != LAB_OK ||
        snprintf(dir, sizeof(dir), "%s/receipts", base) <= 0 ||
        mkdir(base, 0700) != 0 || mkdir(dir, 0700) != 0)
        return false;
    memset(&archive, 0, sizeof(archive));
    if (snprintf(archive.receipts, sizeof(archive.receipts), "%s", dir) >=
        (int)sizeof(archive.receipts))
        return false;
    json_init(&saved);
    bool copied = lab_receipt_load(&source, root, &saved) &&
                  lab_receipt_store(&archive, root, &saved);
    json_free(&saved);
    return copied;
}

static bool lt_archive_clean(const char *base)
{
    static const char *const unused[] = { "cc", "run", "zcc" };
    char path[800];
    for (size_t i = 0; i < sizeof(unused) / sizeof(unused[0]); i++) {
        if (snprintf(path, sizeof(path), "%s/%s", base, unused[i]) <= 0 ||
            access(path, F_OK) == 0 || errno != ENOENT)
            return false;
    }
    return true;
}

static bool lt_replay_request(bool is_test, struct zcl_command_reply *reply)
{
    static const char input[] =
        "{\"file\":\"" LT_FIX "hello.c\",\"cases\":[{\"name\":\"hello\"}]}";
    return is_test ? lt_call(zcl_native_handle_lab_test, input, "zcl.lab_test.v1", reply)
                   : lt_run("hello.c", "\"compile_only\":true,\"timeout_ms\":4123", reply);
}

static bool lt_replay_same(const struct zcl_command_reply *again, const char *root,
                           size_t compiles, size_t runs, const char *base)
{
    return again->status == ZCL_COMMAND_STATUS_PASSED &&
           lt_flag(&again->data, "cache", "hit") &&
           lab_compile_count() == compiles && lab_run_count() == runs &&
           lt_streq(json_get(&again->data, "root"), root) && lt_archive_clean(base);
}


static bool lt_replay_archive(bool is_test)
{
    struct zcl_command_reply first, again;
    char base[600], root[LAB_ROOT_HEX + 1];
    bool ok = false, switched = false;
    if (is_test && !lab_confinement_available())
        return true; /* This host cannot produce a test receipt. */
    if (!lt_replay_request(is_test, &first))
        return false;
    if (first.status != ZCL_COMMAND_STATUS_PASSED || !json_get(&first.data, "root"))
        goto done;
    snprintf(root, sizeof(root), "%s", json_get_str(json_get(&first.data, "root")));
    if (snprintf(base, sizeof(base), "%s/replay-%s", g_lt_dir, is_test ? "test" : "run") <= 0 ||
        !lt_archive_copy(root, base) || setenv("Z23_LAB_DIR", base, 1) != 0)
        goto done;
    switched = true;
    size_t compiles = lab_compile_count(), runs = lab_run_count();
    if (!lt_replay_request(is_test, &again))
        goto done;
    ok = lt_replay_same(&again, root, compiles, runs, base);
    zcl_command_reply_free(&again);
done:
    if (switched) (void)setenv("Z23_LAB_DIR", g_lt_dir, 1);
    zcl_command_reply_free(&first);
    return ok;
}


static int test_lab_replay_archive(void)
{
    int failures = 0;
    TEST("lab run replays a receipt without creating build directories") {
        ASSERT(lt_replay_archive(false));
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_test_replay_archive(void)
{
    int failures = 0;
    TEST("lab test replays a receipt without creating build directories") {
        ASSERT(lt_replay_archive(true));
        PASS();
    } _test_next:;
    return failures;
}


static int test_lab_blocked_state(void)
{
    int failures = 0;
    TEST("lab run refuses a file in the compiler directory before caching") {
        char base[600], path[700];
        struct zcl_command_reply r;
        ASSERT(snprintf(base, sizeof(base), "%s/blocked-state", g_lt_dir) > 0);
        ASSERT_EQ(mkdir(base, 0700), 0);
        ASSERT(snprintf(path, sizeof(path), "%s/cc", base) > 0);
        FILE *f = fopen(path, "wb");
        ASSERT(f != NULL);
        ASSERT_EQ(fclose(f), 0);
        ASSERT_EQ(setenv("Z23_LAB_DIR", base, 1), 0);
        size_t compiles = lab_compile_count();
        ASSERT(lt_run("hello.c", "\"compile_only\":true,\"timeout_ms\":4181", &r));
        ASSERT(lt_failed_with(&r, "LAB_STATE"));
        ASSERT_EQ(lab_compile_count(), compiles);
        zcl_command_reply_free(&r);
        ASSERT_EQ(unlink(path), 0);
        ASSERT(lt_run("hello.c", "\"compile_only\":true,\"timeout_ms\":4181", &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(lt_flag(&r.data, "compile", "ok"));
        ASSERT(!lt_flag(&r.data, "cache", "hit"));
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    (void)setenv("Z23_LAB_DIR", g_lt_dir, 1);
    return failures;
}

static int test_lab_old_state_receipt(void)
{
    int failures = 0;
    TEST("lab retries an old compile-directory failure receipt") {
        char base[600], root[LAB_ROOT_HEX + 1], compiler[LAB_ROOT_HEX + 1], input[256];
        struct zcl_command_reply r, shown;
        struct lab_dirs dirs;
        struct json_value receipt, compile;
        ASSERT(snprintf(base, sizeof(base), "%s/old-state", g_lt_dir) > 0);
        ASSERT_EQ(mkdir(base, 0700), 0);
        ASSERT_EQ(setenv("Z23_LAB_DIR", base, 1), 0);
        ASSERT(lt_run("hello.c", "\"compile_only\":true,\"timeout_ms\":4182", &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(lt_flag(&r.data, "compile", "ok"));
        snprintf(root, sizeof(root), "%s", json_get_str(json_get(&r.data, "root")));
        snprintf(compiler, sizeof(compiler), "%s", json_get_str(json_get(&r.data, "compiler_id")));
        zcl_command_reply_free(&r);
        ASSERT_EQ(lab_dirs_resolve(&dirs), LAB_OK);
        json_init(&receipt);
        json_init(&compile);
        json_set_object(&receipt);
        json_set_object(&compile);
        ASSERT(json_push_kv_str(&receipt, "compiler_id", compiler));
        ASSERT(json_push_kv_bool(&compile, "ok", false));
        ASSERT(json_push_kv_str(&compile, "detail", "compile directory failed"));
        ASSERT(json_push_kv(&receipt, "compile", &compile));
        ASSERT(lab_receipt_store(&dirs, root, &receipt));
        json_free(&compile);
        json_free(&receipt);
        snprintf(input, sizeof(input), "{\"root\":\"%s\"}", root);
        ASSERT(lt_call(zcl_native_handle_lab_show, input, "zcl.lab_show.v1", &shown));
        ASSERT(lt_has(lt_at(&shown.data, "receipt", "compile"), "detail", NULL,
                      "compile directory failed"));
        zcl_command_reply_free(&shown);
        size_t compiles = lab_compile_count();
        ASSERT(lt_run("hello.c", "\"compile_only\":true,\"timeout_ms\":4182", &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(lt_flag(&r.data, "compile", "ok"));
        ASSERT(!lt_flag(&r.data, "cache", "hit"));
        ASSERT_EQ(lab_compile_count(), compiles + 1);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    (void)setenv("Z23_LAB_DIR", g_lt_dir, 1);
    return failures;
}


static bool lt_receipt_block(bool is_test, bool late)
{
    struct zcl_command_reply r;
    char path[LAB_PATH + 64], root[LAB_ROOT_HEX + 1];
    struct lab_dirs dirs;
    if (is_test && !lab_confinement_available())
        return true;
    if (!lt_replay_request(is_test, &r))
        return false;
    if (r.status != ZCL_COMMAND_STATUS_PASSED || !json_get(&r.data, "root")) {
        zcl_command_reply_free(&r);
        return false;
    }
    snprintf(root, sizeof(root), "%s", json_get_str(json_get(&r.data, "root")));
    zcl_command_reply_free(&r);
    if (lab_dirs_resolve(&dirs) != LAB_OK ||
        snprintf(path, sizeof(path), "%s/%s.json", dirs.receipts, root) >= (int)sizeof(path))
        return false;
    if (unlink(path) != 0)
        return false;
    if (late) {
        size_t n = strlen(path);
        if (snprintf(path + n, sizeof(path) - n, ".%ld.tmp", (long)getpid()) >=
            (int)(sizeof(path) - n))
            return false;
    }
    if (mkdir(path, 0700) != 0)
        return false;
    bool called = lt_replay_request(is_test, &r);
    bool refused = called && lt_failed_with(&r, "LAB_RECEIPT_STORE");
    if (called) zcl_command_reply_free(&r);
    bool removed = rmdir(path) == 0;
    return refused && removed;
}

static int test_lab_receipt_store_run(void)
{
    int failures = 0;
    TEST("lab run refuses an unavailable receipt destination") {
        ASSERT(lt_receipt_block(false, false));
        ASSERT(lt_receipt_block(false, true));
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_receipt_store_test(void)
{
    int failures = 0;
    TEST("lab test refuses a failed atomic receipt write") {
        ASSERT(lt_receipt_block(true, true));
        PASS();
    } _test_next:;
    return failures;
}


static bool lt_named_file(const char *path)
{
    FILE *f = fopen(path, "wb");
    bool ok = f && fputs("#include <stdio.h>\nint main(void) { puts(__FILE__); return 0; }\n", f) >= 0;
    if (f) ok = fclose(f) == 0 && ok;
    return ok;
}

static bool lt_named_setup(const char *label, char first[600], char second[600], char moved[600])
{
    char dir[600], sub[600];
    return snprintf(dir, sizeof(dir), "%s/named-%s", g_lt_dir, label) > 0 &&
           mkdir(dir, 0700) == 0 &&
           snprintf(sub, sizeof(sub), "%s/moved", dir) > 0 && mkdir(sub, 0700) == 0 &&
           snprintf(first, 600, "%s/first.c", dir) > 0 &&
           snprintf(second, 600, "%s/second.c", dir) > 0 &&
           snprintf(moved, 600, "%s/first.c", sub) > 0 &&
           lt_named_file(first) && lt_named_file(second) && lt_named_file(moved);
}

static bool lt_named_call(const char *file, bool test, struct zcl_command_reply *r)
{
    char input[1024];
    int n = snprintf(input, sizeof(input), "{\"file\":\"%s\"%s}", file,
                     test ? ",\"cases\":[{\"name\":\"file\","
                            "\"expect_stdout\":\"first.c\\n\"}]" : "");
    return n > 0 && (size_t)n < sizeof(input) &&
           lt_call(test ? zcl_native_handle_lab_test : zcl_native_handle_lab_run,
                   input, test ? "zcl.lab_test.v1" : "zcl.lab_run.v1", r);
}

static int test_lab_named_run(void)
{
    int failures = 0;
    TEST("lab run cache distinguishes effective source basenames") {
        char first[600], second[600], moved[600], root[LAB_ROOT_HEX + 1];
        struct zcl_command_reply r;
        ASSERT(lt_named_setup("run", first, second, moved));
        ASSERT(lt_named_call(first, false, &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(lt_streq(lt_at(&r.data, "run", "stdout"), "first.c\n"));
        snprintf(root, sizeof(root), "%s", json_get_str(json_get(&r.data, "root")));
        zcl_command_reply_free(&r);
        ASSERT(lt_named_call(second, false, &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(lt_streq(lt_at(&r.data, "run", "stdout"), "second.c\n"));
        ASSERT(!lt_streq(json_get(&r.data, "root"), root));
        zcl_command_reply_free(&r);
        ASSERT(lt_named_call(moved, false, &r));
        ASSERT(lt_flag(&r.data, "cache", "hit"));
        ASSERT(lt_streq(json_get(&r.data, "root"), root));
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_named_test(void)
{
    int failures = 0;
    TEST("lab test cache distinguishes effective source basenames") {
        char first[600], second[600], moved[600], root[LAB_ROOT_HEX + 1];
        struct zcl_command_reply r;
        ASSERT(lt_named_setup("test", first, second, moved));
        ASSERT(lt_named_call(first, true, &r));
        if (!lab_confinement_available()) {
            ASSERT(lt_failed_with(&r, "LAB_UNCONFINED"));
            zcl_command_reply_free(&r);
            PASS();
        }
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(lt_int(&r.data, "failed", NULL), 0);
        snprintf(root, sizeof(root), "%s", json_get_str(json_get(&r.data, "root")));
        zcl_command_reply_free(&r);
        ASSERT(lt_named_call(second, true, &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(lt_int(&r.data, "failed", NULL), 1);
        ASSERT(!lt_streq(json_get(&r.data, "root"), root));
        zcl_command_reply_free(&r);
        ASSERT(lt_named_call(moved, true, &r));
        ASSERT(lt_flag(&r.data, "cache", "hit"));
        ASSERT(lt_streq(json_get(&r.data, "root"), root));
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}


/* Roots captured with the signed pre-change CLI for lt_named_file's exact bytes
 * and lt_named_call's default run/test inputs (golden-{run,test}.json). */
static bool lt_legacy_hash(const char *file, bool test, char root[LAB_ROOT_HEX + 1])
{
    (void)file;
    const char *value = test
        ? "5f41ad26f80238e4cd92ea5266c41beeaff0c6b3e732dbe24f3dff431acb3ceec01874f6d3e9677e32c74a97234ed3cd3824c96cee1821765cb9a4e50fae2d3e"
        : "0daf2538e1151fa16982bfd9eeb2f4d3cc4efab5404915119f85d21ac3475e51c495fb0b714361ea1601c61bf6400848c7ce432585fabebff4390d8a61bb828d";
    snprintf(root, LAB_ROOT_HEX + 1, "%s", value);
    return true;
}


static bool lt_legacy_copy(const struct lab_dirs *dirs, const char *from, const char *root,
                           bool omit_file)
{
    struct json_value source, copy;
    json_init(&source);
    json_init(&copy);
    json_set_object(&copy);
    bool ok = lab_receipt_load(dirs, from, &source);
    for (size_t i = 0; ok && i < source.num_children; i++) {
        const char *key = source.keys[i];
        if (omit_file && strcmp(key, "file") == 0)
            continue;
        ok = strcmp(key, "root") == 0 ? json_push_kv_str(&copy, key, root)
                                      : json_push_kv(&copy, key, &source.children[i]);
    }
    ok = ok && lab_receipt_store(dirs, root, &copy);
    json_free(&source);
    json_free(&copy);
    return ok;
}

static bool lt_legacy_seed(bool test, char first[600], char second[600], char moved[600],
                           char legacy[LAB_ROOT_HEX + 1], struct lab_dirs *dirs)
{
    char named[LAB_ROOT_HEX + 1], path[LAB_PATH + 24];
    struct zcl_command_reply r;
    if (!lt_named_setup(test ? "legacy-test" : "legacy-run", first, second, moved) ||
        !lt_named_call(first, test, &r))
        return false;
    bool ok = r.status == ZCL_COMMAND_STATUS_PASSED && json_get(&r.data, "root");
    snprintf(named, sizeof(named), "%s", ok ? json_get_str(json_get(&r.data, "root")) : "");
    zcl_command_reply_free(&r);
    return ok && lab_dirs_resolve(dirs) == LAB_OK && lt_legacy_hash(first, test, legacy) &&
           lt_legacy_copy(dirs, named, legacy, false) &&
           snprintf(path, sizeof(path), "%s/%s.json", dirs->receipts, named) < (int)sizeof(path) &&
           unlink(path) == 0;
}

static bool lt_legacy_show(const char *root)
{
    char input[256];
    struct zcl_command_reply r;
    snprintf(input, sizeof(input), "{\"root\":\"%s\"}", root);
    if (!lt_call(zcl_native_handle_lab_show, input, "zcl.lab_show.v1", &r))
        return false;
    bool ok = r.status == ZCL_COMMAND_STATUS_PASSED && lt_streq(json_get(&r.data, "root"), root);
    zcl_command_reply_free(&r);
    return ok;
}

static bool lt_legacy_probe(const char *file, bool test, const char *root, bool different)
{
    struct zcl_command_reply r;
    if (!lt_named_call(file, test, &r))
        return false;
    bool ok = r.status == ZCL_COMMAND_STATUS_PASSED &&
              (root ? lt_flag(&r.data, "cache", "hit") && lt_streq(json_get(&r.data, "root"), root)
                    : !lt_flag(&r.data, "cache", "hit"));
    if (ok && different)
        ok = test ? lt_int(&r.data, "failed", NULL) == 1
                  : lt_streq(lt_at(&r.data, "run", "stdout"), "second.c\n");
    zcl_command_reply_free(&r);
    return ok;
}

static bool lt_legacy_replay(bool test)
{
    char first[600], second[600], moved[600], legacy[LAB_ROOT_HEX + 1], state[600];
    struct lab_dirs dirs;
    if (!lab_confinement_available())
        return true;
    if (snprintf(state, sizeof(state), "%s/legacy-state-%s", g_lt_dir, test ? "test" : "run") <= 0 ||
        mkdir(state, 0700) != 0 || setenv("Z23_LAB_DIR", state, 1) != 0)
        return false;
    bool ok = lt_legacy_seed(test, first, second, moved, legacy, &dirs) &&
           lt_legacy_show(legacy) && lt_legacy_probe(moved, test, legacy, false) &&
           lt_legacy_probe(second, test, NULL, true) &&
           lt_legacy_copy(&dirs, legacy, legacy, true) &&
           lt_legacy_probe(first, test, NULL, false);
    (void)setenv("Z23_LAB_DIR", g_lt_dir, 1);
    return ok;
}


static int test_lab_legacy_named_run(void)
{
    int failures = 0;
    TEST("lab run replays only unambiguous matching legacy source names") {
        ASSERT(lt_legacy_replay(false));
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_legacy_named_test(void)
{
    int failures = 0;
    TEST("lab test replays only unambiguous matching legacy source names") {
        ASSERT(lt_legacy_replay(true));
        PASS();
    } _test_next:;
    return failures;
}


static int test_lab_cache(void)
{
    int failures = 0;
    TEST("lab run: an identical request is served from the stored receipt") {
        struct zcl_command_reply a, b, c, shown;
        char input[256];
        ASSERT(lt_run("hello.c", "\"timeout_ms\":4000", &a));
        ASSERT(lt_refused_or_ok(&a));
        if (lab_confinement_available()) {
            size_t compiles = lab_compile_count(), runs = lab_run_count();
            ASSERT(lt_run("hello.c", "\"timeout_ms\":4000", &b));
            ASSERT(lt_flag(&b.data, "cache", "hit"));
            ASSERT_EQ(lab_compile_count(), compiles);
            ASSERT_EQ(lab_run_count(), runs);
            ASSERT(lt_streq(json_get(&a.data, "root"), json_get_str(json_get(&b.data, "root"))));
            ASSERT_EQ(lt_int(&a.data, "run", "wall_us"), lt_int(&b.data, "run", "wall_us"));
            ASSERT(lt_run("hello.c", "\"timeout_ms\":4000,\"fresh\":true", &c));
            ASSERT(!lt_flag(&c.data, "cache", "hit"));
            ASSERT_EQ(lab_compile_count(), compiles + 1);
            ASSERT_EQ(lab_run_count(), runs + 1);
            (void)snprintf(input, sizeof(input), "{\"root\":\"%s\"}",
                           json_get_str(json_get(&a.data, "root")));
            ASSERT(lt_call(zcl_native_handle_lab_show, input, "zcl.lab_show.v1", &shown));
            ASSERT_EQ(shown.status, ZCL_COMMAND_STATUS_PASSED);
            ASSERT(lt_streq(lt_at(&shown.data, "receipt", "run") ?
                            json_get(lt_at(&shown.data, "receipt", "run"), "stdout") : NULL,
                            "hello, lab\n"));
            zcl_command_reply_free(&b);
            zcl_command_reply_free(&c);
            zcl_command_reply_free(&shown);
        }
        zcl_command_reply_free(&a);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_test_cases(void)
{
    int failures = 0;
    TEST("lab test: cases pass and fail with the first differing line") {
        struct zcl_command_reply r;
        ASSERT(lt_call(zcl_native_handle_lab_test,
                       "{\"file\":\"" LT_FIX "adder.c\",\"cases\":\"" LT_FIX
                       "adder_cases.json\"}", "zcl.lab_test.v1", &r));
        if (!lab_confinement_available()) {
            ASSERT(lt_failed_with(&r, "LAB_UNCONFINED"));
        } else {
            const struct json_value *cases = json_get(&r.data, "cases");
            ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
            ASSERT_EQ(lt_int(&r.data, "passed", NULL), 3);
            ASSERT_EQ(lt_int(&r.data, "failed", NULL), 1);
            ASSERT(cases && cases->num_children == 4);
            ASSERT(lt_flag(&cases->children[0], "pass", NULL));
            ASSERT(lt_streq(lt_at(&cases->children[0], "stderr_status", NULL),
                           "not_retained"));
            ASSERT(!lt_flag(&cases->children[2], "pass", NULL));
            ASSERT(lt_has(&cases->children[2], "diff", NULL,
                          "line 1: expected \"6\\n\" got \"5\\n\""));
            ASSERT_EQ(lt_int(&cases->children[3], "exit_code", NULL), 1);
            ASSERT(lt_flag(&cases->children[3], "pass", NULL));
        }
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_reverse_cases(void)
{
    int failures = 0;
    TEST("lab test: reverse fixture passes all five cases") {
        struct zcl_command_reply r;
        ASSERT(lt_call(zcl_native_handle_lab_test,
                       "{\"file\":\"" LT_FIX "rev.c\",\"cases\":\"" LT_FIX
                       "rev_cases.json\"}", "zcl.lab_test.v1", &r));
        if (!lab_confinement_available()) {
            ASSERT(lt_failed_with(&r, "LAB_UNCONFINED"));
        } else {
            ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
            ASSERT(lt_flag(&r.data, "compile", "ok"));
            ASSERT_EQ(lt_int(&r.data, "passed", NULL), 5);
            ASSERT_EQ(lt_int(&r.data, "failed", NULL), 0);
            ASSERT(lt_flag(&r.data, "confinement", "landlock"));
            ASSERT(lt_flag(&r.data, "confinement", "seccomp"));
            ASSERT(lt_flag(&r.data, "sanitizer", "enabled"));
            ASSERT_EQ(lt_int(&r.data, "sanitizer", "findings"), 0);
        }
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_test_inline_and_cache(void)
{
    int failures = 0;
    TEST("lab test: inline cases are accepted and the receipt is cached") {
        struct zcl_command_reply a, b;
        const char *input = "{\"file\":\"" LT_FIX "adder.c\",\"cases\":["
                            "{\"name\":\"sum\",\"stdin\":\"20 22\\n\","
                            "\"expect_stdout\":\"42\\n\"}]}";
        ASSERT(lt_call(zcl_native_handle_lab_test, input, "zcl.lab_test.v1", &a));
        if (lab_confinement_available()) {
            size_t compiles = lab_compile_count();
            ASSERT_EQ(lt_int(&a.data, "passed", NULL), 1);
            ASSERT(lt_call(zcl_native_handle_lab_test, input, "zcl.lab_test.v1", &b));
            ASSERT(lt_flag(&b.data, "cache", "hit"));
            ASSERT_EQ(lab_compile_count(), compiles);
            zcl_command_reply_free(&b);
        } else {
            ASSERT(lt_failed_with(&a, "LAB_UNCONFINED"));
        }
        zcl_command_reply_free(&a);
        PASS();
    } _test_next:;
    return failures;
}

static bool lt_stderr_input(struct json_value *input, size_t count, bool large)
{
    struct json_value cases;
    json_init(&cases);
    json_set_array(&cases);
    json_set_object(input);
    bool ok = json_push_kv_str(input, "file", LT_FIX "stderr_cases.c") &&
              json_push_kv_bool(input, "sanitize", false);
    for (size_t i = 0; ok && i < count; i++) {
        struct json_value row, args;
        char name[24];
        snprintf(name, sizeof(name), "case-%zu", i);
        json_init(&row);
        json_init(&args);
        json_set_object(&row);
        json_set_array(&args);
        struct json_value arg;
        json_init(&arg);
        json_set_str(&arg, large ? "l" : i == 0 ? "a" : "b");
        ok = json_push_back(&args, &arg) &&
             json_push_kv_str(&row, "name", name) &&
             json_push_kv(&row, "args", &args) && json_push_back(&cases, &row);
        json_free(&arg);
        json_free(&args);
        json_free(&row);
    }
    ok = ok && json_push_kv(input, "cases", &cases);
    json_free(&cases);
    return ok;
}

static bool lt_test_envelope(const struct json_value *input,
                              struct json_value *envelope)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(reg, "lab.test", NULL);
    if (!spec)
        return false;
    struct zcl_command_context ctx = {
        .registry = reg, .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    char output[65537];
    enum zcl_command_exit code;
    size_t n = zcl_command_registry_execute_json(reg, spec, &ctx, input,
        false, spec->path, "normal", 0, 0, NULL, output, sizeof(output), &code);
    if (n == 0 || n > 65536 || !json_read(envelope, output, n))
        return false;
    return lab_confinement_available()
        ? code == ZCL_COMMAND_EXIT_OK && lt_flag(envelope, "ok", NULL)
        : lt_streq(lt_at(envelope, "error", "code"), "LAB_UNCONFINED");
}

static int test_lab_test_stderr(void)
{
    int failures = 0;
    TEST("lab test: case stderr fits the registry envelope and replays without work") {
        const size_t counts[] = { 2, 1, 256 };
        for (size_t scenario = 0; scenario < 3; scenario++) {
            struct json_value input, first, replay;
            json_init(&input);
            json_init(&first);
            json_init(&replay);
            ASSERT(lt_stderr_input(&input, counts[scenario], scenario != 0));
            size_t runs_before = lab_run_count();
            ASSERT(lt_test_envelope(&input, &first));
            if (lab_confinement_available()) {
                const struct json_value *data = json_get(&first, "data");
                const struct json_value *rows = json_get(data, "cases");
                ASSERT(rows && rows->num_children == counts[scenario]);
                ASSERT_EQ(lt_int(data, "failed", NULL), (int64_t)counts[scenario]);
                ASSERT_EQ(lab_run_count(), runs_before + counts[scenario]);
                if (scenario == 0) {
                    ASSERT(lt_streq(lt_at(&rows->children[0], "stderr", NULL),
                                   "invalid record a at byte 17\n"));
                    ASSERT(lt_streq(lt_at(&rows->children[1], "stderr", NULL),
                                   "invalid record b at byte 17\n"));
                    ASSERT(lt_streq(lt_at(&rows->children[0], "stderr_status", NULL),
                                   "complete"));
                } else {
                    ASSERT(lt_has(&rows->children[0], "stderr", NULL, "\"\n\xef\xbf\xbd"));
                    ASSERT(lt_streq(lt_at(&rows->children[0], "stderr_status", NULL),
                                   "truncated"));
                    if (scenario == 2)
                        ASSERT(lt_streq(lt_at(&rows->children[255], "stderr_status", NULL),
                                       "omitted"));
                }
                size_t compiles = lab_compile_count(), runs = lab_run_count();
                ASSERT(lt_test_envelope(&input, &replay));
                ASSERT(lt_flag(json_get(&replay, "data"), "cache", "hit"));
                ASSERT_EQ(lab_compile_count(), compiles);
                ASSERT_EQ(lab_run_count(), runs);
                const struct json_value *again = lt_at(&replay, "data", "cases");
                ASSERT(again && again->num_children == rows->num_children);
                for (size_t i = 0; i < rows->num_children; i++) {
                    ASSERT(lt_streq(lt_at(&again->children[i], "stderr", NULL),
                        json_get_str(json_get(&rows->children[i], "stderr"))));
                    ASSERT(lt_streq(lt_at(&again->children[i], "stderr_status", NULL),
                        json_get_str(json_get(&rows->children[i], "stderr_status"))));
                }
            } else {
                ASSERT_EQ(lab_run_count(), runs_before);
            }
            json_free(&replay);
            json_free(&first);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_parallel_cases_deterministic(void)
{
    int failures = 0;
    struct zcl_command_reply r = {0};
    TEST("lab test: parallel case execution preserves exact order, diffs, stderr and atomic run count") {
        const char *input =
            "{\"source\":\"#include <stdio.h>\\n"
            "#include <stdlib.h>\\n"
            "int main(int argc, char **argv){\\n"
            "  int slow = argc > 2 ? atoi(argv[2]) : 0;\\n"
            "  volatile unsigned acc = 0;\\n"
            "  for (int i = 0; i < slow; i++) acc += (unsigned)i;\\n"
            "  const char *tag = argc > 1 ? argv[1] : \\\"none\\\";\\n"
            "  if (tag[0] == 'e') { fprintf(stderr, \\\"err-%s\\\\n\\\", tag); return 2; }\\n"
            "  printf(\\\"ok-%s\\\\n\\\", tag); return 0;\\n"
            "}\\n\","
            "\"cases\":["
            "{\"name\":\"c0\",\"args\":[\"p0\",\"0\"],\"expect_stdout\":\"ok-p0\\n\",\"expect_exit\":0},"
            "{\"name\":\"c1\",\"args\":[\"e1\",\"4000000\"],\"expect_stdout\":\"ok-e1\\n\",\"expect_exit\":0},"
            "{\"name\":\"c2\",\"args\":[\"p2\",\"0\"],\"expect_stdout\":\"ok-p2\\n\",\"expect_exit\":0},"
            "{\"name\":\"c3\",\"args\":[\"p3\",\"2000000\"],\"expect_stdout\":\"ok-p3\\n\",\"expect_exit\":0},"
            "{\"name\":\"c4\",\"args\":[\"e4\",\"0\"],\"expect_stdout\":\"ok-e4\\n\",\"expect_exit\":0},"
            "{\"name\":\"c5\",\"args\":[\"p5\",\"0\"],\"expect_stdout\":\"ok-p5\\n\",\"expect_exit\":0}"
            "],\"fresh\":true}";
        size_t runs_before = lab_run_count();
        ASSERT(lt_call(zcl_native_handle_lab_test, input, "zcl.lab_test.v1", &r));
        if (lab_confinement_available()) {
            ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
            ASSERT_EQ(lab_run_count(), runs_before + 6u);
            ASSERT_EQ(lt_int(&r.data, "passed", NULL), 4);
            ASSERT_EQ(lt_int(&r.data, "failed", NULL), 2);
            const struct json_value *rows = json_get(&r.data, "cases");
            ASSERT(rows && rows->type == JSON_ARR && rows->num_children == 6);
            static const char *const names[6] = { "c0", "c1", "c2", "c3", "c4", "c5" };
            static const bool want_pass[6] = { true, false, true, true, false, true };
            for (size_t i = 0; i < 6; i++) {
                ASSERT(lt_streq(lt_at(&rows->children[i], "name", NULL), names[i]));
                ASSERT_EQ(lt_flag(&rows->children[i], "pass", NULL), want_pass[i]);
            }
            ASSERT(lt_streq(lt_at(&rows->children[1], "stderr", NULL), "err-e1\n"));
            ASSERT(lt_streq(lt_at(&rows->children[4], "stderr", NULL), "err-e4\n"));
            ASSERT_EQ(lt_int(&rows->children[1], "exit_code", NULL), 2);
            ASSERT_EQ(lt_int(&rows->children[4], "exit_code", NULL), 2);
        } else {
            ASSERT(lt_failed_with(&r, "LAB_UNCONFINED"));
            ASSERT_EQ(lab_run_count(), runs_before);
        }
        PASS();
    } _test_next:;
    zcl_command_reply_free(&r);
    return failures;
}

static int test_lab_show_readonly(void)
{
    int failures = 0;
    TEST("lab.show reads receipts without creating build state") {
        char base[600], receipts[700], path[900], input[256], missing[600];
        struct zcl_command_reply r;
        ASSERT(snprintf(base, sizeof(base), "%s/archive", g_lt_dir) > 0);
        ASSERT(snprintf(receipts, sizeof(receipts), "%s/receipts", base) > 0);
        ASSERT_EQ(mkdir(base, 0700), 0);
        ASSERT_EQ(mkdir(receipts, 0700), 0);
        ASSERT(snprintf(path, sizeof(path), "%s/%0128d.json", receipts, 0) > 0);
        FILE *f = fopen(path, "wb");
        ASSERT(f != NULL);
        ASSERT(fputs("{\"answer\":42}", f) >= 0);
        ASSERT_EQ(fclose(f), 0);
        ASSERT(snprintf(input, sizeof(input), "{\"root\":\"%0128d\"}", 0) > 0);
        ASSERT_EQ(setenv("Z23_LAB_DIR", base, 1), 0);
        ASSERT(lt_call(zcl_native_handle_lab_show, input, "zcl.lab_show.v1", &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(lt_int(&r.data, "receipt", "answer"), 42);
        zcl_command_reply_free(&r);
        ASSERT(snprintf(path, sizeof(path), "%s/cc", base) > 0);
        ASSERT(access(path, F_OK) != 0 && errno == ENOENT);
        ASSERT(snprintf(path, sizeof(path), "%s/run", base) > 0);
        ASSERT(access(path, F_OK) != 0 && errno == ENOENT);
        ASSERT(snprintf(path, sizeof(path), "%s/zcc", base) > 0);
        ASSERT(access(path, F_OK) != 0 && errno == ENOENT);
        ASSERT(snprintf(missing, sizeof(missing), "%s/absent", g_lt_dir) > 0);
        ASSERT_EQ(setenv("Z23_LAB_DIR", missing, 1), 0);
        ASSERT(lt_call(zcl_native_handle_lab_show, input, "zcl.lab_show.v1", &r));
        ASSERT(lt_failed_with(&r, "LAB_NOT_FOUND"));
        zcl_command_reply_free(&r);
        ASSERT(access(missing, F_OK) != 0 && errno == ENOENT);
        PASS();
    } _test_next:;
    (void)setenv("Z23_LAB_DIR", g_lt_dir, 1);
    return failures;
}


static int test_lab_refusals(void)
{
    int failures = 0;
    TEST("lab: missing, non-C, symlinked and oversized sources and unknown roots are refused by name") {
        struct zcl_command_reply r;
        char path[600], input[700];
        FILE *f;
        ASSERT(lt_call(zcl_native_handle_lab_run, "{\"file\":\"nope/none.c\"}",
                       "zcl.lab_run.v1", &r));
        ASSERT(lt_failed_with(&r, "LAB_FILE_NOT_FOUND"));
        zcl_command_reply_free(&r);
        ASSERT(lt_call(zcl_native_handle_lab_run, "{\"file\":\"" LT_FIX "adder_cases.json\"}",
                       "zcl.lab_run.v1", &r));
        ASSERT(lt_failed_with(&r, "LAB_BAD_FILE"));
        zcl_command_reply_free(&r);
        ASSERT(lt_call(zcl_native_handle_lab_show, "{\"root\":\"abc\"}", "zcl.lab_show.v1", &r));
        ASSERT(lt_failed_with(&r, "LAB_BAD_ROOT"));
        zcl_command_reply_free(&r);
        (void)snprintf(input, sizeof(input), "{\"root\":\"%0128d\"}", 0);
        ASSERT(lt_call(zcl_native_handle_lab_show, input, "zcl.lab_show.v1", &r));
        ASSERT(lt_failed_with(&r, "LAB_NOT_FOUND"));
        zcl_command_reply_free(&r);
        (void)snprintf(path, sizeof(path), "%s/link.c", g_lt_dir);
        (void)unlink(path);
        ASSERT(symlink("hello.c", path) == 0);
        (void)snprintf(input, sizeof(input), "{\"file\":\"%s\"}", path);
        ASSERT(lt_call(zcl_native_handle_lab_run, input, "zcl.lab_run.v1", &r));
        ASSERT(lt_failed_with(&r, "LAB_BAD_FILE"));
        zcl_command_reply_free(&r);
        (void)snprintf(path, sizeof(path), "%s/big.c", g_lt_dir);
        f = fopen(path, "w");
        ASSERT(f != NULL);
        ASSERT(fseek(f, LAB_SRC_MAX, SEEK_SET) == 0 && fputc('\n', f) != EOF);
        ASSERT(fclose(f) == 0);
        (void)snprintf(input, sizeof(input), "{\"file\":\"%s\"}", path);
        ASSERT(lt_call(zcl_native_handle_lab_run, input, "zcl.lab_run.v1", &r));
        ASSERT(lt_failed_with(&r, "LAB_TOO_LARGE"));
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

/* Inline source: the program arrives as text in the request, not as a path,
 * so an assistant needs no file, checkout or worktree to get ground truth. */
static int test_lab_inline_source(void)
{
    int failures = 0;
    static const char hello[] =
        "{\"source\":\"#include <stdio.h>\\nint main(void) { puts(\\\"hi, inline\\\"); return 0; }\\n\"}";
    TEST("lab run: inline source compiles, runs confined and is cached by its bytes") {
        struct zcl_command_reply r;
        ASSERT(lt_call(zcl_native_handle_lab_run, hello, "zcl.lab_run.v1", &r));
        ASSERT(lt_refused_or_ok(&r));
        if (lab_confinement_available()) {
            ASSERT(lt_flag(&r.data, "compile", "ok"));
            ASSERT(lt_flag(&r.data, "run", "ran"));
            ASSERT(lt_streq(lt_at(&r.data, "run", "stdout"), "hi, inline\n"));
            ASSERT(lt_streq(json_get(&r.data, "file"), LAB_SOURCE_INLINE));
            ASSERT_EQ(strlen(json_get_str(json_get(&r.data, "root"))), LAB_ROOT_HEX);
            ASSERT(!lt_flag(&r.data, "cache", "hit"));
        }
        zcl_command_reply_free(&r);
        if (lab_confinement_available()) {
            size_t compiles = lab_compile_count();
            ASSERT(lt_call(zcl_native_handle_lab_run, hello, "zcl.lab_run.v1", &r));
            ASSERT(lt_flag(&r.data, "cache", "hit"));
            ASSERT_EQ(lab_compile_count(), compiles);
            zcl_command_reply_free(&r);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_inline_test_cases(void)
{
    int failures = 0;
    TEST("lab test: inline source runs its cases") {
        struct zcl_command_reply r;
        ASSERT(lt_call(zcl_native_handle_lab_test,
                       "{\"source\":\"#include <stdio.h>\\nint main(void) { puts(\\\"ok\\\"); return 0; }\\n\","
                       "\"cases\":[{\"name\":\"says ok\",\"expect_stdout\":\"ok\\n\"}]}",
                       "zcl.lab_test.v1", &r));
        ASSERT(lt_refused_or_ok(&r));
        if (lab_confinement_available())
            ASSERT_EQ(lt_int(&r.data, "passed", NULL), 1);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

/* Key membership over the spec's CSV, so `source` never matches
 * `include-source`. */
static bool lt_key_allowed(const struct zcl_command_spec *spec, const char *key)
{
    char csv[512], want[64];
    if (!spec || !spec->input_keys)
        return false;
    snprintf(csv, sizeof(csv), ",%s,", spec->input_keys);
    snprintf(want, sizeof(want), ",%s,", key);
    return strstr(csv, want) != NULL;
}

static int test_lab_inline_refusals(void)
{
    int failures = 0;
    TEST("lab: file and source are exclusive; an empty or oversized source is refused by name") {
        struct zcl_command_reply r;
        char *input = zcl_malloc(LAB_SRC_MAX + 64, "lab.inline.test");
        size_t compiles = lab_compile_count();
        /* The registry admits exactly what the handler accepts: a source of
         * LAB_SRC_MAX bytes reaches the handler, one more is refused there. */
        ASSERT_EQ(zcl_command_registry_input_str_max("source"), LAB_SRC_MAX);
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *run = zcl_command_registry_find(reg, "lab.run", NULL);
        const struct zcl_command_spec *test = zcl_command_registry_find(reg, "lab.test", NULL);
        const struct zcl_command_spec *promote = zcl_command_registry_find(reg, "lab.promote", NULL);
        ASSERT(run && test && promote);
        ASSERT(lt_key_allowed(run, "source"));
        ASSERT(lt_key_allowed(test, "source"));
        ASSERT(!lt_key_allowed(promote, "source"));
        ASSERT(input != NULL);
        if (input) {
            ASSERT(lt_call(zcl_native_handle_lab_run,
                           "{\"file\":\"" LT_FIX "hello.c\",\"source\":\"int main(void){return 0;}\"}",
                           "zcl.lab_run.v1", &r));
            ASSERT(lt_failed_with(&r, "LAB_BAD_INPUT"));
            zcl_command_reply_free(&r);
            ASSERT(lt_call(zcl_native_handle_lab_run, "{\"source\":\"\"}", "zcl.lab_run.v1", &r));
            ASSERT(lt_failed_with(&r, "LAB_BAD_INPUT"));
            zcl_command_reply_free(&r);
            ASSERT(lt_call(zcl_native_handle_lab_run, "{\"stdin\":\"x\"}", "zcl.lab_run.v1", &r));
            ASSERT(lt_failed_with(&r, "LAB_BAD_INPUT"));
            zcl_command_reply_free(&r);
            int n = snprintf(input, 32, "{\"source\":\"");
            memset(input + n, 'x', LAB_SRC_MAX + 1);
            snprintf(input + n + LAB_SRC_MAX + 1, 16, "\"}");
            ASSERT(lt_call(zcl_native_handle_lab_run, input, "zcl.lab_run.v1", &r));
            ASSERT(lt_failed_with(&r, "LAB_TOO_LARGE"));
            zcl_command_reply_free(&r);
            ASSERT_EQ(lab_compile_count(), compiles);
        }
        free(input);
        PASS();
    } _test_next:;
    return failures;
}

/* One lab.run through the registry, the gate every transport passes. */
static size_t lt_registry_run(const char *doc, char *out, size_t cap,
                              enum zcl_command_exit *code)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(reg, "lab.run", NULL);
    struct zcl_command_context ctx = {
        .registry = reg, .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    struct json_value input;
    json_init(&input);
    if (!spec || !json_read(&input, doc, strlen(doc))) {
        json_free(&input);
        return 0;
    }
    size_t n = zcl_command_registry_execute_json(reg, spec, &ctx, &input, false,
        spec->path, "normal", 0, 0, NULL, out, cap, code);
    json_free(&input);
    return n;
}

static int test_lab_inline_registry_gate(void)
{
    int failures = 0;
    TEST("lab: the registry admits source to exactly LAB_SRC_MAX and refuses the rest before the handler") {
        /* A valid program whose comment pads the source to exactly
         * LAB_SRC_MAX bytes; one more x is one byte over. */
        static const char prefix[] = "{\"source\":\"int main(void){return 0;}/*";
        static const char tail[] = "*/\"}";
        static const char both[] =
            "{\"source\":\"int main(void){}\",\"file\":\"x.c\"}";
        static const char number[] = "{\"source\":42}";
        static const char empty[] = "{\"source\":\"\"}";
        const size_t prog_len = strlen("int main(void){return 0;}/*") + strlen("*/");
        const size_t pad = LAB_SRC_MAX - prog_len;
        const size_t cap = LAB_SRC_MAX + 128;
        char *doc = zcl_malloc(cap, "lab.inline.gate");
        ASSERT(doc != NULL);
        if (doc) {
            char out[16384];
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
            size_t at = snprintf(doc, cap, "%s", prefix);
            memset(doc + at, 'x', pad);
            snprintf(doc + at + pad, cap - at - pad, "%s", tail);
            size_t compiles = lab_compile_count();
            const size_t reached = lab_confinement_available() ? 1 : 0;
            size_t n = lt_registry_run(doc, out, sizeof(out), &code);
            /* At the limit the document reaches the handler: the reply is
             * a lab receipt (or the unconfinement refusal), never the
             * registry's own INVALID_INPUT. */
            ASSERT(n > 0 && n < sizeof(out));
            ASSERT(code != ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "INVALID_INPUT") == NULL);
            ASSERT_EQ(lab_compile_count(), compiles + reached);

            memset(doc + at, 'x', pad + 1);
            snprintf(doc + at + pad + 1, cap - at - pad - 1, "%s", tail);
            n = lt_registry_run(doc, out, sizeof(out), &code);
            ASSERT(n > 0 && n < sizeof(out));
            ASSERT(code == ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "INVALID_INPUT") != NULL);
            ASSERT(strstr(out, "over its") != NULL);

            /* Exclusivity is the handler's: the registry passes both keys
             * through and lab.run refuses them by name. A number or an
             * empty string never gets that far. */
            n = lt_registry_run(both, out, sizeof(out), &code);
            ASSERT(n > 0 && strstr(out, "LAB_BAD_INPUT") != NULL);
            n = lt_registry_run(number, out, sizeof(out), &code);
            ASSERT(n > 0 && code == ZCL_COMMAND_EXIT_INVALID);
            n = lt_registry_run(empty, out, sizeof(out), &code);
            ASSERT(n > 0 && code == ZCL_COMMAND_EXIT_INVALID);
            ASSERT_EQ(lab_compile_count(), compiles + reached);
        }
        free(doc);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_case_capture_allocation(void)
{
    int failures = 0;
    TEST("lab test reports a failed case capture allocation") {
        const char *input = "{\"file\":\"" LT_FIX "hello.c\",\"fresh\":true,"
                            "\"sanitize\":false,\"cases\":[{\"name\":\"hello\"}]}";
        struct zcl_command_reply r;
        bool confined = lab_confinement_available();
        /* The compiler uses the first capture. The case runner uses the second. */
        zcl_alloc_fault_fail_nth("lab.out", 2);
        bool called = lt_call(zcl_native_handle_lab_test, input, "zcl.lab_test.v1", &r);
        bool hit = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(called);
        ASSERT(hit == confined);
        ASSERT(lt_failed_with(&r, confined ? "LAB_ALLOC" : "LAB_UNCONFINED"));
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_unconfined_seam(void)
{
    int failures = 0;
    TEST("lab run: when confinement fails the program is refused, never run") {
        struct zcl_command_reply r, again;
        size_t runs = lab_run_count();
        lab_test_force_confinement_failure(true);
        bool called = lt_run("hello.c", "\"fresh\":true", &r);
        lab_test_force_confinement_failure(false);
        ASSERT(called);
        if (lab_confinement_available())
            ASSERT(lt_failed_with(&r, "LAB_UNCONFINED"));
        ASSERT_EQ(lab_run_count(), runs);
        /* compile_only on a host that CAN confine still compiles; on a host
         * that cannot, it refuses the same way: an unconfined compile of
         * untrusted source could exfiltrate files via diagnostics. */
        ASSERT(lt_run("hello.c", "\"fresh\":true,\"compile_only\":true", &again));
        if (lab_confinement_available()) {
            ASSERT_EQ(again.status, ZCL_COMMAND_STATUS_PASSED);
            ASSERT(lt_flag(&again.data, "compile", "ok"));
            ASSERT(!lt_flag(&again.data, "run", "ran"));
        } else {
            ASSERT(lt_failed_with(&again, "LAB_UNCONFINED"));
        }
        zcl_command_reply_free(&r);
        zcl_command_reply_free(&again);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_compile_only_fail_closed(void)
{
    int failures = 0;
    TEST("lab run: compile_only refuses when the host cannot confine") {
        struct zcl_command_reply r;
        size_t compiles = lab_compile_count();
        lab_test_force_sandbox_unavailable(true);
        bool called = lt_run("hello.c", "\"fresh\":true,\"compile_only\":true", &r);
        lab_test_force_sandbox_unavailable(false);
        ASSERT(called);
        /* No compile may be spawned: untrusted #include/#embed would run
         * through the compiler with the user's whole readable tree. */
        ASSERT(lt_failed_with(&r, "LAB_UNCONFINED"));
        ASSERT_EQ(lab_compile_count(), compiles);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_complete_case_file(void)
{
    int failures = 0;
    TEST("lab test: invalid bytes after a valid case array refuse the file") {
        static const char cases[] = "[{\"name\":\"visible\"}]\0[{\"name\":\"hidden\"}]";
        char path[600], input[1024];
        (void)snprintf(path, sizeof(path), "%s/cases.json", g_lt_dir);
        FILE *file = fopen(path, "wb");
        ASSERT(file != NULL);
        size_t written = fwrite(cases, 1, sizeof(cases) - 1, file);
        int closed = fclose(file);
        ASSERT(written == sizeof(cases) - 1 && closed == 0);
        (void)snprintf(input, sizeof(input), "{\"file\":\"nope/none.c\",\"cases\":\"%s\"}", path);
        struct zcl_command_reply reply;
        ASSERT(lt_call(zcl_native_handle_lab_test, input, "zcl.lab_test.v1", &reply));
        bool refused = lt_failed_with(&reply, "LAB_BAD_CASES");
        zcl_command_reply_free(&reply);
        ASSERT(refused);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_workload(void)
{
    int failures = 0;
    TEST("lab run: a 500-line workload runs clean under the sanitizers") {
        struct zcl_command_reply r;
        ASSERT(lt_run("workload.c", "", &r));
        ASSERT(lt_refused_or_ok(&r));
        if (lab_confinement_available()) {
            ASSERT(lt_flag(&r.data, "compile", "ok"));
            ASSERT_EQ(lt_int(&r.data, "run", "exit_code"), 0);
            ASSERT_EQ(lt_int(&r.data, "sanitizer", "findings"), 0);
            ASSERT(lt_has(&r.data, "run", "stdout", "sections: 9, failures: 0\n"));
        }
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

static bool lt_host_is_linux(void)
{
#if defined(__linux__)
    return true;
#else
    return false;
#endif
}

static int test_lab_unsupported(void)
{
    int failures = 0;
    TEST("lab run: a non-Linux host refuses by name") {
        struct zcl_command_reply r;
        ASSERT(lt_run("hello.c", "", &r));
        ASSERT(lt_failed_with(&r, "LAB_UNSUPPORTED"));
        ASSERT(strstr(r.error.message, "Linux hosts only") != NULL);
        ASSERT(strstr(r.error.next_action, "code guide") != NULL);
        ASSERT(strstr(r.error.next_action, "Linux fleet host") != NULL);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

/* A same-uid process outside the lab, to prove the program cannot signal it. */
static pid_t lt_spawn_sleeper(void)
{
    pid_t pid = fork();
    if (pid == 0) {
        for (;;)
            pause();
    }
    return pid;
}

static int test_lab_signals(void)
{
    int failures = 0;
#if defined(__linux__)
    TEST("lab run: a program cannot signal a process outside the lab, with and without a PID namespace") {
        for (int no_pidns = 0; no_pidns < 2; no_pidns++) {
            struct zcl_command_reply r;
            char args[64];
            /* The node binary can run non-dumpable; the lab must still confine. */
            ASSERT_EQ(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0), 0);
            lab_test_disable_pidns(no_pidns != 0);
            pid_t sleeper = lt_spawn_sleeper();
            ASSERT(sleeper > 0);
            (void)snprintf(args, sizeof(args), "\"args\":[\"%d\"]", (int)sleeper);
            ASSERT(lt_run("signal_probe.c", args, &r));
            lab_test_disable_pidns(false);
            ASSERT_EQ(prctl(PR_SET_DUMPABLE, 1, 0, 0, 0), 0);
            ASSERT(lt_refused_or_ok(&r));
            if (lab_confinement_available()) {
                bool ns = !no_pidns && lab_pidns_available();
                ASSERT(lt_flag(&r.data, "confinement", "pidns") == ns);
                ASSERT(lt_streq(lt_at(&r.data, "run", "stdout"),
                                ns ? "own_pid_small=yes\nself_signal=ok\n"
                                     "outside_kill=failed\nparent_kill=failed\n"
                                     "group_kill=failed\nsigio_owner=failed\n"
                                     "proc_scan=denied\n"
                                   : "own_pid_small=no\nself_signal=ok\n"
                                     "outside_kill=failed\nparent_kill=failed\n"
                                     "group_kill=failed\nsigio_owner=failed\n"
                                     "proc_scan=denied\n"));
            }
            ASSERT_EQ(kill(sleeper, 0), 0);
            (void)kill(sleeper, SIGKILL);
            (void)waitpid(sleeper, NULL, 0);
            zcl_command_reply_free(&r);
        }
        PASS();
    } _test_next:;
#endif
    return failures;
}

static int test_lab_signal_mutant(void)
{
    int failures = 0;
    TEST("lab run: without the descriptor-owner rules the probe does kill the sibling (mutant)") {
        struct zcl_command_reply r;
        char args[64];
        int status = 0;
        lab_test_disable_pidns(true);
        lab_test_disable_fd_owner_rules(true);
        pid_t sleeper = lt_spawn_sleeper();
        ASSERT(sleeper > 0);
        (void)snprintf(args, sizeof(args), "\"args\":[\"%d\"]", (int)sleeper);
        ASSERT(lt_run("signal_probe.c", args, &r));
        lab_test_disable_fd_owner_rules(false);
        lab_test_disable_pidns(false);
        ASSERT(lt_refused_or_ok(&r));
        if (lab_confinement_available()) {
            ASSERT(lt_has(&r.data, "run", "stdout", "sigio_owner=set\n"));
            ASSERT_EQ(waitpid(sleeper, &status, 0), sleeper);
            ASSERT(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        } else {
            (void)kill(sleeper, SIGKILL);
            (void)waitpid(sleeper, NULL, 0);
        }
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static int test_lab_writerless_case_file(void)
{
    int failures = 0;
    TEST("lab.test refuses a FIFO case file without waiting for a writer") {
        char path[640], input[1024];
        snprintf(path, sizeof path, "%s/writerless.json", g_lt_dir);
        ASSERT(mkfifo(path, 0600) == 0);
        snprintf(input, sizeof input, "{\"file\":\"" LT_FIX "hello.c\",\"cases\":\"%s\"}", path);
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            signal(SIGALRM, SIG_DFL);
            alarm(3);
            struct zcl_command_reply reply;
            bool called = lt_call(zcl_native_handle_lab_test, input, "zcl.lab_test.v1", &reply);
            bool refused = called && lt_failed_with(&reply, "LAB_BAD_CASES");
            if (called) zcl_command_reply_free(&reply);
            _exit(refused ? 0 : 1);
        }
        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
        ASSERT(unlink(path) == 0);
        ASSERT(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

#if defined(__linux__)
static int test_lab_kit_handles(void)
{
    int failures = 0, fd = -1;
    TEST("lab: compiler capture seals exact bytes against writes and truncation") {
        const uint8_t wire[] = {0x20, 'k', 'i', 't'};
        uint8_t blob[32]; struct sha3_256_ctx hash;
        sha3_256_init(&hash); sha3_256_write(&hash, wire, sizeof(wire));
        sha3_256_finalize(&hash, blob);
        ASSERT(os_sandbox_kit_capture(wire + 1, 3, S_IFREG | 0755, blob, &fd).ok);
        ASSERT(pwrite(fd, "x", 1, 0) < 0 && ftruncate(fd, 0) < 0);
        char bytes[3]; ASSERT(pread(fd, bytes, sizeof(bytes), 0) == 3 && !memcmp(bytes, "kit", 3));
        ASSERT(close(fd) == 0); fd = -1; blob[0] ^= 1;
        ASSERT(!os_sandbox_kit_capture(wire + 1, 3, S_IFREG | 0755, blob, &fd).ok && fd == -1);
        ASSERT(!os_sandbox_kit_capture(wire + 1, 3, S_IFLNK | 0755, blob, &fd).ok && fd == -1);
        PASS();
    } _test_next:;
    if (fd >= 0) close(fd);
    return failures;
}
static void lt_kit_blob(const char *bytes, size_t length, uint8_t blob[32])
{
    const uint8_t tag = 0x20; struct sha3_256_ctx hash;
    sha3_256_init(&hash); sha3_256_write(&hash, &tag, 1);
    sha3_256_write(&hash, (const uint8_t *)bytes, length); sha3_256_finalize(&hash, blob);
}
static void lt_kit_slice_setup(struct os_sandbox_kit_file files[3], int fd, unsigned change)
{
    files[0] = (struct os_sandbox_kit_file){.path="one", .fd=fd, .slice=true, .offset=0, .length=3, .mode=S_IFREG|0644};
    files[1] = (struct os_sandbox_kit_file){.path="two", .fd=fd, .slice=true, .offset=3, .length=3, .mode=S_IFREG|0755};
    files[2] = (struct os_sandbox_kit_file){.path="empty", .fd=fd, .slice=true, .offset=6, .length=0, .mode=S_IFREG|0644};
    lt_kit_blob("abc", 3, files[0].blob); lt_kit_blob("XYZ", 3, files[1].blob);
    lt_kit_blob("", 0, files[2].blob);
    if (change == 2) files[1].offset = 5;
    if (change == 3) files[1].offset = SIZE_MAX;
    if (change == 4) files[1].mode = S_IFLNK|0755;
    if (change == 5) files[1].mode = S_IFREG|04755;
    if (change == 6) files[1].blob[0] ^= 1;
}
static bool lt_kit_slice_probe(int one, int two, int empty)
{
    char a[4] = {0}, b[4] = {0}; struct stat x, y, z;
    return one >= 0 && two >= 0 && empty >= 0 && read(one, a, 3) == 3 &&
        read(two, b, 3) == 3 && !strcmp(a, "abc") && !strcmp(b, "XYZ") &&
        fstat(one, &x) == 0 && fstat(two, &y) == 0 && fstat(empty, &z) == 0 &&
        (x.st_mode & 0777) == 0444 && (y.st_mode & 0777) == 0555 && z.st_size == 0;
}
static bool lt_kit_slice_positive(const char *root, const struct os_sandbox_kit_file files[3])
{
    bool ok = true; char paths[3][600]; int fds[3];
    for (size_t i = 0; i < 3; ++i) {
        ok = os_sandbox_test_kit_file(&files[i], root) && ok;
        int n = snprintf(paths[i], sizeof(paths[i]), "%s/%s", root, files[i].path);
        if (n <= 0 || (size_t)n >= sizeof(paths[i])) return false;
        fds[i] = open(paths[i], O_RDONLY);
    }
    ok = lt_kit_slice_probe(fds[0], fds[1], fds[2]) && ok;
    for (size_t i = 0; i < 3; ++i) {
        if (fds[i] >= 0) close(fds[i]);
        if (unlink(paths[i])) ok = false;
    }
    return ok;
}
static bool lt_kit_slice_negative(const char *root, const struct os_sandbox_kit_file *file)
{
    bool ok = !os_sandbox_test_kit_file(file, root);
    char path[600]; int n = snprintf(path, sizeof(path), "%s/two", root);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    if (unlink(path) && errno != ENOENT) ok = false;
    return ok;
}
static bool lt_kit_slice_case(const char *root, unsigned change)
{
    int fd = -1;
    if (!os_sandbox_kit_backing_create(&fd).ok) return false;
    bool ready = os_sandbox_kit_backing_append(fd, "abcXYZ", 6).ok;
    if (ready && change != 1) ready = os_sandbox_kit_backing_seal(fd).ok;
    struct os_sandbox_kit_file files[3]; lt_kit_slice_setup(files, fd, change);
    bool ok = ready && (change ? lt_kit_slice_negative(root, &files[1]) : lt_kit_slice_positive(root, files));
    close(fd); return ok;
}
static int test_lab_kit_slices(void)
{
    int failures = 0;
    TEST("lab: sealed backing slices materialize exact bytes and reject invalid inputs") {
        char root[600]; int n = snprintf(root, sizeof(root), "%s/kit-root", g_lt_dir);
        ASSERT(n > 0 && (size_t)n < sizeof(root) && mkdir(root, 0700) == 0);
        for (unsigned change = 0; change <= 6; ++change) ASSERT(lt_kit_slice_case(root, change));
        ASSERT(rmdir(root) == 0); PASS();
    } _test_next:;
    return failures;
}

extern void lab_test_compile_release_with_kit(const struct lab_dirs *d,
                                              const struct app_toolchain *kit,
                                              const struct lab_source *src,
                                              const char *name,
                                              struct lab_compile *out);

static const char g_lt_fake_cc_src[] =
    "#include <stdio.h>\n"
    "#include <stdlib.h>\n"
    "#include <string.h>\n"
    "static int has_arg(int argc, char **argv, const char *want) {\n"
    "  for (int i = 1; i < argc; i++) if (!strcmp(argv[i], want)) return 1;\n"
    "  return 0;\n"
    "}\n"
    "int main(int argc, char **argv) {\n"
    "  const char *sde = getenv(\"SOURCE_DATE_EPOCH\");\n"
    "  const char *cc = getenv(\"CCACHE_DISABLE\");\n"
    "  const char *zc = getenv(\"ZCC_DISABLE\");\n"
    "  const char *td = getenv(\"TMPDIR\");\n"
    "  if (!sde || strcmp(sde, \"0\") || !cc || strcmp(cc, \"1\") ||\n"
    "      !zc || strcmp(zc, \"1\") || !td || strcmp(td, \"/work\")) return 2;\n"
    "  if (!has_arg(argc, argv, \"-ffile-prefix-map=/source=.\") ||\n"
    "      !has_arg(argc, argv, \"-ffile-prefix-map=/work=.\") ||\n"
    "      !has_arg(argc, argv, \"-Wl,--build-id=none\") ||\n"
    "      !has_arg(argc, argv, \"/source/probe.c\") ||\n"
    "      !has_arg(argc, argv, \"/work/probe.c.bin\")) return 3;\n"
    "  FILE *in = fopen(\"/source/probe.c\", \"rb\");\n"
    "  FILE *out = fopen(\"/work/probe.c.bin\", \"wb\");\n"
    "  if (!in || !out) return 4;\n"
    "  fputs(\"KIT:\", out);\n"
    "  char buf[128]; size_t n = fread(buf, 1, sizeof(buf), in);\n"
    "  fwrite(buf, 1, n, out);\n"
    "  return fclose(in) == 0 && fclose(out) == 0 ? 0 : 5;\n"
    "}\n";

static bool lt_read_all_file(const char *path, uint8_t **out, size_t *len_out)
{
    *out = NULL; *len_out = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > (16 << 20)) {
        close(fd); return false;
    }
    uint8_t *buf = zcl_malloc((size_t)st.st_size, "test_lab.kit");
    if (!buf) { close(fd); return false; }
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != (size_t)st.st_size) { free(buf); return false; }
    *out = buf; *len_out = got;
    return true;
}

static int test_lab_debug_directory(void)
{
    int failures = 0;
    struct lab_dirs dirs;
    bool opened = lab_dirs_open(&dirs) == LAB_OK;
    uint8_t *a = NULL, *b = NULL;
    TEST("lab: cached debug builds are independent of the private receipt directory") {
        if (!lab_confinement_available()) { PASS(); }
        struct lab_toolchain tc;
        ASSERT(opened && lab_toolchain_find(&tc) == LAB_OK);
        static const char text[] =
            "#include <stdio.h>\nint main(void) { puts(__FILE__); return 0; }\n";
        struct lab_source src = { .base = "map.c", .bytes = (uint8_t *)text,
                                  .len = sizeof(text) - 1 };
        struct lab_compile out;
        char parent[PATH_MAX];
        ASSERT(realpath(dirs.cc, parent) != NULL);
        if (tc.zcc[0] && !strchr(parent, '=')) {
            size_t na, nb;
            lab_compile_source(&dirs, &tc, &src, "debug a", false, NULL, &out);
            ASSERT(out.ok && lt_read_all_file(out.binary, &a, &na));
            lab_compile_source(&dirs, &tc, &src, "debug b", false, NULL, &out);
            ASSERT(out.ok && lt_read_all_file(out.binary, &b, &nb));
            ASSERT(na == nb && memcmp(a, b, na) == 0);
        }
        tc.zcc[0] = '\0';
        lab_compile_source(&dirs, &tc, &src, "debug plain", false, NULL, &out);
        ASSERT(out.ok && !strstr(out.command, "-fdebug-prefix-map="));
        PASS();
    } _test_next:;
    free(a);
    free(b);
    if (opened) {
        lab_compile_cleanup(&dirs, "debug a");
        lab_compile_cleanup(&dirs, "debug b");
        lab_compile_cleanup(&dirs, "debug plain");
    }
    return failures;
}

static bool lt_seal_single_cc_kit(const uint8_t *bin, size_t len,
                                  struct app_toolchain *kit,
                                  struct vcs_entry *ent,
                                  struct os_sandbox_kit_file *kf)
{
    memset(kit, 0, sizeof(*kit));
    memset(ent, 0, sizeof(*ent));
    memset(kf, 0, sizeof(*kf));
    kit->backing_fd = -1;
    if (!os_sandbox_kit_backing_create(&kit->backing_fd).ok) return false;
    kit->backing_owned = true;
    if (!os_sandbox_kit_backing_append(kit->backing_fd, bin, len).ok ||
        !os_sandbox_kit_backing_seal(kit->backing_fd).ok) return false;
    ent->path = (char *)"rootfs/usr/bin/cc";
    ent->mode = S_IFREG | 0755;
    lt_kit_blob((const char *)bin, len, kf->blob);
    memcpy(ent->blob, kf->blob, 32);
    kf->path = "usr/bin/cc";
    kf->fd = kit->backing_fd;
    kf->slice = true; kf->offset = 0; kf->length = len; kf->mode = S_IFREG | 0755;
    kit->selected = true;
    kit->manifest.entries = ent; kit->manifest.count = 1;
    kit->files = kf; kit->file_count = 1;
    return true;
}

static bool lt_verify_kit_output(const char *path, const char *expected)
{
    uint8_t *bytes = NULL; size_t len = 0;
    if (!lt_read_all_file(path, &bytes, &len)) return false;
    bool ok = len == strlen(expected) && memcmp(bytes, expected, len) == 0;
    free(bytes);
    return ok;
}

static int test_lab_release_kit(void)
{
    int failures = 0;
    uint8_t *cc_bin = NULL; size_t cc_len = 0;
    struct app_toolchain kit = { .backing_fd = -1 };
    struct vcs_entry ent;
    struct os_sandbox_kit_file kf;
    struct lab_dirs dirs;
    bool has_dirs = lab_dirs_resolve(&dirs) == LAB_OK;
    TEST("lab: release build enters sealed compiler kit with deterministic flags") {
        struct lab_toolchain tc;
        ASSERT(has_dirs && lab_toolchain_find(&tc) == LAB_OK);
        struct lab_source probe = { .base = "probe.c",
            .bytes = (uint8_t *)"int main(void){return 0;}\n", .len = 26 };
        struct app_toolchain empty = { .selected = true };
        struct lab_compile bad;
        lab_test_compile_release_with_kit(&dirs, &empty, &probe, "kit-empty", &bad);
        ASSERT(!bad.ok && strstr(bad.detail, "no sealed files") != NULL);
        if (!lab_sandbox_available()) { PASS(); }
        struct lab_source fake_cc = { .base = "fake_cc.c",
            .bytes = (uint8_t *)g_lt_fake_cc_src, .len = strlen(g_lt_fake_cc_src) };
        struct lab_compile cc_out;
        lab_compile_release(&dirs, &tc, &fake_cc, "kit-fake-cc", &cc_out);
        ASSERT(cc_out.ok && lt_read_all_file(cc_out.binary, &cc_bin, &cc_len));
        ASSERT(lt_seal_single_cc_kit(cc_bin, cc_len, &kit, &ent, &kf));
        struct lab_compile out_a, out_b;
        lab_test_compile_release_with_kit(&dirs, &kit, &probe, "kit-rel-a", &out_a);
        ASSERT(strstr(out_a.command, "-ffile-prefix-map=/source=.") != NULL);
        ASSERT(strstr(out_a.command, "-ffile-prefix-map=/work=.") != NULL);
        ASSERT(strstr(out_a.command, "-Wl,--build-id=none") != NULL);
        if (lab_pidns_available()) {
            lab_test_compile_release_with_kit(&dirs, &kit, &probe, "kit-rel-b", &out_b);
            ASSERT(out_a.ok && out_b.ok);
            ASSERT(lt_verify_kit_output(out_a.binary, "KIT:int main(void){return 0;}\n"));
            ASSERT(lt_verify_kit_output(out_b.binary, "KIT:int main(void){return 0;}\n"));
        } else {
            /* Without user/mount namespace admission, sealed kit must fail closed. */
            ASSERT(!out_a.ok && out_a.detail[0] != '\0');
        }
        PASS();
    } _test_next:;
    if (kit.backing_owned && kit.backing_fd >= 0) close(kit.backing_fd);
    free(cc_bin);
    if (has_dirs) {
        lab_compile_cleanup(&dirs, "kit-empty");
        lab_compile_cleanup(&dirs, "kit-fake-cc");
        lab_compile_cleanup(&dirs, "kit-rel-a");
        lab_compile_cleanup(&dirs, "kit-rel-b");
    }
    return failures;
}
[[noreturn]] static void lt_clean_reaper_child(const int sentinel[2],
    const int release[2], const int ready[2])
{
    (void)setpgid(0, 0);
    close(sentinel[0]); close(release[1]); close(ready[0]);
    if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) || os_sandbox_pidns_enter_clean(-1)) _exit(99);
    close(sentinel[1]);
    if (write(ready[1], "r", 1) != 1) _exit(98);
    char byte;
    while (read(release[0], &byte, 1) < 0 && errno == EINTR) {}
    _exit(0);
}

static bool lt_reaper_ready(int fd)
{
    struct pollfd acknowledged = {.fd = fd, .events = POLLIN};
    int signal = poll(&acknowledged, 1, 1000); char byte = 0;
    return signal == 1 && (acknowledged.revents & POLLIN) && read(fd, &byte, 1) == 1 && byte == 'r';
}

static int test_lab_clean_reapers(void)
{
    int failures = 0;
    if (!lab_pidns_available()) {
        printf("lab: clean PID wrapper fixture unavailable (namespace admission refused)\n");
        return 0;
    }
    TEST("lab: PID namespace wrappers do not retain unrelated pipe authority") {
        int sentinel[2], release[2], ready[2];
        ASSERT(pipe(sentinel) == 0);
        if (pipe(release)) {
            close(sentinel[0]); close(sentinel[1]); ASSERT(false);
        }
        if (pipe(ready)) {
            close(sentinel[0]); close(sentinel[1]); close(release[0]); close(release[1]); ASSERT(false);
        }
        pid_t child = fork();
        if (child == 0) lt_clean_reaper_child(sentinel, release, ready);
        close(sentinel[1]); close(release[0]); close(ready[1]);
        bool entered = lt_reaper_ready(ready[0]);
        struct pollfd watch = {.fd = sentinel[0], .events = POLLIN};
        int polled = poll(&watch, 1, 700);
        /* The execution child cannot exit before release, even if the parent
         * is descheduled. Custody cleanup is bounded on every verdict. */
        close(sentinel[0]); close(ready[0]); close(release[1]);
        struct platform_process process = {.native = (uintptr_t)child, .pid = (uint64_t)child};
        uint32_t code = 999;
        enum platform_process_wait_result waited = child > 0
            ? platform_process_wait(&process, 1000, &code) : PLATFORM_PROCESS_WAIT_FAILED;
        if (child > 0 && waited != PLATFORM_PROCESS_WAIT_EXITED)
            (void)resident_launch_kill_reap((uint64_t)child, 1000, NULL);
        ASSERT(entered && polled == 1 && (watch.revents & POLLHUP));
        ASSERT(waited == PLATFORM_PROCESS_WAIT_EXITED && code == 0);
        PASS();
    } _test_next:;
    return failures;
}
static bool lt_wrapper_marker(unsigned stage, const char *path)
{
    os_sandbox_test_kit_wrapper_failure(stage);
    pid_t child = fork();
    if (child == 0) {
        (void)setpgid(0, 0);
        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) || os_sandbox_pidns_enter_clean(-1)) _exit(99);
        int fd = open(path, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600);
        if (fd < 0 || write(fd, "released", 8) != 8 || close(fd)) _exit(98);
        _exit(0);
    }
    os_sandbox_test_kit_wrapper_failure(0);
    if (child < 0) return false;
    struct platform_process process = {.native = (uintptr_t)child, .pid = (uint64_t)child};
    uint32_t code = 999;
    enum platform_process_wait_result waited = platform_process_wait(&process, 2000, &code);
    if (waited != PLATFORM_PROCESS_WAIT_EXITED)
        (void)resident_launch_kill_reap((uint64_t)child, 1000, NULL);
    struct stat st; bool marker = lstat(path, &st) == 0;
    bool removed = !marker || unlink(path) == 0;
    return waited == PLATFORM_PROCESS_WAIT_EXITED && code == (stage ? 127u : 0u) &&
        marker == (stage == 0) && removed;
}

static int test_lab_wrapper_failure(void)
{
    int failures = 0;
    if (!lab_pidns_available()) return 0;
    TEST("lab: wrapper cleanup failure reports setup refusal before execution") {
        struct lab_proc proc;
        ASSERT(lab_proc_init(&proc));
        const struct os_sandbox_kit_file file = {.path = "bin/sh", .fd = -1};
        const struct os_sandbox_kit_root root = {.files = &file, .count = 1,
            .mount_dir = "/z23-kit-failure-fixture", .source_dir = "/"};
        const char *argv[] = {"/usr/bin/printf", "KIT_EXEC_MARKER", NULL};
        const struct lab_spawn spawn = {.kit_root = &root,
            .profile = LAB_PROFILE_COMPILE, .confine = true, .argv = argv,
            .timeout_ms = 2000, .as_bytes = OS_SANDBOX_RLIMIT_KEEP,
            .fsize_bytes = 1048576, .nofile = 512};
        bool refused = true;
        for (unsigned stage = 1; stage <= 2; ++stage) {
            os_sandbox_test_kit_wrapper_failure(stage);
            lab_spawn_run(&spawn, &proc);
            os_sandbox_test_kit_wrapper_failure(0);
            refused = refused && proc.launch == LAB_LAUNCH_UNCONFINED &&
                strstr(proc.detail, "kit PID wrapper cleanup or handshake failed") &&
                !proc.timed_out && proc.out_len == 0;
            lab_proc_reset(&proc);
        }
        lab_proc_free(&proc);
        ASSERT(refused);
        char marker[600];
        int n = snprintf(marker, sizeof(marker), "%s/kit-released", g_lt_dir);
        ASSERT(n > 0 && (size_t)n < sizeof(marker));
        ASSERT(lt_wrapper_marker(0, marker));
        ASSERT(lt_wrapper_marker(1, marker));
        ASSERT(lt_wrapper_marker(2, marker));
        PASS();
    } _test_next:;
    return failures;
}
#endif

static bool lt_text_allocation(const char *text, size_t cap, size_t maximum)
{
    FILE *capture = tmpfile();
    if (!capture) return false;
    int saved = dup(STDERR_FILENO);
    if (saved < 0 || dup2(fileno(capture), STDERR_FILENO) < 0) {
        if (saved >= 0) close(saved);
        fclose(capture);
        return false;
    }
    struct json_value obj;
    json_init(&obj);
    json_set_object(&obj);
    bool cut = false;
    zcl_alloc_fault_fail_next("lab.text");
    bool inserted = lab_json_text(&obj, "text", text, strlen(text), cap, &cut);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    bool restored = dup2(saved, STDERR_FILENO) >= 0;
    close(saved);
    rewind(capture);
    char log[512];
    size_t n = fread(log, 1, sizeof(log) - 1, capture);
    log[n] = '\0';
    fclose(capture);
    json_free(&obj);
    size_t requested = 0;
    bool parsed = sscanf(log, "zcl_malloc INJECTED FAILURE: %zu bytes", &requested) == 1 &&
                  strstr(log, " bytes for 'lab.text'") != NULL;
    return restored && !inserted && fired && !cut && parsed &&
           requested > 0 && requested <= maximum;
}

static int test_lab_text_allocation(void)
{
    int failures = 0;
    TEST_CASE("receipt scratch scales with short stdout and failure diff") {
        ASSERT(lt_text_allocation("hello, lab\n", 20000, 34));
        ASSERT(lt_text_allocation("line 1: expected \"6\\n\" got \"5\\n\"", 512,
                                  97));
    } TEST_END
    return failures;
}

static int test_lab_empty_text(void)
{
    int failures = 0;
    TEST_CASE("empty receipt text avoids temporary buffers and preserves cut") {
        struct json_value obj;
        json_init(&obj);
        json_set_object(&obj);
        zcl_alloc_fault_fail_next("lab.text");
        bool ok = true, cuts = true;
        for (size_t i = 0; i < 512; i++) {
            bool cut = (i % 2) != 0;
            if (!lab_json_text(&obj, "same", "", 0, 0, &cut)) {
                ok = false;
                break;
            }
            cuts = cuts && cut == ((i % 2) != 0);
        }
        bool armed = zcl_alloc_fault_armed_label() != NULL;
        zcl_alloc_fault_clear();
        ASSERT(ok && armed && cuts);
        ASSERT_EQ(json_size(&obj), 512u);
        ASSERT_STR_EQ(json_get_str(json_get(&obj, "same")), "");
        zcl_alloc_fault_fail_next("json_push_kv_key");
        bool cut = true;
        bool inserted = lab_json_text(&obj, "fail", "", 0, 0, &cut);
        bool fired = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(!inserted && fired && cut);
        ASSERT_EQ(json_size(&obj), 512u);
        zcl_alloc_fault_fail_next("lab.text");
        inserted = lab_json_text(&obj, "nonempty", "x", 1, 1, &cut);
        fired = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(!inserted && fired && cut);
        json_free(&obj);
    } TEST_END
    return failures;
}

/* Linux only: elsewhere PATH_MAX is LAB_PATH or less, so no resolved path
 * can exceed the field, and the stub toolchain always refuses a compiler. */
#if defined(__linux__)
/* realpath() may write PATH_MAX bytes: a PATH entry holding a symlink to a
 * deep toolchain resolves far past the 1024-byte tc->cc field. The lookup
 * must refuse that candidate, not overrun the toolchain struct. */
static int test_lab_cc_resolved_path_bounded(void)
{
    int failures = 0;
    char *saved_path = NULL;
    TEST("lab toolchain refuses a cc whose resolved path exceeds LAB_PATH") {
        char base[600], bin[640], link[680], deep[PATH_MAX];
        const char *path = getenv("PATH");
        ASSERT(snprintf(base, sizeof(base), "%s/cc-bounded", g_lt_dir) > 0);
        ASSERT_EQ(mkdir(base, 0700), 0);
        ASSERT(snprintf(bin, sizeof(bin), "%s/bin", base) > 0);
        ASSERT_EQ(mkdir(bin, 0700), 0);
        ASSERT(snprintf(deep, sizeof(deep), "%s/deep", base) > 0);
        ASSERT_EQ(mkdir(deep, 0700), 0);
        /* Six 224-byte components: the resolved cc is well over LAB_PATH. */
        for (int i = 0; i < 6; i++) {
            char component[224];
            memset(component, 'd', sizeof(component) - 1u);
            component[sizeof(component) - 1u] = '\0';
            size_t n = strlen(deep);
            ASSERT(n + sizeof(component) < sizeof(deep));
            deep[n] = '/';
            memcpy(deep + n + 1u, component, sizeof(component));
            ASSERT_EQ(mkdir(deep, 0700), 0);
        }
        size_t n = strlen(deep);
        ASSERT(n + 4u < sizeof(deep));
        memcpy(deep + n, "/cc", 4u);
        FILE *f = fopen(deep, "wb");
        ASSERT(f != NULL);
        ASSERT(fputs("#!/bin/sh\nexit 0\n", f) >= 0);
        ASSERT_EQ(fclose(f), 0);
        ASSERT_EQ(chmod(deep, 0755), 0);
        ASSERT(strlen(deep) > LAB_PATH);
        ASSERT(snprintf(link, sizeof(link), "%s/cc", bin) > 0);
        ASSERT_EQ(symlink(deep, link), 0);
        saved_path = strdup(path ? path : "");
        ASSERT(saved_path != NULL);
        ASSERT_EQ(setenv("PATH", bin, 1), 0);
        struct lab_toolchain tc;
        enum lab_err err = lab_toolchain_find(&tc);
        ASSERT_EQ(setenv("PATH", saved_path, 1), 0);
        ASSERT_EQ(err, LAB_E_NO_COMPILER);
        ASSERT(tc.cc[0] == '\0');
        (void)zcl_tree_remove(base);
        PASS();
    } _test_next:;
    if (saved_path) {
        (void)setenv("PATH", saved_path, 1);
        free(saved_path);
    }
    return failures;
}
#endif

int test_lab(void)
{
    int failures = 0;
    if (!lt_open()) {
        printf("lab: state directory could not be prepared... FAIL\n");
        return 1;
    }
    if (!lt_host_is_linux()) {
        failures += test_lab_unsupported();
        lt_close();
        return failures;
    }
    failures += test_lab_empty_text();
    failures += test_lab_text_allocation();
    failures += test_lab_hello();
#if defined(__linux__)
    failures += test_lab_debug_directory();
    failures += test_lab_kit_handles();
    failures += test_lab_kit_slices();
    failures += test_lab_release_kit();
    failures += test_lab_clean_reapers();
    failures += test_lab_wrapper_failure();
#endif
    failures += test_lab_compile_error();
    failures += test_lab_sanitizer_identifier();
    failures += test_lab_link_error();
    failures += test_lab_exit_and_stderr();
    failures += test_lab_crash();
    failures += test_lab_sanitizers();
    failures += test_lab_timeout();
    failures += test_lab_denials();
    failures += test_lab_signals();
    failures += test_lab_signal_mutant();
    failures += test_lab_resource_caps();
    failures += test_lab_stdin_args();
    failures += test_lab_cache();
    failures += test_lab_named_run();
    failures += test_lab_named_test();
    failures += test_lab_legacy_named_run();
    failures += test_lab_legacy_named_test();
    failures += test_lab_receipt_store_run();
    failures += test_lab_receipt_store_test();
    failures += test_lab_blocked_state();
    failures += test_lab_old_state_receipt();
    failures += test_lab_replay_archive();
    failures += test_lab_test_replay_archive();
    failures += test_lab_test_cases();
#if !defined(_WIN32)
    failures += test_lab_writerless_case_file();
#endif
    failures += test_lab_complete_case_file();
    failures += test_lab_reverse_cases();
    failures += test_lab_test_inline_and_cache();
    failures += test_lab_test_stderr();
    failures += test_lab_parallel_cases_deterministic();
#if defined(__linux__)
    failures += test_lab_cc_resolved_path_bounded();
#endif
    failures += test_lab_refusals();
    failures += test_lab_inline_source();
    failures += test_lab_inline_test_cases();
    failures += test_lab_inline_refusals();
    failures += test_lab_inline_registry_gate();
    failures += test_lab_show_readonly();
    failures += test_lab_unconfined_seam();
    failures += test_lab_compile_only_fail_closed();
    failures += test_lab_case_capture_allocation();
    failures += test_lab_workload();
    lt_close();
    return failures;
}
