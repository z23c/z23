/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: tests for bounded non-interactive ssh subprocess execution:
 * exact exec argv, typed input refusals, dry-run report, and capture/timeout. */
#include "test/windows_compat.h"
#include "test/test_core.h"
#include "command/native_command.h"
#include "json/json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

extern int read_entire_file(const char *path, char **out_buf);

static bool sshrun_t_write(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
    if (fd < 0) return false;
    size_t length = strlen(text);
    bool ok = write(fd, text, length) == (ssize_t)length;
    return close(fd) == 0 && ok;
}

/* The route file must parse as one owner client input, exactly as the
 * interactive dry-run tests require. */
static bool sshrun_t_route_file(const char *path)
{
    char peer[65], root[65];
    memset(peer, 'a', 64); peer[64] = '\0';
    memset(root, 'b', 64); root[64] = '\0';
    char text[1024];
    snprintf(text, sizeof(text),
        "{\"directory\":\"/var/lib/z23x\",\"peer_key\":\"%s\",\"expected_root\":\"%s\",\"target_port\":22,"
        "\"route_id\":\"PUBLIC-local-loopback\",\"handshake_ms\":5000,\"session_ms\":15000,\"idle_ms\":5000,"
        "\"confirm\":true,\"route_address\":\"127.0.0.1\",\"route_port\":4000,\"connect_ms\":3000}", peer, root);
    return sshrun_t_write(path, text) && chmod(path, 0600) == 0;
}

static bool sshrun_t_argv_equal(const struct zcl_native_host_shell_argv *plan, const char *const *want, size_t count)
{
    if (plan->argc != count || plan->argv[count] != NULL) return false;
    for (size_t i = 0; i < count; ++i) if (!plan->argv[i] || strcmp(plan->argv[i], want[i])) return false;
    return true;
}

static int sshrun_t_exec_argv_tokens(void)
{
    int failures = 0;
    char directory[1024] = {0};
    TEST_CASE("device_host_ssh_run: exec argv is the exact fixed no-shell vector") {
        ASSERT(test_mkdtemp(directory, sizeof(directory), "device-host-shell-exec"));
        char route[1200], proxy[2400];
        snprintf(route, sizeof(route), "%s/route.json", directory);
        ASSERT(sshrun_t_write(route, "{}") && chmod(route, 0600) == 0);
        snprintf(proxy, sizeof(proxy), "ProxyCommand=/opt/z23/bin/z23 ops mesh device host client --input-file=%s", route);
        const char *self = "/opt/z23/bin/z23";
        struct zcl_native_host_shell_argv plan;
        const char *refusal = "unset";
        ASSERT(zcl_native_device_host_ssh_run_argv(self, "alice", "r2.lan", route,
            "uname -a", false, &plan, &refusal));
        ASSERT(refusal == NULL);
        const char *const pinned_argv[] = {"ssh", "-o", "KexAlgorithms=sntrup761x25519-sha512@openssh.com",
            "-o", "StrictHostKeyChecking=yes", "-o", "ControlPath=none", "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10", "-T", "-o", proxy, "--", "alice@r2.lan", "uname -a"};
        ASSERT(sshrun_t_argv_equal(&plan, pinned_argv, sizeof(pinned_argv) / sizeof(pinned_argv[0])));
        ASSERT(zcl_native_device_host_ssh_run_argv(self, "alice", "r2.lan", route,
            "uptime", true, &plan, &refusal));
        const char *const both[] = {"ssh", "-o", "KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com",
            "-o", "StrictHostKeyChecking=yes", "-o", "ControlPath=none", "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10", "-T", "-o", proxy, "--", "alice@r2.lan", "uptime"};
        ASSERT(sshrun_t_argv_equal(&plan, both, sizeof(both) / sizeof(both[0])));
        /* Empty, missing and over-length commands refuse, and an invalid
         * identity still refuses before the command is even considered. */
        ASSERT(!zcl_native_device_host_ssh_run_argv(self, "alice", "r2.lan", route, "", false, &plan, &refusal));
        ASSERT_STR_EQ(refusal, "command_refused");
        ASSERT(!zcl_native_device_host_ssh_run_argv(self, "alice", "r2.lan", route, NULL, false, &plan, &refusal));
        ASSERT_STR_EQ(refusal, "command_refused");
        char overlong[4100];
        memset(overlong, 'c', sizeof(overlong) - 1);
        overlong[sizeof(overlong) - 1] = '\0';
        ASSERT(!zcl_native_device_host_ssh_run_argv(self, "alice", "r2.lan", route, overlong, false, &plan, &refusal));
        ASSERT_STR_EQ(refusal, "command_refused");
        ASSERT(!zcl_native_device_host_ssh_run_argv(self, "a;id", "r2.lan", route, "id", false, &plan, &refusal));
        ASSERT_STR_EQ(refusal, "user_refused");
        ASSERT(!zcl_native_device_host_ssh_run_argv(self, "alice", "r2.lan", "route.json", "id", false, &plan, &refusal));
        ASSERT_STR_EQ(refusal, "route_input_refused");
        ASSERT_EQ(plan.argc, 0u);
    } TEST_END
    if (directory[0]) test_rm_rf(directory);
    return failures;
}

/* Run the leaf with stdout and stderr captured to files. Returns the exit
 * code, or -1 when the capture could not be armed. */
static int sshrun_t_run_captured(const struct json_value *input, const char *out_path, const char *err_path)
{
    fflush(NULL);
    int saved_out = dup(1), saved_err = dup(2);
    int out = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    int err = open(err_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (saved_out < 0 || saved_err < 0 || out < 0 || err < 0 ||
        dup2(out, 1) < 0 || dup2(err, 2) < 0) {
        if (out >= 0) close(out);
        if (err >= 0) close(err);
        if (saved_out >= 0) close(saved_out);
        if (saved_err >= 0) close(saved_err);
        return -1;
    }
    close(out); close(err);
    int code = zcl_native_device_host_shell_run(input);
    fflush(NULL);
    (void)dup2(saved_out, 1); close(saved_out);
    (void)dup2(saved_err, 2); close(saved_err);
    return code;
}

/* One refusal row: raw member text lets a non-string or out-of-range value
 * reach the handler exactly as a hand-built tree would. PATH points at a
 * directory with no ssh, so a well-formed input is blocked at resolution
 * instead of executing anything. */
static int sshrun_t_refusal_row(const char *route, const char *command_json, const char *timeout_json,
    const char *want_detail, const char *out_path, const char *err_path)
{
    char text[5120];
    snprintf(text, sizeof(text),
        "{\"user\":\"alice\",\"host\":\"r2.lan\",\"route_input\":\"%s\",%s%s%s}",
        route, command_json ? command_json : "",
        command_json && timeout_json ? "," : "", timeout_json ? timeout_json : "");
    struct json_value input = {0};
    int code = -1;
    if (json_read(&input, text, strlen(text))) code = sshrun_t_run_captured(&input, out_path, err_path);
    json_free(&input);
    if (code != ZCL_COMMAND_EXIT_INVALID) return 1;
    char *err = NULL;
    bool named = read_entire_file(err_path, &err) == 0 && err && strstr(err, want_detail) != NULL;
    free(err);
    return named ? 0 : 1;
}

static int sshrun_t_input_refusals(void)
{
    int failures = 0;
    char directory[1024] = {0};
    char *prior = getenv("PATH") ? strdup(getenv("PATH")) : NULL;
    TEST_CASE("device_host_ssh_run: typed command and timeout refusals fail closed") {
        ASSERT(test_mkdtemp(directory, sizeof(directory), "device-host-shell-exec-ref"));
        char route[1200], out[1200], err[1200];
        snprintf(route, sizeof(route), "%s/route.json", directory);
        ASSERT(sshrun_t_route_file(route));
        snprintf(out, sizeof(out), "%s/out.json", directory);
        snprintf(err, sizeof(err), "%s/err.txt", directory);
        /* No ssh in PATH: a well-formed input is blocked at resolution, so
         * the refusal rows below are the only inputs that stop earlier. */
        ASSERT(setenv("PATH", directory, 1) == 0);
        char huge[4200];
        memset(huge, 'x', sizeof(huge) - 1); huge[sizeof(huge) - 1] = '\0';
        char huge_json[4300];
        snprintf(huge_json, sizeof(huge_json), "\"command\":\"%s\"", huge);
        /* Empty, non-string, and over-4096-byte commands refuse. */
        ASSERT_EQ(sshrun_t_refusal_row(route, "\"command\":\"\"", NULL, "detail=command_refused", out, err), 0);
        ASSERT_EQ(sshrun_t_refusal_row(route, "\"command\":7", NULL, "detail=command_refused", out, err), 0);
        ASSERT_EQ(sshrun_t_refusal_row(route, huge_json, NULL, "detail=command_refused", out, err), 0);
        /* Out-of-range and non-integer timeouts refuse, as does a timeout
         * with no command at all. */
        ASSERT_EQ(sshrun_t_refusal_row(route, "\"command\":\"true\"", "\"timeout_s\":0", "detail=timeout_refused", out, err), 0);
        ASSERT_EQ(sshrun_t_refusal_row(route, "\"command\":\"true\"", "\"timeout_s\":-1", "detail=timeout_refused", out, err), 0);
        ASSERT_EQ(sshrun_t_refusal_row(route, "\"command\":\"true\"", "\"timeout_s\":3601", "detail=timeout_refused", out, err), 0);
        ASSERT_EQ(sshrun_t_refusal_row(route, "\"command\":\"true\"", "\"timeout_s\":\"30\"", "detail=timeout_refused", out, err), 0);
        ASSERT_EQ(sshrun_t_refusal_row(route, NULL, "\"timeout_s\":30", "detail=timeout_refused", out, err), 0);
        /* A well-formed input passes input validation and stops later, at
         * ssh resolution, without executing anything. */
        struct json_value input = {0};
        char text[512];
        snprintf(text, sizeof(text),
            "{\"user\":\"alice\",\"host\":\"r2.lan\",\"route_input\":\"%s\",\"command\":\"true\",\"timeout_s\":30}", route);
        ASSERT(json_read(&input, text, strlen(text)));
        ASSERT_EQ(sshrun_t_run_captured(&input, out, err), ZCL_COMMAND_EXIT_BLOCKED);
        json_free(&input);
    } TEST_END
    if (prior) { (void)setenv("PATH", prior, 1); free(prior); }
    if (directory[0]) test_rm_rf(directory);
    return failures;
}

/* Parse one captured stdout document for field inspection; caller frees. */
static bool sshrun_t_parse(const char *text, struct json_value *out)
{
    return json_read(out, text, strlen(text));
}

static bool sshrun_t_exec_argv_shape(const struct json_value *argv_list)
{
    return argv_list && argv_list->type == JSON_ARR && argv_list->num_children == 17 &&
        !strcmp(json_get_str(json_at(argv_list, 8)), "BatchMode=yes") &&
        !strcmp(json_get_str(json_at(argv_list, 10)), "ConnectTimeout=10") &&
        !strcmp(json_get_str(json_at(argv_list, 11)), "-T") &&
        !strcmp(json_get_str(json_at(argv_list, 15)), "alice@r2.lan") &&
        !strcmp(json_get_str(json_at(argv_list, 16)), "uptime");
}

static int sshrun_t_exec_dry_run(void)
{
    int failures = 0;
    char directory[1024] = {0};
    char *prior = getenv("PATH") ? strdup(getenv("PATH")) : NULL;
    TEST_CASE("device_host_ssh_run: dry_run reports both exec shapes, timeout and no spawn") {
        ASSERT(test_mkdtemp(directory, sizeof(directory), "device-host-shell-exec-dry"));
        char bin[1200], ssh[1200], marker[1200], route[1200], out[1200], err[1200], script[1400];
        snprintf(bin, sizeof(bin), "%s/bin", directory);
        ASSERT(mkdir(bin, 0700) == 0);
        snprintf(ssh, sizeof(ssh), "%s/ssh", bin);
        snprintf(marker, sizeof(marker), "%s/marker", directory);
        snprintf(script, sizeof(script), "#!/bin/sh\n: > %s\nexit 1\n", marker);
        ASSERT(sshrun_t_write(ssh, script));
        snprintf(route, sizeof(route), "%s/route.json", directory);
        ASSERT(sshrun_t_route_file(route));
        snprintf(out, sizeof(out), "%s/out.json", directory);
        snprintf(err, sizeof(err), "%s/err.txt", directory);
        ASSERT(setenv("PATH", bin, 1) == 0);
        struct json_value input = {0};
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "user", "alice") && json_push_kv_str(&input, "host", "r2.lan") &&
            json_push_kv_str(&input, "route_input", route) && json_push_kv_str(&input, "command", "uptime") &&
            json_push_kv_int(&input, "timeout_s", 5) && json_push_kv_bool(&input, "dry_run", true));
        int code = sshrun_t_run_captured(&input, out, err);
        json_free(&input);
        char *text = NULL;
        struct json_value parsed = {0};
        struct stat st;
        const struct json_value *argv_list;
        ASSERT(read_entire_file(out, &text) == 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(lstat(marker, &st) != 0);
        ASSERT(sshrun_t_parse(text, &parsed));
        ASSERT_STR_EQ(json_get_str(json_get(&parsed, "schema")), "zcl.device.host.shell.v1");
        ASSERT(json_get_bool(json_get(&parsed, "dry_run")));
        ASSERT(json_get_bool(json_get(&parsed, "non_interactive")));
        ASSERT_EQ(json_get_int(json_get(&parsed, "timeout_s")), 5);
        ASSERT_STR_EQ(json_get_str(json_get(&parsed, "executable")), ssh);
        ASSERT_STR_EQ(json_get_str(json_get(&parsed, "kex_probe")), "skipped");
        argv_list = json_get(&parsed, "argv");
        ASSERT(sshrun_t_exec_argv_shape(argv_list));
        ASSERT(json_get(&parsed, "argv_mlkem") != NULL);
        ASSERT(strstr(text, "KexAlgorithms=sntrup761x25519-sha512@openssh.com") != NULL);
        ASSERT(strstr(text, "KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com") != NULL);
        ASSERT(strstr(text, "ConnectTimeout=10") != NULL);
        json_free(&parsed);
        free(text);
    } TEST_END
    if (prior) { (void)setenv("PATH", prior, 1); free(prior); }
    if (directory[0]) test_rm_rf(directory);
    return failures;
}

/* One fake resolved ssh: -Q kex answers the probe, every other shape is the
 * exec argv, and the body names the scenario. */
static const char *const sshrun_t_scripts[] = {
    /* 0: echo the argv it saw, one stderr line, exit 7. */
    "#!/bin/sh\nif [ \"$1\" = \"-Q\" ]; then echo sntrup761x25519-sha512@openssh.com; exit 0; fi\n"
    "echo \"saw:$*\"\necho remote-stderr >&2\nexit 7\n",
    /* 1: mlkem offered, echo, exit 0. */
    "#!/bin/sh\nif [ \"$1\" = \"-Q\" ]; then echo mlkem768x25519-sha256; "
    "echo sntrup761x25519-sha512@openssh.com; exit 0; fi\necho \"saw:$*\"\nexit 0\n",
    /* 2: 72 KiB of NUL bytes: truncation plus NUL sanitization. */
    "#!/bin/sh\nif [ \"$1\" = \"-Q\" ]; then echo sntrup761x25519-sha512@openssh.com; exit 0; fi\n"
    "/bin/dd if=/dev/zero bs=1024 count=72 2>/dev/null\nexit 0\n",
    /* 3: outlive a short deadline. */
    "#!/bin/sh\nif [ \"$1\" = \"-Q\" ]; then echo sntrup761x25519-sha512@openssh.com; exit 0; fi\n"
    "/bin/sleep 30\nexit 0\n",
};

static int sshrun_t_run_fake(const char *route, const char *command, const char *timeout_json,
    const char *out_path, const char *err_path)
{
    char text[4096];
    snprintf(text, sizeof(text),
        "{\"user\":\"alice\",\"host\":\"r2.lan\",\"route_input\":\"%s\",\"command\":\"%s\"%s%s}",
        route, command, timeout_json ? "," : "", timeout_json ? timeout_json : "");
    struct json_value input = {0};
    int code = -1;
    if (json_read(&input, text, strlen(text))) code = sshrun_t_run_captured(&input, out_path, err_path);
    json_free(&input);
    return code;
}

static int sshrun_t_exec_end_to_end(void)
{
    int failures = 0;
    char directory[1024] = {0};
    char *prior = getenv("PATH") ? strdup(getenv("PATH")) : NULL;
    TEST_CASE("device_host_ssh_run: bounded run captures both streams, exit code and timeout") {
        ASSERT(test_mkdtemp(directory, sizeof(directory), "device-host-shell-exec-run"));
        char bin[1200], ssh[1200], route[1200], out[1200], err[1200];
        snprintf(bin, sizeof(bin), "%s/bin", directory);
        ASSERT(mkdir(bin, 0700) == 0);
        snprintf(ssh, sizeof(ssh), "%s/ssh", bin);
        snprintf(route, sizeof(route), "%s/route.json", directory);
        ASSERT(sshrun_t_route_file(route));
        snprintf(out, sizeof(out), "%s/out.json", directory);
        snprintf(err, sizeof(err), "%s/err.txt", directory);
        ASSERT(setenv("PATH", bin, 1) == 0);

        /* A failing command: FAILED exit, exit_code 7, both streams kept. */
        ASSERT(sshrun_t_write(ssh, sshrun_t_scripts[0]));
        ASSERT_EQ(sshrun_t_run_fake(route, "uname -a", NULL, out, err), ZCL_COMMAND_EXIT_FAILED);
        char *text = NULL;
        struct json_value parsed = {0};
        const char *stdout_text;
        ASSERT(read_entire_file(out, &text) == 0);
        ASSERT(sshrun_t_parse(text, &parsed));
        ASSERT_STR_EQ(json_get_str(json_get(&parsed, "schema")), "zcl.device.host.shell.exec.v1");
        ASSERT(json_get_bool(json_get(&parsed, "non_interactive")));
        ASSERT_STR_EQ(json_get_str(json_get(&parsed, "user")), "alice");
        ASSERT_STR_EQ(json_get_str(json_get(&parsed, "host")), "r2.lan");
        ASSERT_STR_EQ(json_get_str(json_get(&parsed, "command")), "uname -a");
        ASSERT_EQ(json_get_int(json_get(&parsed, "exit_code")), 7);
        ASSERT(!json_get_bool(json_get(&parsed, "timed_out")));
        ASSERT(json_get(&parsed, "duration_ms") && json_get(&parsed, "duration_ms")->type == JSON_INT);
        stdout_text = json_get_str(json_get(&parsed, "stdout"));
        ASSERT(stdout_text && strstr(stdout_text, "saw:-o") != NULL);
        ASSERT(strstr(stdout_text, "-T") != NULL && strstr(stdout_text, "BatchMode=yes") != NULL);
        ASSERT(strstr(stdout_text, "ConnectTimeout=10") != NULL);
        ASSERT(strstr(stdout_text, "alice@r2.lan") != NULL && strstr(stdout_text, "uname -a") != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(&parsed, "stderr")), "remote-stderr\n");
        ASSERT(!json_get_bool(json_get(&parsed, "stdout_truncated")));
        ASSERT(!json_get_bool(json_get(&parsed, "stderr_truncated")));
        json_free(&parsed);
        free(text); text = NULL;

        /* The mlkem shape runs when the probe offers it: OK exit, exit 0. */
        ASSERT(sshrun_t_write(ssh, sshrun_t_scripts[1]));
        ASSERT_EQ(sshrun_t_run_fake(route, "uptime", NULL, out, err), ZCL_COMMAND_EXIT_OK);
        ASSERT(read_entire_file(out, &text) == 0);
        ASSERT(sshrun_t_parse(text, &parsed));
        ASSERT_EQ(json_get_int(json_get(&parsed, "exit_code")), 0);
        ASSERT(strstr(json_get_str(json_get(&parsed, "stdout")),
            "KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com") != NULL);
        json_free(&parsed);
        free(text); text = NULL;

        /* 72 KiB of NUL bytes: 65536 kept, NULs sanitized, truncated. */
        ASSERT(sshrun_t_write(ssh, sshrun_t_scripts[2]));
        ASSERT_EQ(sshrun_t_run_fake(route, "flood", "\"timeout_s\":10", out, err), ZCL_COMMAND_EXIT_OK);
        ASSERT(read_entire_file(out, &text) == 0);
        ASSERT(sshrun_t_parse(text, &parsed));
        ASSERT(json_get_bool(json_get(&parsed, "stdout_truncated")));
        stdout_text = json_get_str(json_get(&parsed, "stdout"));
        ASSERT(stdout_text && strlen(stdout_text) == 65536);
        bool all_marks = true;
        for (const char *p = stdout_text; *p; ++p) all_marks = all_marks && *p == '?';
        ASSERT(all_marks);
        json_free(&parsed);
        free(text); text = NULL;

        /* A command that outlives timeout_s: timed_out, only the ssh child
         * signalled, and the whole run still returns boundedly. */
        ASSERT(sshrun_t_write(ssh, sshrun_t_scripts[3]));
        ASSERT_EQ(sshrun_t_run_fake(route, "hang", "\"timeout_s\":1", out, err), ZCL_COMMAND_EXIT_FAILED);
        ASSERT(read_entire_file(out, &text) == 0);
        ASSERT(sshrun_t_parse(text, &parsed));
        ASSERT(json_get_bool(json_get(&parsed, "timed_out")));
        json_free(&parsed);
        free(text); text = NULL;
    } TEST_END
    if (prior) { (void)setenv("PATH", prior, 1); free(prior); }
    if (directory[0]) test_rm_rf(directory);
    return failures;
}
#endif

int test_device_host_ssh_run(void);
int test_device_host_ssh_run(void)
{
    int failures = 0;
#if defined(__linux__) || defined(__APPLE__)
    failures += sshrun_t_exec_argv_tokens() + sshrun_t_input_refusals();
    failures += sshrun_t_exec_dry_run() + sshrun_t_exec_end_to_end();
#endif
    return failures;
}
