/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Acceptance tests for dev.loop.job.start / dev.loop.job.wait / dev.loop.job.exec
 * (tools/command/native_dev_job*.c) against an isolated state root and a
 * throwaway git repository. The fixture jobs are `make` targets (argv[0]
 * make is on the allowlist) that print and exit with a chosen status. The
 * detached child is replaced by a thread running the same exec core with
 * the test hooks; production admission (devbuild / host build) is not run. */

#include "test/test_core.h"

#include "command/native_command.h"
#include "config/command_catalog.h"
#include "command/native_dev_job.h"
#include "command/native_dev_fleet_job.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/directory_compat.h"
#include "platform/time_compat.h"
#include "util/spawn.h"

#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
int test_dev_job(void);
int test_dev_job(void)
{
    printf("test_dev_job: skipped on Windows\n");
    return 0;
}
#else
#include <pthread.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define DJ_MAX_THREADS 16

static char g_repo[1024];
static pthread_t g_threads[DJ_MAX_THREADS];
static int g_nthreads;
static bool g_no_child; /* launch succeeds but nothing runs: a lost job */
static unsigned g_launch_count;

static void *dj_thread_main(void *arg)
{
    char *id = arg;
    (void)zcl_dev_job_exec_run(id);
    free(id);
    return NULL;
}

static bool dj_launch(const char *id)
{
    char *copy;
    ++g_launch_count;
    if (g_no_child)
        return true;
    copy = strdup(id);
    if (!copy || g_nthreads >= DJ_MAX_THREADS)
        abort();
    if (pthread_create(&g_threads[g_nthreads], NULL, dj_thread_main, copy) != 0)
        abort();
    g_nthreads++;
    return true;
}

static pid_t g_detached_pid;
static char g_installed_bin[1200];
static bool dj_launch_process(const char *id)
{
    char arg[256];
    if (!g_installed_bin[0] || snprintf(arg, sizeof(arg), "--job_id=%s", id) >= (int)sizeof(arg)) return false;
    pid_t pid = fork();
    if (pid == 0) { execl(g_installed_bin, g_installed_bin, "dev", "loop", "job", "exec", arg, (char *)NULL); _exit(127); }
    if (pid < 0) return false;
    g_detached_pid = pid; return true;
}

static void dj_join_all(void)
{
    for (int i = 0; i < g_nthreads; i++)
        (void)pthread_join(g_threads[i], NULL);
    g_nthreads = 0;
}

struct dj_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
    int64_t elapsed_ms;
};

static void dj_begin(struct dj_call *c)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    zcl_command_reply_init(&c->reply, "zcl.dev_job.v1");
}

static void dj_end(struct dj_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

/* Push argv: [argv0] or, for make, [make -f fx.mk <target>]. */
static void dj_push_argv(struct dj_call *c, const char *argv0,
                         const char *target)
{
    struct json_value arr, s;
    const char *items[4] = {argv0, "-f", "fx.mk", target};
    int count = strcmp(argv0, "make") == 0 ? 4 : 1;
    json_init(&arr);
    json_set_array(&arr);
    for (int i = 0; i < count; i++) {
        json_init(&s);
        json_set_str(&s, items[i]);
        (void)json_push_back(&arr, &s);
        json_free(&s);
    }
    (void)json_push_kv(&c->input, "argv", &arr);
    json_free(&arr);
}

static void dj_start(struct dj_call *c, const char *cwd, const char *argv0,
                     const char *target, bool dedupe)
{
    int64_t t0;
    dj_begin(c);
    (void)json_push_kv_str(&c->input, "cwd", cwd);
    (void)json_push_kv_bool(&c->input, "dedupe", dedupe);
    dj_push_argv(c, argv0, target);
    t0 = platform_time_monotonic_ms();
    zcl_native_handle_dev_job_start(&c->request, &c->reply);
    c->elapsed_ms = platform_time_monotonic_ms() - t0;
}

static void dj_wait(struct dj_call *c, const char *id, const char *log,
                    int64_t timeout_s, int64_t tail_lines)
{
    int64_t t0;
    dj_begin(c);
    if (id)
        (void)json_push_kv_str(&c->input, "job_id", id);
    if (log)
        (void)json_push_kv_str(&c->input, "log", log);
    if (timeout_s > 0)
        (void)json_push_kv_int(&c->input, "timeout_s", timeout_s);
    if (tail_lines > 0)
        (void)json_push_kv_int(&c->input, "tail_lines", tail_lines);
    t0 = platform_time_monotonic_ms();
    zcl_native_handle_dev_job_wait(&c->request, &c->reply);
    c->elapsed_ms = platform_time_monotonic_ms() - t0;
}

static bool dj_ok(const struct dj_call *c)
{
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

static const char *dj_str(const struct dj_call *c, const char *key)
{
    const char *s = json_get_str(json_get(&c->reply.data, key));
    return s ? s : "";
}

static int64_t dj_int(const struct dj_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

static bool dj_array_has(const struct dj_call *c, const char *key,
                         const char *needle)
{
    const struct json_value *a = json_get(&c->reply.data, key);
    for (size_t i = 0; a && i < json_size(a); i++) {
        const char *s = json_get_str(json_at(a, i));
        if (s && strstr(s, needle))
            return true;
    }
    return false;
}

static size_t dj_array_size(const struct dj_call *c, const char *key)
{
    const struct json_value *a = json_get(&c->reply.data, key);
    return a ? json_size(a) : 0;
}

static bool dj_array_lines_capped(const struct dj_call *c, const char *key)
{
    const struct json_value *a = json_get(&c->reply.data, key);
    for (size_t i = 0; a && i < json_size(a); i++) {
        const char *s = json_get_str(json_at(a, i));
        if (!s || strlen(s) > ZCL_DEV_JOB_LINE_MAX)
            return false;
    }
    return true;
}

static bool dj_error_is(const struct dj_call *c, const char *code)
{
    return c->reply.status != ZCL_COMMAND_STATUS_PASSED &&
           strcmp(c->reply.error.code, code) == 0;
}

static const char *dj_fleet_response;
static int dj_fleet_calls;
static bool dj_fleet_timeout;
static bool dj_fleet_argv_ok;
static bool dj_fleet_expect_cold;
static bool dj_fleet_prefix_ok(const char *const argv[])
{
    return !strcmp(argv[0], "ssh") && !strcmp(argv[1], "-o") &&
        !strcmp(argv[2], "BatchMode=yes") && !strcmp(argv[4], "StrictHostKeyChecking=yes") &&
        !strcmp(argv[5], "--") && !strcmp(argv[6], "r2") &&
        !strcmp(argv[7], "/opt/z23-dev") && !strcmp(argv[8], "dev") &&
        !strcmp(argv[9], "fleet") && !strcmp(argv[10], "job");
}

static int dj_fleet_transport(const char *const argv[], char *out, size_t cap,
                              int timeout_ms, bool *timed_out)
{
    (void)timeout_ms;
    dj_fleet_calls++;
    *timed_out = dj_fleet_timeout;
    dj_fleet_argv_ok = dj_fleet_prefix_ok(argv);
    bool cold = false;
    for (size_t i = 0; argv[i]; i++)
        if (!strcmp(argv[i], "--no_cache=true")) cold = true;
    dj_fleet_argv_ok = dj_fleet_argv_ok && cold == dj_fleet_expect_cold;
    if (!strcmp(argv[11], "--operation=wait"))
        dj_fleet_argv_ok = dj_fleet_argv_ok && !strcmp(argv[13], "--timeout_s=1");
    snprintf(out, cap, "%s", dj_fleet_response);
    return dj_fleet_timeout ? 124 : (strstr(dj_fleet_response, "SOURCE_MISMATCH") ? 1 : 0);
}

static bool dj_fleet_one(const char *op, const char *response, bool want_ok)
{
    struct dj_call c;
    dj_begin(&c);
    (void)json_push_kv_str(&c.input, "operation", op);
    (void)json_push_kv_str(&c.input, "peer", "r2");
    (void)json_push_kv_str(&c.input, "peer_binary", "/opt/z23-dev");
    if (!strcmp(op, "start")) {
        (void)json_push_kv_str(&c.input, "cwd", "/work/tree");
        (void)json_push_kv_str(&c.input, "expected_head", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        (void)json_push_kv_str(&c.input, "task", "test");
        (void)json_push_kv_str(&c.input, "group", "dev_job");
    } else {
        (void)json_push_kv_str(&c.input, "job_id", "job1");
        (void)json_push_kv_int(&c.input, "timeout_s", 1);
    }
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "dev.fleet.job", NULL);
    char why[256];
    bool valid = spec && zcl_command_registry_input_validate(spec, &c.input, why, sizeof why);
    dj_fleet_response = response;
    dj_fleet_calls = 0;
    dj_fleet_argv_ok = false;
    zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
    bool ok = valid && dj_fleet_calls == 1 && dj_fleet_argv_ok &&
        (want_ok ? dj_ok(&c) : dj_error_is(&c, "PEER_OUTCOME_UNKNOWN"));
    dj_end(&c);
    return ok;
}

static bool dj_fleet_followup_input(struct dj_call *c, const char *op, const char *slot)
{
    bool ok = json_push_kv_str(&c->input, "operation", op) &&
        json_push_kv_str(&c->input, "peer", "r2") && json_push_kv_str(&c->input, "peer_binary", slot);
    if (!strcmp(op, "start"))
        return ok && json_push_kv_str(&c->input, "cwd", "/work/tree") &&
            json_push_kv_str(&c->input, "expected_head", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") &&
            json_push_kv_str(&c->input, "task", "build");
    return ok && json_push_kv_str(&c->input, "job_id", "job1") && json_push_kv_int(&c->input, "timeout_s", 1);
}

static bool dj_fleet_followup_next(const struct dj_call *c, const char *slot)
{
    struct json_value next = {0};
    bool ok = !strcmp(c->reply.next[0].command, "dev.fleet.job") &&
        json_read(&next, c->reply.next[0].input_json, strlen(c->reply.next[0].input_json)) &&
        !strcmp(json_get_str(json_get(&next, "operation")), "wait") &&
        !strcmp(json_get_str(json_get(&next, "peer")), "r2") &&
        !strcmp(json_get_str(json_get(&next, "peer_binary")), slot) &&
        !strcmp(json_get_str(json_get(&next, "job_id")), "job1");
    json_free(&next); return ok;
}

static bool dj_fleet_followup_data(const struct dj_call *c, const char *slot,
                                   bool expect_next, bool oversized)
{
    return dj_ok(c) && dj_fleet_calls == 1 && !json_get(&c->reply.data, "next") &&
        !strcmp(dj_str(c, "peer"), "r2") && !strcmp(dj_str(c, "peer_binary"), slot) &&
        !strcmp(dj_str(c, "job_id"), "job1") && c->reply.next_count == (expect_next ? 1u : 0u) &&
        (json_get(&c->reply.data, "next_unavailable") != NULL) == oversized;
}

static bool dj_fleet_followup_case(const char *op, const char *state, const char *slot,
                                   bool expect_next, bool oversized)
{
    char response[768];
    (void)snprintf(response, sizeof response,
        "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,"
        "\"data\":{\"state\":\"%s\",\"job_id\":\"job1\",\"preflight_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"next\":\"z23-dev dev loop job wait --job_id=<job_id>\"}}", state);
    struct dj_call c; dj_begin(&c);
    bool ok = dj_fleet_followup_input(&c, op, slot);
    dj_fleet_response = response; dj_fleet_calls = 0;
    if (ok) zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
    ok = ok && dj_fleet_followup_data(&c, slot, expect_next, oversized);
    if (ok && expect_next) ok = dj_fleet_followup_next(&c, slot);
    dj_end(&c); return ok;
}

static int dj_fleet_followup_cases(void)
{
    int failures = 0;
    zcl_fleet_job_set_test_transport(dj_fleet_transport);
    if (!dj_fleet_followup_case("start", "started", "/opt/z23-dev", true, false)) ++failures;
    if (!dj_fleet_followup_case("start", "attached", "/opt/z23-dev", true, false)) ++failures;
    if (!dj_fleet_followup_case("wait", "running", "/opt/z23-dev", true, false)) ++failures;
    if (!dj_fleet_followup_case("wait", "passed", "/opt/z23-dev", false, false)) ++failures;
    if (!dj_fleet_followup_case("wait", "failed", "/opt/z23-dev", false, false)) ++failures;
    if (!dj_fleet_followup_case("wait", "lost", "/opt/z23-dev", false, false)) ++failures;
    char slot[1024]; size_t at = 0;
    for (unsigned i = 0; i < 4; ++i) {
        slot[at++] = '/'; memset(slot + at, 'x', 240); at += 240;
    }
    memcpy(slot + at, "/z23-dev", sizeof "/z23-dev");
    if (!dj_fleet_followup_case("start", "started", slot, false, true)) ++failures;
    zcl_fleet_job_set_test_transport(NULL);
    printf("dev.fleet.job: peer follow-up %s\n", failures ? "FAIL" : "PASS");
    return failures;
}

static int dj_followup_mutation;
static bool dj_followup_tunnel_route(const char *peer, char *route, size_t cap)
{
    if (!peer || !*peer) return false;
    int n = snprintf(route, cap, "test-tmp/%s-e1/client.json", peer);
    return n > 0 && (size_t)n < cap;
}

static int dj_followup_tunnel_transport(const char *const argv[], char *out, size_t cap,
                                        int timeout_ms, bool *timed_out)
{
    (void)argv; (void)timeout_ms;
    *timed_out = false;
    snprintf(out, cap, "%s", dj_fleet_response);
    return 0;
}

static bool dj_followup_next_is_tunnel(const struct json_value *result)
{
    const struct json_value *next = json_get(result, "next");
    if (!next || json_size(next) != 1) return false;
    const struct json_value *nin = json_get(json_at(next, 0), "input");
    return nin && !strcmp(json_get_str(json_get(nin, "transport")), "tunnel");
}

static void dj_followup_handler(const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    zcl_native_handle_dev_fleet_job(request, reply);
    if (!dj_followup_mutation || reply->status != ZCL_COMMAND_STATUS_PASSED) return;
    static const char *const bad[] = {
        "",
        "{\"operation\":\"wait\",\"peer\":\"r2\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"other\"}",
        "{\"operation\":\"wait\",\"peer\":\"other\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\"}",
        "{\"operation\":\"wait\",\"peer\":\"r2\",\"peer_binary\":\"/other/z23-dev\",\"job_id\":\"job1\"}",
        "{\"operation\":\"start\",\"peer\":\"r2\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\"}",
        "{\"operation\":\"wait\",\"peer\":\"r2\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\",\"cursor\":\"1\"}",
        "{\"operation\":\"wait\",\"peer\":\"r2\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\"}",
        "{\"operation\":\"wait\",\"peer\":\"r2\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\",\"transport\":\"tunnel\"}",
        "{\"operation\":\"wait\",\"peer\":\"r2\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\",\"transport\":\"ssh\"}"
    };
    reply->next_count = 0;
    (void)zcl_command_reply_add_next(reply, "dev.fleet.job", bad[dj_followup_mutation], "test");
}

static bool dj_followup_wire_valid(const struct json_value *result, enum zcl_command_exit code,
                                   int mutation, bool terminal)
{
    if (mutation) return code == ZCL_COMMAND_EXIT_INTERNAL &&
        !strcmp(json_get_str(json_get(json_get(result, "error"), "code")), "RESPONSE_NEXT_UNVALIDATABLE");
    return code == ZCL_COMMAND_EXIT_OK &&
        !strcmp(json_get_str(json_get(json_get(result, "data"), "job_id")), "job1") &&
        json_size(json_get(result, "next")) == (terminal ? 0u : 1u);
}

static bool dj_followup_start_wire_valid(const struct json_value *result, const char *slot, bool oversized)
{
    const struct json_value *data = json_get(result, "data");
    return !strcmp(json_get_str(json_get(data, "job_id")), "job1") &&
        !strcmp(json_get_str(json_get(data, "peer_binary")), slot) &&
        json_size(json_get(result, "next")) == (oversized ? 0u : 1u) &&
        (json_get(data, "next_unavailable") != NULL) == oversized;
}

static bool dj_followup_exec_wire(const struct json_value *input, struct json_value *result,
                                  enum zcl_command_exit *exit_code)
{
    const struct zcl_command_spec *base = zcl_command_registry_find(zcl_command_catalog(), "dev.fleet.job", NULL);
    if (!base) return false;
    struct zcl_command_spec spec = *base;
    spec.availability = ZCL_COMMAND_READY; spec.handler = dj_followup_handler;
    struct zcl_command_registry registry = {.commands = &spec, .count = 1};
    struct zcl_command_context context = {.registry = &registry, .operator_lane = "dev",
        .granted_capabilities = ~(uint64_t)0, .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    char wire[8192];
    *exit_code = ZCL_COMMAND_EXIT_OK;
    size_t n = zcl_command_registry_execute_json(&registry, &spec, &context, input, false,
        spec.path, "normal", 0, 0, NULL, wire, sizeof wire, exit_code);
    return n > 0 && json_read(result, wire, n);
}

static bool dj_followup_serialized_ex(int mutation, bool terminal, bool tunnel)
{
    struct json_value input = {0}, result = {0}; json_set_object(&input);
    bool ok = json_push_kv_str(&input, "operation", "wait") && json_push_kv_str(&input, "peer", "r2") &&
        json_push_kv_str(&input, "peer_binary", "/opt/z23-dev") && json_push_kv_str(&input, "job_id", "job1") &&
        json_push_kv_int(&input, "timeout_s", 1) &&
        (!tunnel || json_push_kv_str(&input, "transport", "tunnel"));
    static const char running[] = "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,\"data\":{\"state\":\"running\",\"job_id\":\"job1\"}}";
    static const char done[] = "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,\"data\":{\"state\":\"passed\",\"job_id\":\"job1\"}}";
    dj_fleet_response = terminal ? done : running; dj_followup_mutation = mutation;
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_OK;
    ok = ok && dj_followup_exec_wire(&input, &result, &exit_code);
    ok = ok && dj_followup_wire_valid(&result, exit_code, mutation, terminal);
    if (ok && tunnel && !mutation && !terminal) ok = dj_followup_next_is_tunnel(&result);
    json_free(&result); json_free(&input); dj_followup_mutation = 0;
    return ok;
}

static bool dj_followup_serialized(int mutation, bool terminal)
{
    return dj_followup_serialized_ex(mutation, terminal, false);
}

static void dj_followup_fill_slot(char slot[1024], bool oversized)
{
    if (!oversized) {
        memcpy(slot, "/opt/z23-dev", sizeof "/opt/z23-dev");
        return;
    }
    size_t at = 0;
    for (unsigned i = 0; i < 4; ++i) {
        slot[at++] = '/';
        memset(slot + at, 'x', 240);
        at += 240;
    }
    memcpy(slot + at, "/z23-dev", sizeof "/z23-dev");
}

static bool dj_followup_serialized_start(bool oversized, bool tunnel)
{
    char slot[1024];
    dj_followup_fill_slot(slot, oversized);
    struct json_value input = {0}, result = {0}; json_set_object(&input);
    bool ok = json_push_kv_str(&input, "operation", "start") && json_push_kv_str(&input, "peer", "r2") &&
        json_push_kv_str(&input, "peer_binary", slot) && json_push_kv_str(&input, "cwd", "/work/tree") &&
        json_push_kv_str(&input, "expected_head", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") &&
        json_push_kv_str(&input, "task", "lint") &&
        (!tunnel || json_push_kv_str(&input, "transport", "tunnel"));
    dj_fleet_response = "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,\"data\":{\"state\":\"started\",\"job_id\":\"job1\",\"preflight_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}";
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_OK;
    ok = ok && dj_followup_exec_wire(&input, &result, &exit_code) && exit_code == ZCL_COMMAND_EXIT_OK;
    ok = ok && dj_followup_start_wire_valid(&result, slot, oversized);
    if (ok && tunnel && !oversized) ok = dj_followup_next_is_tunnel(&result);
    json_free(&result); json_free(&input); return ok;
}

static int dj_followup_tunnel_serialization_cases(void)
{
    int failures = 0;
    zcl_fleet_job_set_test_transport(dj_followup_tunnel_transport);
    zcl_fleet_job_set_test_tunnel_route(dj_followup_tunnel_route);
    if (!dj_followup_serialized_ex(0, false, true)) ++failures;
    if (!dj_followup_serialized_ex(0, true, true)) ++failures;
    if (!dj_followup_serialized_start(false, true)) ++failures;
    if (!dj_followup_serialized_start(true, true)) ++failures;
    if (!dj_followup_serialized_ex(6, false, true)) ++failures;
    if (!dj_followup_serialized_ex(8, false, true)) ++failures;
    zcl_fleet_job_set_test_tunnel_route(NULL);
    return failures;
}

static int dj_followup_serialization_cases(void)
{
    int failures = 0;
    zcl_fleet_job_set_test_transport(dj_fleet_transport);
    if (!dj_followup_serialized(0, false) || !dj_followup_serialized(0, true)) ++failures;
    if (!dj_followup_serialized_start(false, false) || !dj_followup_serialized_start(true, false)) ++failures;
    for (int i = 1; i <= 5; ++i) if (!dj_followup_serialized(i, false)) ++failures;
    if (!dj_followup_serialized(6, true) || !dj_followup_serialized(7, false)) ++failures;
    failures += dj_followup_tunnel_serialization_cases();
    zcl_fleet_job_set_test_transport(NULL);
    printf("dev.fleet.job: serialized next %s\n", failures ? "FAIL" : "PASS");
    return failures;
}

static int dj_fleet_registry_rejects_argv(void)
{
    struct json_value input, argv;
    json_init(&input); json_set_object(&input);
    json_init(&argv); json_set_array(&argv);
    bool built = json_push_kv_str(&input, "operation", "start") &&
        json_push_kv_str(&input, "cwd", "/work/tree") &&
        json_push_kv_str(&input, "expected_head", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") &&
        json_push_kv_str(&input, "task", "lint") && json_push_kv(&input, "argv", &argv);
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "dev.fleet.job", NULL);
    char why[256];
    bool rejected = built && spec && !zcl_command_registry_input_validate(spec, &input, why, sizeof why);
    json_free(&argv); json_free(&input);
    if (!rejected) printf("dev.fleet.job public argv rejected... FAIL\n");
    return rejected ? 0 : 1;
}

static int dj_fleet_peer_cases(void)
{
    static const char prefix[] = "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,\"data\":";
    static const char *const bodies[] = {
        "{\"state\":\"started\",\"job_id\":\"job1\",\"preflight_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}",
        "{\"state\":\"started\",\"job_id\":\"job1\",\"preflight_head\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}}",
        "{\"state\":\"invented\",\"job_id\":\"job1\",\"preflight_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}",
        "{\"state\":\"passed\",\"job_id\":\"job1\"}}",
        "{\"state\":\"passed\",\"job_id\":\"other\"}}",
        "{\"state\":\"invented\",\"job_id\":\"job1\"}}",
        "broken"
    };
    int failures = 0;
    zcl_fleet_job_set_test_transport(dj_fleet_transport);
    for (size_t i = 0; i < sizeof bodies / sizeof bodies[0]; i++) {
        char response[512];
        snprintf(response, sizeof response, "%s%s", prefix, bodies[i]);
        bool ok = dj_fleet_one(i < 3 ? "start" : "wait", response, i == 0 || i == 3);
        if (!ok) { printf("dev.fleet.job peer row %zu... FAIL\n", i); failures++; }
    }
    zcl_fleet_job_set_test_transport(NULL);
    return failures;
}

static int dj_fleet_refusal_cases(void)
{
    static const struct { const char *status, *mutation; bool timeout, start, refused; } cases[] = {
        {"failed", ",\"mutated\":false", false, false, true},
        {"blocked", ",\"mutated\":false", false, false, true},
        {"failed", ",\"mutated\":false", true, true, false},
        {"failed", ",\"mutated\":true", false, true, false},
        {"failed", "", false, true, false},
        {"passed", ",\"mutated\":false", false, true, false},
    };
    int failures = 0;
    zcl_fleet_job_set_test_transport(dj_fleet_transport);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        struct dj_call c;
        char response[512];
        snprintf(response, sizeof response,
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":false,"
            "\"status\":\"%s\",\"error\":{\"code\":\"SOURCE_MISMATCH\","
            "\"message\":\"tracked source changed\"%s}}", cases[i].status, cases[i].mutation);
        dj_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", cases[i].start ? "start" : "wait");
        (void)json_push_kv_str(&c.input, "peer", "r2");
        (void)json_push_kv_str(&c.input, "peer_binary", "/opt/z23-dev");
        if (cases[i].start) {
            (void)json_push_kv_str(&c.input, "cwd", "/work/tree");
            (void)json_push_kv_str(&c.input, "expected_head", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
            (void)json_push_kv_str(&c.input, "task", "test");
            (void)json_push_kv_str(&c.input, "group", "dev_job");
        } else (void)json_push_kv_str(&c.input, "job_id", "job1");
        dj_fleet_response = response; dj_fleet_calls = 0; dj_fleet_timeout = cases[i].timeout;
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        bool ok = dj_fleet_calls == 1 && dj_error_is(&c, cases[i].refused ? "PEER_REFUSED" : "PEER_OUTCOME_UNKNOWN") &&
            c.reply.error.mutated == (cases[i].start && !cases[i].refused);
        if (cases[i].refused) ok = ok && strstr(c.reply.error.evidence, "SOURCE_MISMATCH") &&
                                      strstr(c.reply.error.evidence, "tracked source changed");
        if (!ok) { printf("dev.fleet.job refusal row %zu... FAIL\n", i); failures++; }
        dj_end(&c);
    }
    dj_fleet_timeout = false;
    zcl_fleet_job_set_test_transport(NULL);
    return failures;
}

/* ── fixtures ────────────────────────────────────────────────────────────── */

static void dj_git(const char *dir, const char *a, const char *b,
                   const char *c, const char *d, const char *e)
{
    const char *argv[] = {"git", "-c", "user.name=t", "-c",
                          "user.email=t@example.invalid", "-c",
                          "commit.gpgsign=false", a, b, c, d, e, NULL};
    char out[512];
    if (zcl_spawn_capture_in_dir_observed(argv, dir, out, sizeof(out), 20000,
                                          NULL) != 0) {
        fprintf(stderr, "dev_job fixture: git %s failed: %s\n", a, out);
        abort();
    }
}

static void dj_write_makefile(const char *dir)
{
    char path[1100];
    FILE *f;
    (void)snprintf(path, sizeof(path), "%s/fx.mk", dir);
    f = fopen(path, "w");
    if (!f)
        abort();
    (void)fputs("ok:\n\t@echo hello-out\n\t@echo FAIL-in-name\n"
                "slow:\n\t@sleep 3\n\t@echo slow-done\n"
                "bad:\n\t@echo error: boom\n\t@exit 7 # make reports its own status 2\n"
                "big:\n\t@i=0; while [ $$i -lt 200 ]; do "
                "echo line-$$i-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; "
                "i=$$((i+1)); done\n",
                f);
    (void)fclose(f);
}

static char g_saved_state[4096];
static bool g_had_state;

static void dj_isolate(void)
{
    char base[512], state[1024];
    const char *old = getenv("XDG_STATE_HOME");
    g_had_state = old != NULL;
    if (old)
        (void)snprintf(g_saved_state, sizeof(g_saved_state), "%s", old);
    test_make_tmpdir(base, sizeof(base), "dev_job", "rig");
    (void)snprintf(state, sizeof(state), "%s/state", base);
    (void)snprintf(g_repo, sizeof(g_repo), "%s/repo", base);
    if (mkdir(state, 0700) != 0 || mkdir(g_repo, 0700) != 0 ||
        setenv("XDG_STATE_HOME", state, 1) != 0) {
        fprintf(stderr, "dev_job fixture: cannot isolate\n");
        abort();
    }
    dj_git(g_repo, "init", "-q", NULL, NULL, NULL);
    dj_git(g_repo, "commit", "-q", "--allow-empty", "-m", "fixture");
    dj_write_makefile(g_repo);
}

static bool dj_fleet_local_refusal(const char *head)
{
    struct dj_call c;
    dj_begin(&c);
    (void)json_push_kv_str(&c.input, "operation", "start");
    (void)json_push_kv_str(&c.input, "cwd", g_repo);
    (void)json_push_kv_str(&c.input, "expected_head", head);
    (void)json_push_kv_str(&c.input, "task", "test");
    (void)json_push_kv_str(&c.input, "group", "dev_job");
    zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
    bool ok = dj_error_is(&c, "SOURCE_MISMATCH");
    dj_end(&c);
    return ok;
}

static int dj_fleet_source_refusals(void)
{
    int failures = 0;
    const char *rev[] = {"git", "rev-parse", "HEAD", NULL};
    char head[128] = {0};
    bool have_head = zcl_spawn_capture_in_dir_observed(rev, g_repo, head, sizeof head, 15000, NULL) == 0;
    head[strcspn(head, "\r\n")] = 0;
    if (!have_head || !dj_fleet_local_refusal("0000000000000000000000000000000000000000")) {
        printf("dev.fleet.job wrong HEAD... FAIL\n"); failures++;
    }
    dj_git(g_repo, "add", "fx.mk", NULL, NULL, NULL);
    if (!have_head || !dj_fleet_local_refusal(head)) {
        printf("dev.fleet.job dirty tracked source... FAIL\n"); failures++;
    }
    dj_git(g_repo, "reset", "-q", "--", "fx.mk", NULL);
    return failures;
}

static int dj_fleet_shape_cases(void)
{
    int failures = 0;
    const char *rev[] = {"git", "rev-parse", "HEAD", NULL};
    char head[128] = {0};
    bool got = zcl_spawn_capture_in_dir_observed(rev, g_repo, head, sizeof head, 15000, NULL) == 0;
    head[strcspn(head, "\r\n")] = 0;
    g_no_child = true;
    zcl_fleet_job_set_test_transport(dj_fleet_transport);
    for (int i = 0; i < 4; i++) {
        struct dj_call c;
        dj_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", "start");
        (void)json_push_kv_str(&c.input, "cwd", g_repo);
        (void)json_push_kv_str(&c.input, "expected_head", head);
        (void)json_push_kv_str(&c.input, "task", "test");
        (void)json_push_kv_str(&c.input, "group", "dev_job");
        if (i == 0) (void)json_push_kv_int(&c.input, "peer", 7);
        if (i == 1) (void)json_push_kv_str(&c.input, "timeout_s", "60");
        if (i == 2) (void)json_push_kv_str(&c.input, "peer", "");
        if (i == 3) (void)json_push_kv_str(&c.input, "peer_binary", "/opt/z23-dev");
        dj_fleet_calls = 0;
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        if (!got || !dj_error_is(&c, "INVALID_INPUT") || dj_fleet_calls != 0) {
            printf("dev.fleet.job malformed input row %d... FAIL\n", i); failures++;
        }
        dj_end(&c);
    }
    zcl_fleet_job_set_test_transport(NULL);
    g_no_child = false;
    return failures;
}

static bool dj_fleet_cache_input(struct dj_call *c, const char *head, int mode)
{
    return json_push_kv_str(&c->input, "operation", "start") &&
        json_push_kv_str(&c->input, "cwd", g_repo) &&
        json_push_kv_str(&c->input, "expected_head", head) &&
        json_push_kv_str(&c->input, "task", "test") &&
        json_push_kv_str(&c->input, "group", "dev_job") &&
        (mode == 0 || json_push_kv_bool(&c->input, "no_cache", mode == 2));
}

static int dj_fleet_cache_local_cases(void)
{
    const char *rev[] = {"git", "rev-parse", "HEAD", NULL}; char head[128] = {0};
    if (zcl_spawn_capture_in_dir_observed(rev, g_repo, head, sizeof head, 15000, NULL) != 0) return 1;
    head[strcspn(head, "\r\n")] = 0;
    int failures = 0; g_no_child = true;
    for (int i = 0; i < 3; i++) {
        struct dj_call c; struct json_value handle; json_init(&handle); dj_begin(&c);
        bool ok = dj_fleet_cache_input(&c, head, i);
        if (ok) zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ok = ok && dj_ok(&c) && zcl_dev_job_read_handle(dj_str(&c, "job_id"), &handle);
        const struct json_value *argv = json_get(&handle, "argv");
        ok = ok && json_size(argv) == (i == 2 ? 6u : 5u) &&
             !strcmp(json_get_str(json_at(argv, 4)), "ONLY=dev_job");
        if (ok && i == 2) ok = !strcmp(json_get_str(json_at(argv, 5)), "T_FAST_EXACT_ARGS=--no-cache");
        if (!ok) { printf("dev.fleet.job cache local %d... FAIL\n", i); failures++; }
        json_free(&handle); dj_end(&c);
    }
    g_no_child = false; return failures;
}

static int dj_fleet_cache_refusals(void)
{
    int failures = 0;
    for (int i = 0; i < 4; i++) {
        struct dj_call c; dj_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", i == 3 ? "wait" : "start");
        (void)json_push_kv_str(&c.input, "task", i == 2 ? "lint" : "test");
        if (i == 0) (void)json_push_kv_str(&c.input, "no_cache", "true");
        else if (i == 1) (void)json_push_kv_int(&c.input, "no_cache", 1);
        else (void)json_push_kv_bool(&c.input, "no_cache", false);
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        if (!dj_error_is(&c, "INVALID_INPUT")) failures++;
        dj_end(&c);
    }
    return failures;
}

static int dj_fleet_cache_peer_case(void)
{
    static const char response[] = "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,\"data\":{\"state\":\"started\",\"job_id\":\"job1\",\"preflight_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}";
    struct dj_call c; dj_begin(&c);
    bool ok = dj_fleet_cache_input(&c, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 2) &&
        json_push_kv_str(&c.input, "peer", "r2") && json_push_kv_str(&c.input, "peer_binary", "/opt/z23-dev");
    dj_fleet_response = response; dj_fleet_calls = 0; dj_fleet_argv_ok = false; dj_fleet_expect_cold = true;
    zcl_fleet_job_set_test_transport(dj_fleet_transport);
    if (ok) zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
    ok = ok && dj_ok(&c) && dj_fleet_calls == 1 && dj_fleet_argv_ok;
    zcl_fleet_job_set_test_transport(NULL); dj_fleet_expect_cold = false; dj_end(&c);
    return ok ? 0 : 1;
}

static int dj_fleet_cache_cli_case(void)
{
    static const char response[] = "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,\"data\":{\"state\":\"started\",\"job_id\":\"job1\",\"preflight_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}";
    const char *args[] = {"fleet", "job", "--operation=start", "--peer=r2", "--peer_binary=/opt/z23-dev",
        "--cwd=/work/tree", "--expected_head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--task=test", "--group=dev_job", "--no_cache=true", "--json"};
    dj_fleet_response = response; dj_fleet_calls = 0; dj_fleet_argv_ok = false; dj_fleet_expect_cold = true;
    zcl_fleet_job_set_test_transport(dj_fleet_transport);
    /* The test binary has the release catalog: a valid flag reaches the
     * compatibility boundary, while a malformed value fails normalization. */
    int rc = zcl_native_command_main("dev", args, 11, "", 0, CHAIN_MAIN, false);
    args[9] = "--no_cache=not_bool";
    int invalid = zcl_native_command_main("dev", args, 11, "", 0, CHAIN_MAIN, false);
    zcl_fleet_job_set_test_transport(NULL); dj_fleet_expect_cold = false;
    return rc == ZCL_COMMAND_EXIT_BLOCKED && invalid == ZCL_COMMAND_EXIT_INVALID &&
           dj_fleet_calls == 0 ? 0 : 1;
}

static int dj_fleet_cache_registry_case(void)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "dev.fleet.job", NULL);
    char why[256]; int failures = 0;
    for (int i = 0; i < 3; i++) {
        struct json_value input; json_init(&input); json_set_object(&input);
        if (i < 2) (void)json_push_kv_bool(&input, "no_cache", i == 1);
        else (void)json_push_kv_str(&input, "no_cache", "true");
        bool valid = spec && zcl_command_registry_input_validate(spec, &input, why, sizeof why);
        if (valid != (i < 2)) failures++;
        json_free(&input);
    }
    return failures;
}

static void dj_restore(void)
{
    if (g_had_state)
        (void)setenv("XDG_STATE_HOME", g_saved_state, 1);
    else
        (void)unsetenv("XDG_STATE_HOME");
}

/* A pid that is certainly dead: a forked child that exited and was reaped. */
static long dj_dead_pid(void)
{
    pid_t p = fork();
    if (p == 0)
        _exit(0);
    if (p < 0)
        abort();
    (void)waitpid(p, NULL, 0);
    return (long)p;
}

static void dj_write_pid(const char *id, long pid)
{
    char dir[4096], path[4200];
    FILE *f;
    if (!zcl_dev_job_dir(id, dir, sizeof(dir)))
        abort();
    (void)snprintf(path, sizeof(path), "%s/pid", dir);
    f = fopen(path, "w");
    if (!f)
        abort();
    (void)fprintf(f, "%ld\n", pid);
    (void)fclose(f);
}

static enum os_proc_liveness dj_unknown_pid(uint64_t pid)
{
    (void)pid;
    return OS_PROC_LIVENESS_UNKNOWN;
}

static enum os_proc_liveness dj_dead_observation(uint64_t pid)
{
    (void)pid;
    return OS_PROC_LIVENESS_DEAD;
}

static int dj_test_unknown_liveness(struct zcl_dev_job_hooks *hooks)
{
    int failures = 0;
    struct dj_call c, w, duplicate;
    char id[128], log[4096];
    TEST("dev.job: unknown liveness stays nonterminal until rc") {
        g_no_child = true;
        dj_start(&c, g_repo, "make", "ok", true);
        g_no_child = false;
        ASSERT(dj_ok(&c));
        (void)snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id"));
        (void)snprintf(log, sizeof(log), "%s", dj_str(&c, "log"));
        dj_write_pid(id, 123);
        hooks->pid_liveness = dj_unknown_pid;
        dj_wait(&w, id, NULL, 1, 0);
        ASSERT_STR_EQ(dj_str(&w, "state"), "running");
        dj_end(&w);
        dj_start(&duplicate, g_repo, "make", "ok", true);
        ASSERT_STR_EQ(dj_str(&duplicate, "state"), "attached");
        ASSERT_STR_EQ(dj_str(&duplicate, "job_id"), id);
        dj_end(&duplicate);
        hooks->pid_liveness = dj_dead_observation;
        dj_wait(&w, id, NULL, 1, 0);
        ASSERT_STR_EQ(dj_str(&w, "state"), "lost");
        dj_end(&w);
        hooks->pid_liveness = dj_unknown_pid;
        FILE *f = fopen(log, "w");
        ASSERT(f != NULL);
        ASSERT(fputs("rc=3\n", f) >= 0);
        ASSERT_EQ(fclose(f), 0);
        dj_wait(&w, id, NULL, 1, 0);
        ASSERT_STR_EQ(dj_str(&w, "state"), "failed");
        ASSERT_EQ(dj_int(&w, "rc"), 3);
        dj_end(&w);
        hooks->pid_liveness = NULL;
        dj_end(&c);
        PASS();
    } _test_next:;
    hooks->pid_liveness = NULL;
    g_no_child = false;
    return failures;
}

static bool dj_android_file(const char *path, const char *text, mode_t mode)
{
    FILE *f = fopen(path, "w");
    if (!f) return false;
    bool ok = fputs(text, f) >= 0;
    if (fclose(f) != 0) ok = false;
    return ok && chmod(path, mode) == 0;
}
static bool dj_android_dir(const char *root, const char *part)
{
    char path[2048]; int n = snprintf(path, sizeof(path), "%s/%s", root, part);
    return n > 0 && (size_t)n < sizeof(path) && mkdir(path, 0700) == 0;
}
static bool dj_android_child(const char *root, const char *part, mode_t mode)
{
    char path[2048]; int n = snprintf(path, sizeof(path), "%s/%s", root, part);
    return n > 0 && (size_t)n < sizeof(path) && dj_android_file(path, "fixture", mode);
}
static bool dj_android_fixture_tools(void)
{
    const char *required[] = {"/usr/bin/unzip", "/usr/bin/7z"};
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); i++)
        if (access(required[i], X_OK) != 0) { fprintf(stderr, "Android verify fixture requires %s\n", required[i]); return false; }
    return true;
}

static bool dj_android_fixture(char *lane, size_t cap)
{
    if (!dj_android_fixture_tools()) return false;
    if (!dj_android_dir(g_repo, "apps") || !dj_android_dir(g_repo, "apps/z23android") ||
        !dj_android_child(g_repo, ".gitignore", 0600)) return false;
    char path[2048]; snprintf(path, sizeof(path), "%s/.gitignore", g_repo);
    if (!dj_android_file(path, "/build/\n/vendor/cross/\n", 0600)) return false;
    snprintf(path, sizeof(path), "%s/apps/z23android/Makefile", g_repo);
    const char *makefile = "aligned-apk:\n"
        "\t@if test -f ../../build/fail; then exit 2; fi; "
        "if test -f ../../build/partial; then exit 0; fi; "
        "if test -f ../../build/slow; then sleep 2; fi; "
        "i=0; while test -f ../../build/hold; do i=$$((i+1)); "
        "if test $$i -ge 120; then exit 2; fi; sleep 1; done; "
        "mkdir -p '$(BUILD_DIR)/native' '$(BUILD_DIR)/package/lib/arm64-v8a'; "
        "cp '$(NODE_BIN)' '$(BUILD_DIR)/package/lib/arm64-v8a/libz23node.so'; "
        "echo app > '$(BUILD_DIR)/native/libz23android.so'; "
        "echo extra > '$(BUILD_DIR)/package/extra'; "
        "cd '$(BUILD_DIR)/package' && /usr/bin/7z a -tzip -bso0 -bsp0 '$(BUILD_DIR)/aligned.apk' lib/arm64-v8a/libz23node.so extra\n";
    if (!dj_android_file(path, makefile, 0600)) return false;
    dj_git(g_repo, "add", ".gitignore", "apps/z23android/Makefile", NULL, NULL);
    dj_git(g_repo, "commit", "-q", "-m", "android fixture", NULL);
    int n = snprintf(lane, cap, "%s android lane", g_repo);
    if (n <= 0 || (size_t)n >= cap) return false;
    dj_git(g_repo, "worktree", "add", "--detach", lane, "HEAD");
    const char *dirs[] = {"build", "build/sdk space", "build/sdk space/build-tools", "build/sdk space/build-tools/35.0.0",
        "build/sdk space/platforms", "build/sdk space/platforms/android-35", "build/ndk", "build/ndk/build",
        "build/ndk/build/cmake", "vendor", "vendor/cross", "vendor/cross/aarch64-linux-android35", "vendor/cross/aarch64-linux-android35/lib", "vendor/cross/aarch64-linux-android35/include", "vendor/cross/aarch64-linux-android35/include/openssl", "build/java", "build/java/bin", "build/params"};
    for (size_t i = 0; i < sizeof(dirs)/sizeof(dirs[0]); ++i) if (!dj_android_dir(lane, dirs[i])) return false;
    const char *files[] = {"vendor/cross/aarch64-linux-android35/lib/libcrypto.a", "vendor/cross/aarch64-linux-android35/include/openssl/evp.h", "build/node binary", "build/sdk space/build-tools/35.0.0/aapt", "build/sdk space/build-tools/35.0.0/zipalign", "build/sdk space/build-tools/35.0.0/apksigner",
        "build/sdk space/platforms/android-35/android.jar", "build/ndk/build/cmake/android.toolchain.cmake",
        "build/java/bin/jar", "build/java/bin/keytool", "build/params/sapling-spend.params", "build/params/sapling-output.params"};
    for (size_t i = 0; i < sizeof(files)/sizeof(files[0]); ++i) if (!dj_android_child(lane, files[i], 0700)) return false;
    snprintf(path, sizeof(path), "%s/build/sdk space/build-tools/35.0.0/aapt", lane);
    if (!dj_android_file(path, "#!/bin/sh\nif test \"$DJ_BAD_PACKAGE\" = 1; then echo \"package: name='wrong'\"; else echo \"package: name='org.z23.nativeapp'\"; fi\n", 0700)) return false;
    snprintf(path, sizeof(path), "%s/build/sdk space/build-tools/35.0.0/zipalign", lane);
    if (!dj_android_file(path, "#!/bin/sh\nexit ${DJ_BAD_ALIGN:-0}\n", 0700)) return false;
    return true;
}
static void dj_android_input(struct dj_call *c, const char *lane, bool with_cwd)
{
    char path[2048]; dj_begin(c);
    if (with_cwd) (void)json_push_kv_str(&c->input, "cwd", lane);
    (void)json_push_kv_str(&c->input, "node_source", "0123456789abcdef0123456789abcdef01234567");
    const char *keys[] = {"node_bin", "sdk_root", "ndk_root", "java_home", "params_dir"};
    const char *names[] = {"build/node binary", "build/sdk space", "build/ndk", "build/java", "build/params"};
    for (size_t i = 0; i < 5; ++i) {
        snprintf(path, sizeof(path), "%s/%s", lane, names[i]); (void)json_push_kv_str(&c->input, keys[i], path);
    }
}
static bool dj_cli_call(const char *bin, const char *cwd, const char *verb,
                        const struct json_value *input, struct json_value *result)
{
    char wire[8192], arg[8256], output[32768];
    size_t n = json_write(input, wire, sizeof(wire));
    if (!n || n >= sizeof(wire) || snprintf(arg, sizeof(arg), "--input=%s", wire) >= (int)sizeof(arg)) return false;
    const char *argv[] = {bin, "dev", "android", verb, arg, NULL};
    int rc = zcl_spawn_capture_in_dir_observed(argv, cwd, output, sizeof(output), 30000, NULL);
    json_init(result);
    bool ok = (rc == 0 || rc == 2) && json_read(result, output, strlen(output));
    if (!ok) fprintf(stderr, "copied CLI %s returned %d: %s\n", verb, rc, output);
    return ok;
}
static bool dj_cli_wait_log(const char *bin, const char *log, struct json_value *result)
{
    struct json_value input; json_init(&input); json_set_object(&input);
    if (!json_push_kv_str(&input, "log", log)) { json_free(&input); return false; }
    char wire[4096], arg[4160], output[32768];
    size_t n = json_write(&input, wire, sizeof(wire)); json_free(&input);
    if (!n || n >= sizeof(wire) || snprintf(arg, sizeof(arg), "--input=%s", wire) >= (int)sizeof(arg)) return false;
    const char *argv[] = {bin, "dev", "loop", "job", "wait", arg, NULL};
    int rc = zcl_spawn_capture_in_dir_observed(argv, "/", output, sizeof(output), 30000, NULL);
    json_init(result); return (rc == 0 || rc == 2) && json_read(result, output, strlen(output));
}
static bool dj_fixture_run(const char *cwd, const char *const argv[])
{
    char out[4096];
    return zcl_spawn_capture_in_dir_observed(argv, cwd, out, sizeof(out), 30000, NULL) == 0;
}
static bool dj_verify_current_error(const char *bin, const struct json_value *wait, const char *code)
{
    struct json_value status, result;
    if (!dj_cli_call(bin, "/", "status", wait, &status)) return false;
    const struct json_value *next = json_at(json_get(&status, "next"), 0);
    const struct json_value *input = json_get(next, "input");
    bool ok = input && dj_cli_call(bin, "/", "verify", input, &result);
    if (ok) {
        const char *actual = json_get_str(json_get(json_get(&result, "error"), "code"));
        ok = actual && !strcmp(actual, code); json_free(&result);
    }
    json_free(&status); return ok;
}
static const char *dj_cli_data(const struct json_value *result, const char *key)
{
    return json_get_str(json_get(json_get(result, "data"), key));
}
static bool dj_copy_dev_binary(char *out, size_t cap)
{
    char dir[1024], result[64];
    test_make_tmpdir(dir, sizeof(dir), "dev_job", "installed");
    if (snprintf(out, cap, "%s/z23-dev", dir) >= (int)cap) return false;
    const char *argv[] = {"cp", "build/bin/z23-dev", out, NULL};
    return zcl_spawn_capture_observed(argv, result, sizeof(result), 30000, NULL) == 0;
}
static bool dj_android_prepare_hostile(struct dj_call *c, const char *lane)
{
    const char *a = getenv("ANDROID_API"), *b = getenv("BUILD_TOOLS_VERSION");
    char *old_a = a ? strdup(a) : NULL, *old_b = b ? strdup(b) : NULL;
    if ((a && !old_a) || (b && !old_b)) { free(old_a); free(old_b); return false; }
    bool ok = setenv("ANDROID_API", "34", 1) == 0 && setenv("BUILD_TOOLS_VERSION", "1.0", 1) == 0;
    if (ok) { dj_android_input(c, lane, true); zcl_native_handle_dev_android_prepare(&c->request, &c->reply); }
    if (old_a ? setenv("ANDROID_API", old_a, 1) != 0 : unsetenv("ANDROID_API") != 0) ok = false;
    if (old_b ? setenv("BUILD_TOOLS_VERSION", old_b, 1) != 0 : unsetenv("BUILD_TOOLS_VERSION") != 0) ok = false;
    free(old_a); free(old_b); return ok;
}
static void dj_android_status(struct dj_call *c, const char *id)
{
    dj_begin(c); (void)json_push_kv_str(&c->input, "job_id", id);
    (void)json_push_kv_int(&c->input, "timeout_s", 1);
    zcl_native_handle_dev_android_status(&c->request, &c->reply);
}
static bool dj_android_follow_status(const struct dj_call *from, const char *id)
{
    if (from->reply.next_count != 1 || strcmp(from->reply.next[0].command, "dev.android.status")) return false;
    struct dj_call next; dj_begin(&next);
    const char *wire = from->reply.next[0].input_json;
    bool ok = json_read(&next.input, wire, strlen(wire)) &&
              json_get_str(json_get(&next.input, "job_id")) &&
              !strcmp(json_get_str(json_get(&next.input, "job_id")), id);
    if (ok) {
        zcl_native_handle_dev_android_status(&next.request, &next.reply);
        ok = dj_ok(&next) && dj_str(&next, "state") && !strcmp(dj_str(&next, "state"), "running");
    }
    dj_end(&next); return ok;
}
static bool dj_android_default_cwd(const char *lane)
{
    int old = open(".", O_RDONLY);
    const char *value = getenv("ZCL_DEV_SOURCE_ROOT");
    char *saved = value ? strdup(value) : NULL;
    if (old < 0 || (value && !saved)) { if (old >= 0) close(old); free(saved); return false; }
    bool ok = unsetenv("ZCL_DEV_SOURCE_ROOT") == 0 && chdir(lane) == 0;
    if (ok) {
        struct dj_call c; dj_android_input(&c, lane, false);
        zcl_native_handle_dev_android_plan(&c.request, &c.reply);
        ok = dj_ok(&c) && !strcmp(dj_str(&c, "state"), "ready"); dj_end(&c);
    }
    if (fchdir(old) != 0) ok = false;
    if (saved ? setenv("ZCL_DEV_SOURCE_ROOT", saved, 1) != 0 : unsetenv("ZCL_DEV_SOURCE_ROOT") != 0) ok = false;
    close(old); free(saved); return ok;
}
static bool dj_android_prepare_environment(char **saved_root)
{
    const char *old_root = getenv("ZCL_DEV_SOURCE_ROOT");
    *saved_root = old_root ? strdup(old_root) : NULL;
    if (old_root && !*saved_root) return false;
    if (unsetenv("ZCL_DEV_SOURCE_ROOT") != 0) { free(*saved_root); return false; }
    if (!dj_copy_dev_binary(g_installed_bin, sizeof(g_installed_bin))) {
        if (*saved_root) (void)setenv("ZCL_DEV_SOURCE_ROOT", *saved_root, 1);
        free(*saved_root); return false;
    }
    return true;
}

static int dj_android_cases(struct zcl_dev_job_hooks *hooks)
{
    int failures = 0; struct dj_call c, s, duplicate; char lane[1200], id[128], good[128], path[2048], hold[2048] = {0};
    char *saved_root = NULL;
    if (!dj_android_prepare_environment(&saved_root)) return 1;
    TEST("dev.android: plan accepts spaces and rejects shell metacharacters") {
        ASSERT(dj_android_fixture(lane, sizeof(lane)));
        ASSERT(dj_android_default_cwd(lane));
        snprintf(path, sizeof(path), "%s/vendor/cross/aarch64-linux-android35/lib/libcrypto.a", lane);
        ASSERT(unlink(path) == 0);
        dj_android_input(&c, lane, true); zcl_native_handle_dev_android_plan(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "ANDROID_INPUT_REQUIRED")); dj_end(&c);
        ASSERT(dj_android_file(path, "fixture", 0700));
        dj_android_input(&c, lane, true); zcl_native_handle_dev_android_plan(&c.request, &c.reply);
        ASSERT(dj_ok(&c)); ASSERT_STR_EQ(dj_str(&c, "state"), "ready"); dj_end(&c);
        snprintf(path, sizeof(path), "%s/unsafe$(id)", lane);
        dj_android_input(&c, lane, true); json_set_str((struct json_value *)json_get(&c.input, "node_bin"), path);
        zcl_native_handle_dev_android_plan(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "ANDROID_INPUT_REQUIRED")); dj_end(&c); PASS();
    }
    TEST("dev.android: explicit checkout context binds linked worktrees") {
        struct zcl_command_context context = { .source_root = g_repo };
        zcl_dev_job_set_hooks(NULL);
        dj_android_input(&c, lane, true); c.request.context = &context;
        zcl_native_handle_dev_android_plan(&c.request, &c.reply);
        ASSERT(dj_ok(&c)); dj_end(&c);
        hooks->primary_checkout = NULL; hooks->launch = dj_launch_process; zcl_dev_job_set_hooks(hooks);
        dj_android_input(&c, lane, true); c.request.context = &context;
        zcl_native_handle_dev_android_prepare(&c.request, &c.reply);
        ASSERT(dj_ok(&c)); snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id")); dj_end(&c);
        int child_status = 0; ASSERT(waitpid(g_detached_pid, &child_status, 0) == g_detached_pid);
        g_detached_pid = 0; ASSERT(WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0);
        hooks->launch = dj_launch;
        char foreign[1024]; test_make_tmpdir(foreign, sizeof(foreign), "dev_job", "foreign-status");
        dj_git(foreign, "init", "-q", NULL, NULL, NULL);
        dj_git(foreign, "commit", "-q", "--allow-empty", "-m", "fixture");
        struct zcl_command_context foreign_context = {.source_root = foreign};
        dj_begin(&s); s.request.context = &foreign_context;
        (void)json_push_kv_str(&s.input, "job_id", id);
        zcl_native_handle_dev_android_status(&s.request, &s.reply);
        ASSERT(dj_error_is(&s, "JOB_NOT_ALLOWED")); ASSERT_EQ(s.reply.next_count, 0);
        ASSERT(!json_get(&s.reply.data, "next_action")); dj_end(&s);
        struct zcl_command_context bad_context = {.source_root = "/not-a-checkout"};
        dj_begin(&s); s.request.context = &bad_context;
        (void)json_push_kv_str(&s.input, "job_id", id);
        zcl_native_handle_dev_job_wait(&s.request, &s.reply);
        ASSERT(dj_error_is(&s, "JOB_NOT_ALLOWED"));
        ASSERT(strstr(s.reply.error.message, "ZCL_DEV_SOURCE_ROOT")); dj_end(&s);
        dj_begin(&s); s.request.context = &bad_context;
        snprintf(path, sizeof(path), "%s/build/scratch/job-%s.log", lane, id);
        (void)json_push_kv_str(&s.input, "log", path);
        zcl_native_handle_dev_job_wait(&s.request, &s.reply);
        ASSERT(dj_error_is(&s, "LOG_NOT_ALLOWED"));
        ASSERT(strstr(s.reply.error.message, "ZCL_DEV_SOURCE_ROOT")); dj_end(&s);
        dj_begin(&s); s.request.context = &bad_context;
        (void)json_push_kv_str(&s.input, "cwd", lane); dj_push_argv(&s, "make", "ok");
        zcl_native_handle_dev_job_start(&s.request, &s.reply);
        ASSERT(dj_error_is(&s, "CWD_NOT_WORKTREE"));
        ASSERT(strstr(s.reply.error.message, "ZCL_DEV_SOURCE_ROOT")); dj_end(&s);
        dj_begin(&s); s.request.context = &context;
        (void)json_push_kv_str(&s.input, "job_id", id);
        zcl_native_handle_dev_android_status(&s.request, &s.reply);
        ASSERT_STR_EQ(dj_str(&s, "state"), "artifact_observed"); dj_end(&s);
        hooks->primary_checkout = g_repo; zcl_dev_job_set_hooks(NULL);
        char saved_cwd[PATH_MAX]; ASSERT(getcwd(saved_cwd, sizeof(saved_cwd)));
        ASSERT(chdir(lane) == 0);
        dj_android_input(&c, lane, false); c.request.context = &context;
        zcl_native_handle_dev_android_plan(&c.request, &c.reply);
        ASSERT(dj_ok(&c)); dj_end(&c); ASSERT(chdir(saved_cwd) == 0);
        context.source_root = "/not-a-checkout";
        dj_android_input(&c, lane, true); c.request.context = &context;
        zcl_native_handle_dev_android_plan(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "ANDROID_INPUT_REQUIRED")); dj_end(&c);
        zcl_dev_job_set_hooks(hooks); PASS();
    }
    TEST("dev.android: copied installed CLI follows configured checkout") {
        char wire_id[128], foreign[1024], foreign_lane[1200], log[1400], apk[2048], backup[2100], package[2100], staged[2200], node[2200]; struct json_value result;
        ASSERT(setenv("ZCL_DEV_SOURCE_ROOT", g_repo, 1) == 0);
        dj_android_input(&c, lane, true);
        ASSERT(dj_cli_call(g_installed_bin, "/", "plan", &c.input, &result));
        ASSERT(json_get_bool(json_get(&result, "ok"))); json_free(&result);
        struct dj_call inferred; dj_android_input(&inferred, lane, false);
        ASSERT(dj_cli_call(g_installed_bin, lane, "plan", &inferred.input, &result));
        ASSERT(json_get_bool(json_get(&result, "ok"))); json_free(&result); dj_end(&inferred);
        json_set_str((struct json_value *)json_get(&c.input, "cwd"), g_repo);
        ASSERT(dj_cli_call(g_installed_bin, "/", "plan", &c.input, &result));
        ASSERT(!json_get_bool(json_get(&result, "ok"))); json_free(&result);
        test_make_tmpdir(foreign, sizeof(foreign), "dev_job", "installed-foreign");
        dj_git(foreign, "init", "-q", NULL, NULL, NULL);
        dj_git(foreign, "commit", "-q", "--allow-empty", "-m", "fixture");
        snprintf(foreign_lane, sizeof(foreign_lane), "%s-linked", foreign);
        dj_git(foreign, "worktree", "add", "--detach", foreign_lane, "HEAD");
        json_set_str((struct json_value *)json_get(&c.input, "cwd"), foreign_lane);
        ASSERT(dj_cli_call(g_installed_bin, "/", "plan", &c.input, &result));
        ASSERT(!json_get_bool(json_get(&result, "ok"))); json_free(&result);
        snprintf(log, sizeof(log), "%s/build/scratch", g_repo); (void)mkdir(log, 0700);
        snprintf(log, sizeof(log), "%s/build/scratch/installed.log", g_repo);
        ASSERT(dj_android_file(log, "rc=0\n", 0600));
        ASSERT(dj_cli_wait_log(g_installed_bin, log, &result));
        ASSERT(json_get_bool(json_get(&result, "ok"))); json_free(&result);
        snprintf(log, sizeof(log), "%s/outside.log", foreign);
        ASSERT(dj_android_file(log, "rc=0\n", 0600));
        ASSERT(dj_cli_wait_log(g_installed_bin, log, &result));
        ASSERT(!json_get_bool(json_get(&result, "ok"))); json_free(&result);
        json_set_str((struct json_value *)json_get(&c.input, "cwd"), lane);
        ASSERT(setenv("ZCL_DEV_SOURCE_ROOT", "/not-a-checkout", 1) == 0);
        ASSERT(dj_cli_call(g_installed_bin, "/", "plan", &c.input, &result));
        ASSERT(!json_get_bool(json_get(&result, "ok"))); json_free(&result);
        ASSERT(unsetenv("ZCL_DEV_SOURCE_ROOT") == 0);
        ASSERT(dj_cli_call(g_installed_bin, "/", "plan", &c.input, &result));
        ASSERT(!json_get_bool(json_get(&result, "ok"))); json_free(&result);
        ASSERT(setenv("ZCL_DEV_SOURCE_ROOT", g_repo, 1) == 0);
        snprintf(hold, sizeof(hold), "%s/build/hold", lane); ASSERT(dj_android_file(hold, "hold", 0600));
        ASSERT(dj_cli_call(g_installed_bin, "/", "prepare", &c.input, &result));
        ASSERT(json_get_bool(json_get(&result, "ok")));
        snprintf(wire_id, sizeof(wire_id), "%s", dj_cli_data(&result, "job_id")); json_free(&result);
        ASSERT(dj_cli_call(g_installed_bin, "/", "prepare", &c.input, &result));
        ASSERT_STR_EQ(dj_cli_data(&result, "state"), "attached");
        ASSERT_STR_EQ(dj_cli_data(&result, "job_id"), wire_id); json_free(&result);
        struct json_value wait; json_init(&wait); json_set_object(&wait);
        ASSERT(json_push_kv_str(&wait, "job_id", wire_id));
        ASSERT(dj_cli_call(g_installed_bin, "/", "status", &wait, &result));
        ASSERT(json_get_bool(json_get(&result, "ok")));
        ASSERT_STR_EQ(dj_cli_data(&result, "state"), "running"); json_free(&result);
        ASSERT(unlink(hold) == 0); hold[0] = 0;
        ASSERT(json_push_kv_int(&wait, "timeout_s", 1));
        for (int tries = 0; tries < 60; ++tries) {
            ASSERT(dj_cli_call(g_installed_bin, "/", "status", &wait, &result));
            if (strcmp(dj_cli_data(&result, "state"), "running")) break;
            json_free(&result);
        }
        ASSERT_STR_EQ(dj_cli_data(&result, "state"), "artifact_observed");
        const struct json_value *next = json_at(json_get(&result, "next"), 0);
        ASSERT_STR_EQ(json_get_str(json_get(next, "command")), "dev.android.verify");
        const struct json_value *next_input = json_get(next, "input");
        ASSERT_STR_EQ(json_get_str(json_get(next_input, "job_id")), wire_id);
        const char *apk_hash = json_get_str(json_get(next_input, "apk_sha256"));
        snprintf(apk, sizeof(apk), "%s", dj_cli_data(&result, "aligned_apk"));
        ASSERT(apk_hash && strlen(apk_hash) == 64);
        char wire[4096]; size_t n = json_write(next_input, wire, sizeof(wire));
        ASSERT(n > 0 && n < sizeof(wire));
        struct json_value verify, observed; json_init(&verify); ASSERT(json_read(&verify, wire, n));
        json_free(&result);
        ASSERT(setenv("DJ_BAD_PACKAGE", "1", 1) == 0);
        ASSERT(dj_cli_call(g_installed_bin, "/", "verify", &verify, &observed));
        ASSERT(!json_get_bool(json_get(&observed, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&observed, "error"), "code")), "ANDROID_VERIFY_PACKAGE"); json_free(&observed);
        ASSERT(unsetenv("DJ_BAD_PACKAGE") == 0);
        ASSERT(setenv("DJ_BAD_ALIGN", "1", 1) == 0);
        ASSERT(dj_cli_call(g_installed_bin, "/", "verify", &verify, &observed));
        ASSERT(!json_get_bool(json_get(&observed, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&observed, "error"), "code")), "ANDROID_VERIFY_ALIGNMENT"); json_free(&observed);
        ASSERT(unsetenv("DJ_BAD_ALIGN") == 0);
        ASSERT(dj_cli_call(g_installed_bin, "/", "verify", &verify, &observed));
        ASSERT(json_get_bool(json_get(&observed, "ok")));
        ASSERT_STR_EQ(dj_cli_data(&observed, "state"), "artifact_verified");
        ASSERT_STR_EQ(dj_cli_data(&observed, "signature_verification"), "not_checked");
        json_free(&observed);
        snprintf(backup, sizeof(backup), "%s.backup", apk);
        const char *cp_backup[] = {"/usr/bin/cp", apk, backup, NULL};
        const char *cp_restore[] = {"/usr/bin/cp", backup, apk, NULL};
        const char *drop[] = {"/usr/bin/7z", "d", "-tzip", "-bso0", "-bsp0", apk, "lib/arm64-v8a/libz23node.so", NULL};
        ASSERT(dj_fixture_run("/", cp_backup)); ASSERT(dj_fixture_run("/", drop));
        ASSERT(dj_cli_call(g_installed_bin, "/", "verify", &verify, &observed));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&observed, "error"), "code")), "ANDROID_VERIFY_UNAVAILABLE");
        json_free(&observed);
        ASSERT(dj_verify_current_error(g_installed_bin, &wait, "ANDROID_VERIFY_NODE"));
        ASSERT(dj_fixture_run("/", cp_restore));
        snprintf(package, sizeof(package), "%s", apk);
        char *slash = strrchr(package, '/'); ASSERT(slash); *slash = 0;
        size_t used = strlen(package); ASSERT(used + sizeof("/package") < sizeof(package));
        strcat(package, "/package");
        snprintf(staged, sizeof(staged), "%s/lib/arm64-v8a/libz23node.so", package);
        snprintf(node, sizeof(node), "%s/build/node binary", lane);
        ASSERT(dj_android_file(staged, "invalid", 0700)); ASSERT(dj_fixture_run("/", drop));
        const char *add[] = {"/usr/bin/7z", "a", "-tzip", "-bso0", "-bsp0", apk, "lib/arm64-v8a/libz23node.so", NULL};
        const char *restore_node[] = {"/usr/bin/cp", node, staged, NULL};
        ASSERT(dj_fixture_run(package, add)); ASSERT(dj_fixture_run("/", restore_node));
        ASSERT(dj_verify_current_error(g_installed_bin, &wait, "ANDROID_VERIFY_NODE"));
        ASSERT(dj_fixture_run("/", cp_restore));
        const char *duplicate[] = {"/usr/bin/7z", "rn", "-tzip", apk, "extra", "lib/arm64-v8a/libz23node.so", NULL};
        ASSERT(dj_fixture_run("/", duplicate));
        ASSERT(dj_verify_current_error(g_installed_bin, &wait, "ANDROID_VERIFY_NODE"));
        ASSERT(dj_fixture_run("/", cp_restore));
        json_set_str((struct json_value *)json_get(&verify, "apk_sha256"), "bad");
        ASSERT(dj_cli_call(g_installed_bin, "/", "verify", &verify, &observed));
        ASSERT(!json_get_bool(json_get(&observed, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&observed, "error"), "code")), "ANDROID_VERIFY_INPUT"); json_free(&observed);
        json_free(&verify); json_free(&wait); dj_end(&c);
        ASSERT(unsetenv("ZCL_DEV_SOURCE_ROOT") == 0); PASS();
    }
    TEST("dev.android: running and lost states are the native job states") {
        unsigned before = g_launch_count;
        g_no_child = true; ASSERT(dj_android_prepare_hostile(&c, lane));
        ASSERT(dj_ok(&c)); ASSERT_EQ(c.reply.next_count, 1); ASSERT_STR_EQ(c.reply.next[0].command, "dev.android.status");
        ASSERT_STR_EQ(dj_str(&c, "next"), "dev.android.status");
        snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id"));
        ASSERT(dj_android_follow_status(&c, id));
        char original[2048]; snprintf(original, sizeof(original), "%s", dj_str(&c, "output_dir"));
        struct json_value handle; ASSERT(zcl_dev_job_read_handle(id, &handle));
        const struct json_value *argv = json_get(&handle, "argv");
        ASSERT_STR_EQ(json_get_str(json_at(argv, 18)), "ANDROID_API=35");
        ASSERT_STR_EQ(json_get_str(json_at(argv, 19)), "BUILD_TOOLS_VERSION=35.0.0"); json_free(&handle);
        dj_android_input(&duplicate, lane, true); zcl_native_handle_dev_android_prepare(&duplicate.request, &duplicate.reply);
        ASSERT(dj_ok(&duplicate)); ASSERT_STR_EQ(dj_str(&duplicate, "state"), "attached");
        ASSERT_EQ(duplicate.reply.next_count, 1); ASSERT_STR_EQ(duplicate.reply.next[0].command, "dev.android.status");
        ASSERT_STR_EQ(dj_str(&duplicate, "next"), "dev.android.status");
        ASSERT(dj_android_follow_status(&duplicate, id));
        ASSERT_STR_EQ(dj_str(&duplicate, "job_id"), id); ASSERT_STR_EQ(dj_str(&duplicate, "output_dir"), original);
        ASSERT_EQ(g_launch_count, before + 1);
        dj_end(&duplicate);
        dj_begin(&s); (void)json_push_kv_str(&s.input, "job_id", id);
        zcl_native_handle_dev_android_status(&s.request, &s.reply);
        ASSERT_STR_EQ(dj_str(&s, "state"), "running"); ASSERT_EQ(dj_int(&s, "timeout_s"), 1);
        ASSERT_EQ(s.reply.next_count, 1); ASSERT_STR_EQ(s.reply.next[0].command, "dev.android.status");
        ASSERT_STR_EQ(dj_str(&s, "next"), "dev.android.status"); ASSERT(dj_android_follow_status(&s, id)); dj_end(&s);
        dj_write_pid(id, 999999); hooks->pid_liveness = dj_dead_observation;
        dj_android_status(&s, id); ASSERT_STR_EQ(dj_str(&s, "state"), "lost"); dj_end(&s);
        hooks->pid_liveness = NULL; g_no_child = false; dj_end(&c); PASS();
    }
    TEST("dev.android: failed build is reported") {
        snprintf(path, sizeof(path), "%s/build/fail", lane); ASSERT(dj_android_file(path, "fail", 0600));
        dj_android_input(&c, lane, true); zcl_native_handle_dev_android_prepare(&c.request, &c.reply);
        ASSERT(dj_ok(&c)); snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id")); dj_end(&c); dj_join_all();
        dj_android_status(&s, id); ASSERT_STR_EQ(dj_str(&s, "state"), "failed"); dj_end(&s);
        ASSERT(unlink(path) == 0); PASS();
    }
    TEST("dev.android: only fresh successful artifacts survive source and node checks") {
        dj_android_input(&c, lane, true); zcl_native_handle_dev_android_prepare(&c.request, &c.reply);
        ASSERT(dj_ok(&c)); snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id")); dj_end(&c); dj_join_all();
        dj_android_status(&s, id); ASSERT_STR_EQ(dj_str(&s, "state"), "artifact_observed"); dj_end(&s);
        snprintf(good, sizeof(good), "%s", id);
        snprintf(path, sizeof(path), "%s/vendor/cross/aarch64-linux-android35/lib/libcrypto.a", lane);
        ASSERT(dj_android_file(path, "changed", 0700));
        dj_android_status(&s, id); ASSERT_STR_EQ(dj_str(&s, "state"), "unproven"); dj_end(&s);
        ASSERT(dj_android_file(path, "fixture", 0700));
        snprintf(path, sizeof(path), "%s/build/partial", lane); ASSERT(dj_android_file(path, "partial", 0600));
        dj_android_input(&c, lane, true); zcl_native_handle_dev_android_prepare(&c.request, &c.reply);
        ASSERT(dj_ok(&c)); snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id")); dj_end(&c); dj_join_all();
        dj_android_status(&s, id); ASSERT_STR_EQ(dj_str(&s, "state"), "unproven"); dj_end(&s);
        ASSERT(unlink(path) == 0);
        snprintf(path, sizeof(path), "%s/build/slow", lane); ASSERT(dj_android_file(path, "slow", 0600));
        dj_android_input(&c, lane, true); zcl_native_handle_dev_android_prepare(&c.request, &c.reply);
        ASSERT(dj_ok(&c)); snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id")); dj_end(&c);
        snprintf(path, sizeof(path), "%s/build/node binary", lane); ASSERT(dj_android_file(path, "changed", 0700));
        dj_join_all(); dj_android_status(&s, id); ASSERT_STR_EQ(dj_str(&s, "state"), "unproven"); dj_end(&s);
        ASSERT(dj_android_file(path, "fixture", 0700));
        snprintf(path, sizeof(path), "%s/build/slow", lane); ASSERT(unlink(path) == 0);
        snprintf(id, sizeof(id), "%s", good);
        snprintf(path, sizeof(path), "%s/build/node binary", lane); ASSERT(dj_android_file(path, "changed", 0700));
        dj_android_status(&s, id); ASSERT_STR_EQ(dj_str(&s, "state"), "unproven"); dj_end(&s);
        ASSERT(dj_android_file(path, "fixture", 0700));
        snprintf(path, sizeof(path), "%s/apps/z23android/Makefile", lane); FILE *f = fopen(path, "a"); ASSERT(f); ASSERT(fputs("# changed\n", f) >= 0); ASSERT(fclose(f) == 0);
        dj_android_status(&s, id); ASSERT_STR_EQ(dj_str(&s, "state"), "unproven"); dj_end(&s); PASS();
    }
    TEST("dev.android: a generic job is not an Android job") {
        dj_start(&c, g_repo, "make", "ok", true); ASSERT(dj_ok(&c));
        snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id")); dj_end(&c); dj_join_all();
        dj_android_status(&s, id); ASSERT(dj_error_is(&s, "ANDROID_JOB_REQUIRED")); dj_end(&s); PASS();
    }
_test_next:;
    if (hold[0]) (void)unlink(hold);
    if (g_detached_pid > 0) { (void)waitpid(g_detached_pid, NULL, 0); g_detached_pid = 0; }
    hooks->launch = dj_launch;
    hooks->pid_liveness = NULL; g_no_child = false; dj_join_all();
    if (saved_root ? setenv("ZCL_DEV_SOURCE_ROOT", saved_root, 1) != 0 : unsetenv("ZCL_DEV_SOURCE_ROOT") != 0) failures++;
    free(saved_root); return failures;
}

static bool dj_fixed_goal(const char *task, const char *goal, const char *head)
{
    struct dj_call c;
    dj_begin(&c);
    bool ok = json_push_kv_str(&c.input, "operation", "start") &&
        json_push_kv_str(&c.input, "cwd", g_repo) &&
        json_push_kv_str(&c.input, "expected_head", head) &&
        json_push_kv_str(&c.input, "task", task);
    if (ok) zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
    struct json_value handle = {0};
    ok = ok && dj_ok(&c) && zcl_dev_job_read_handle(dj_str(&c, "job_id"), &handle);
    const struct json_value *argv = json_get(&handle, "argv");
    ok = ok && json_size(argv) == 4 &&
        !strcmp(json_get_str(json_at(argv, 0)), "devbuild") &&
        !strcmp(json_get_str(json_at(argv, 1)), "--wait") &&
        !strcmp(json_get_str(json_at(argv, 2)), "make") &&
        !strcmp(json_get_str(json_at(argv, 3)), goal);
    json_free(&handle); dj_end(&c);
    return ok;
}

static int dj_fixed_goals(void)
{
    int failures = 0;
    const char *rev[] = {"git", "rev-parse", "HEAD", NULL};
    char head[128];
    TEST("dev.fleet.job: fixed goals use admitted exact argv") {
        ASSERT_EQ(zcl_spawn_capture_in_dir_observed(rev, g_repo, head, sizeof head, 15000, NULL), 0);
        head[strcspn(head, "\r\n")] = 0;
        g_no_child = true;
        ASSERT(dj_fixed_goal("build", "z23", head));
        ASSERT(dj_fixed_goal("lint", "lint", head));
        ASSERT(dj_fixed_goal("dev-bin", "dev-bin", head));
        ASSERT(dj_fixed_goal("lint-fast-preflight", "lint-fast-preflight", head));
        PASS();
    } _test_next:;
    g_no_child = false;
    return failures;
}

/* ── dev.fleet.job place: read-only fastest-peer placement ───────────────
 * The candidate rows are fleet.vitals.table-shaped fixtures supplied by the
 * test; place must rank them without spawning anything, so no transport is
 * installed: an accidental spawn would hang or fail the call. */

static bool dj_place_input(struct dj_call *c, const char *candidates,
                           bool as_array, const char *required_arch)
{
    dj_begin(c);
    bool ok = json_push_kv_str(&c->input, "operation", "place");
    if (ok && candidates) {
        if (as_array) {
            struct json_value arr;
            json_init(&arr);
            ok = json_read(&arr, candidates, strlen(candidates)) &&
                 json_push_kv(&c->input, "candidates", &arr);
            json_free(&arr);
        } else {
            ok = json_push_kv_str(&c->input, "candidates", candidates);
        }
    }
    if (ok && required_arch)
        ok = json_push_kv_str(&c->input, "required_arch", required_arch);
    return ok;
}

static const struct json_value *dj_place_selected(const struct dj_call *c)
{
    return json_get(&c->reply.data, "selected");
}

static const struct json_value *dj_place_rank(const struct dj_call *c, size_t i)
{
    return json_at(json_get(&c->reply.data, "ranking"), i);
}

static const char *dj_place_rank_str(const struct dj_call *c, size_t i,
                                     const char *key)
{
    const char *s = json_get_str(json_get(dj_place_rank(c, i), key));
    return s ? s : "";
}

static int64_t dj_place_rank_int(const struct dj_call *c, size_t i,
                                 const char *key)
{
    const struct json_value *v = json_get(dj_place_rank(c, i), key);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

static const char *dj_place_sel_str(const struct dj_call *c, const char *key)
{
    const char *s = json_get_str(json_get(dj_place_selected(c), key));
    return s ? s : "";
}

static int64_t dj_place_sel_int(const struct dj_call *c, const char *key)
{
    const struct json_value *v = json_get(dj_place_selected(c), key);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

static bool dj_auto_start_input(struct dj_call *c, const char *peer, const char *rows,
                                bool as_array)
{
    dj_begin(c);
    bool ok = json_push_kv_str(&c->input, "operation", "start") &&
        json_push_kv_str(&c->input, "peer", peer) &&
        json_push_kv_str(&c->input, "cwd", "/work/tree") &&
        json_push_kv_str(&c->input, "expected_head", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") &&
        json_push_kv_str(&c->input, "task", "build");
    if (!rows) return ok;
    if (!as_array) return ok && json_push_kv_str(&c->input, "candidates", rows);
    struct json_value arr = {0};
    ok = ok && json_read(&arr, rows, strlen(rows)) && json_push_kv(&c->input, "candidates", &arr);
    json_free(&arr);
    return ok;
}

static bool dj_auto_start_result(const struct dj_call *c, bool automatic)
{
    const struct json_value *p = json_get(&c->reply.data, "placement");
    if (!dj_ok(c) || dj_fleet_calls != 1 || !dj_fleet_argv_ok ||
        strcmp(dj_str(c, "peer"), "r2") || !dj_fleet_followup_next(c, "/opt/z23-dev"))
        return false;
    if (!automatic) return !p;
    const char *peer = json_get_str(json_get(p, "selected_peer"));
    const char *reason = json_get_str(json_get(p, "reason"));
    return json_get_bool(json_get(p, "auto_selected")) && peer && !strcmp(peer, "worker-b") &&
           reason && *reason && json_get_int(json_get(p, "score")) == 798 &&
           json_get_int(json_get(p, "eligible_count")) == 1 &&
           json_get_int(json_get(p, "considered_count")) == 3;
}

static bool dj_auto_start_refused(const struct dj_call *c, const char *exclude,
                                  unsigned launches)
{
    if (c->reply.error.mutated || dj_fleet_calls || g_launch_count != launches) return false;
    return dj_error_is(c, "NO_ELIGIBLE_PEER") && dj_int(c, "eligible_count") == 0 &&
           dj_int(c, "candidate_count") == (*exclude ? 1 : 0) &&
           !strcmp(dj_place_rank_str(c, 0, "exclude_reason"), exclude);
}

static int dj_auto_start_cases(void)
{
    static const char rows[] =
        "[{\"peer\":\"r1\",\"reachable\":true,\"spare_cores_centi\":1200},"
        "{\"peer\":\"worker-b\",\"host_alias\":\"r2\",\"slot\":\"/opt/z23-dev\",\"reachable\":true,\"spare_cores_centi\":800,\"rtt_ms\":10},"
        "{\"peer\":\"r3\",\"reachable\":false}]";
    static const struct {
        const char *rows, *exclude, *peer;
        bool as_array, refused;
    } cases[] = {
        {rows, NULL, "auto", true, false},
        {rows, NULL, "auto", false, false},
        {NULL, NULL, "r2", false, false},
        {"[{\"peer\":\"r2\",\"reachable\":false}]", "unreachable", "auto", false, true},
        {"[{\"peer\":\"r2\",\"reachable\":true,\"spare_cores_centi\":800,\"mem_avail_mib\":256}]",
         "insufficient_memory", "auto", true, true},
        {NULL, "", "auto", false, true},
        {"[{\"peer\":\"r2\",\"slot\":\"/opt/z23\",\"reachable\":true,\"spare_cores_centi\":800}]",
         "invalid_dispatch_route", "auto", true, true},
        {"[{\"peer\":\"r2\",\"reachable\":true,\"spare_cores_centi\":1200}]",
         "no_dispatch_slot", "auto", true, true},
        {"[{\"peer\":\"r2\",\"host_alias\":\"-bad\",\"slot\":\"/opt/z23-dev\",\"reachable\":true,\"spare_cores_centi\":1200}]",
         "invalid_dispatch_route", "auto", true, true},
    };
    int failures = 0;
    zcl_fleet_job_set_test_transport(dj_fleet_transport);
    dj_fleet_response = "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,"
        "\"data\":{\"state\":\"started\",\"job_id\":\"job1\","
        "\"preflight_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}";
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        struct dj_call c;
        bool automatic = !strcmp(cases[i].peer, "auto");
        bool ok = dj_auto_start_input(&c, cases[i].peer, cases[i].rows, cases[i].as_array);
        if (!automatic) ok = ok && json_push_kv_str(&c.input, "peer_binary", "/opt/z23-dev");
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), "dev.fleet.job", NULL);
        char why[256];
        ok = ok && spec && zcl_command_registry_input_validate(spec, &c.input, why, sizeof why);
        dj_fleet_calls = 0;
        unsigned launches = g_launch_count;
        if (ok) zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ok = ok && (cases[i].refused ? dj_auto_start_refused(&c, cases[i].exclude, launches)
                                      : dj_auto_start_result(&c, automatic));
        if (!ok) { printf("dev.fleet.job auto start row %zu... FAIL\n", i); ++failures; }
        dj_end(&c);
    }
    zcl_fleet_job_set_test_transport(NULL);
    printf("dev.fleet.job: auto start %s\n", failures ? "FAIL" : "PASS");
    return failures;
}

static int dj_place_cases(void)
{
    int failures = 0;

    TEST("dev.fleet.job place: scores spare cores, queue depth and rtt") {
        static const char rows[] =
            "[{\"label\":\"busy\",\"reachable\":true,\"spare_cores_centi\":1200,\"jobs_queued\":2},"
            "{\"label\":\"lan\",\"reachable\":true,\"spare_cores_centi\":850,\"rtt_ms\":5},"
            "{\"label\":\"far\",\"reachable\":true,\"spare_cores_centi\":1300,\"rtt_ms\":3000},"
            "{\"label\":\"over\",\"reachable\":true,\"spare_cores_centi\":600,\"jobs_queued\":7}]";
        struct dj_call c;
        ASSERT(dj_place_input(&c, rows, true, NULL));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_ok(&c));
        const struct json_value *sel = dj_place_selected(&c);
        ASSERT(sel && sel->type == JSON_OBJ);
        ASSERT_STR_EQ(dj_place_sel_str(&c, "peer"), "busy");
        ASSERT_EQ(dj_place_sel_int(&c, "score"), 1000);
        ASSERT_EQ(dj_place_sel_int(&c, "spare_cores_centi"), 1200);
        ASSERT_EQ(dj_place_sel_int(&c, "jobs_queued"), 2);
        ASSERT_EQ(dj_place_sel_int(&c, "rtt_ms"), 0);
        ASSERT(dj_place_sel_str(&c, "reason")[0] != 0);
        ASSERT_EQ(dj_int(&c, "candidate_count"), 4);
        ASSERT_EQ(dj_int(&c, "eligible_count"), 4);
        ASSERT_STR_EQ(dj_place_rank_str(&c, 0, "peer"), "busy");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 1, "peer"), "lan");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 2, "peer"), "far");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 3, "peer"), "over");
        /* 850-1 for the 5 ms LAN hop; the far row's penalty is capped at 500. */
        ASSERT_EQ(dj_place_rank_int(&c, 1, "score"), 849);
        ASSERT_EQ(dj_place_rank_int(&c, 2, "score"), 800);
        ASSERT_EQ(dj_place_rank_int(&c, 3, "score"), -100);
        dj_end(&c);
        PASS();
    }

    TEST("dev.fleet.job place: accepts candidates as JSON text") {
        static const char rows[] =
            "[{\"peer\":\"solo\",\"peer_binary\":\"/opt/z23-dev\",\"reachable\":true,\"spare_cores_centi\":400}]";
        struct dj_call c;
        ASSERT(dj_place_input(&c, rows, false, NULL));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_ok(&c));
        ASSERT_STR_EQ(dj_place_sel_str(&c, "peer"), "solo");
        ASSERT_STR_EQ(dj_place_sel_str(&c, "peer_binary"), "/opt/z23-dev");
        ASSERT_EQ(dj_int(&c, "eligible_count"), 1);
        ASSERT_EQ(dj_int(&c, "candidate_count"), 1);
        dj_end(&c);
        PASS();
    }

    TEST("dev.fleet.job place: excluded rows carry their exact reason") {
        static const char rows[] =
            "[{\"label\":\"dead\",\"reachable\":false,\"spare_cores_centi\":500},"
            "{\"label\":\"noroute\",\"reachable\":true,\"no_route\":true,\"spare_cores_centi\":500},"
            "{\"label\":\"arm\",\"reachable\":true,\"spare_cores_centi\":500,\"arch\":\"aarch64\"},"
            "{\"label\":\"noarch\",\"reachable\":true,\"spare_cores_centi\":500},"
            "{\"label\":\"lowmem\",\"reachable\":true,\"spare_cores_centi\":500,\"mem_avail_mib\":511,\"arch\":\"x86_64\"},"
            "{\"label\":\"ok\",\"reachable\":true,\"spare_cores_centi\":400,\"mem_avail_mib\":512,\"arch\":\"x86_64\"},"
            "{\"label\":\"nomem\",\"reachable\":true,\"spare_cores_centi\":300,\"arch\":\"x86_64\"}]";
        struct dj_call c;
        ASSERT(dj_place_input(&c, rows, true, "x86_64"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_ok(&c));
        ASSERT_EQ(dj_int(&c, "candidate_count"), 7);
        ASSERT_EQ(dj_int(&c, "eligible_count"), 2);
        ASSERT_STR_EQ(dj_place_sel_str(&c, "peer"), "ok");
        /* eligible best-first, then excluded rows in input order */
        ASSERT_STR_EQ(dj_place_rank_str(&c, 0, "peer"), "ok");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 1, "peer"), "nomem");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 2, "peer"), "dead");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 3, "peer"), "noroute");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 4, "peer"), "arm");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 5, "peer"), "noarch");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 6, "peer"), "lowmem");
        ASSERT(json_get_bool(json_get(dj_place_rank(&c, 0), "eligible")));
        ASSERT(!json_get_bool(json_get(dj_place_rank(&c, 2), "eligible")));
        ASSERT_STR_EQ(dj_place_rank_str(&c, 2, "exclude_reason"), "unreachable");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 3, "exclude_reason"), "no_route");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 4, "exclude_reason"), "arch_mismatch");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 5, "exclude_reason"), "arch_mismatch");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 6, "exclude_reason"), "insufficient_memory");
        dj_end(&c);
        PASS();
    }

    TEST("dev.fleet.job place: real fleet.vitals.table rows place honestly") {
        /* rows exactly as fleet.vitals.table emits them: a healthy live
         * peer, an unreachable row that carries no metrics, and a no_route
         * row whose only marker is source no_route with reachable false. */
        static const char rows[] =
            "[{\"label\":\"mac\",\"source\":\"live\",\"reachable\":true,\"age_s\":2,"
            "\"host\":\"m1\",\"rtt_ms\":12,\"cpus\":100,\"load1_centi\":40,"
            "\"load5_centi\":42,\"load15_centi\":44,\"jobs_running\":1,\"jobs_queued\":0,"
            "\"spare_cores_centi\":900,\"load1_per_core_centi\":0,\"spare_rank\":0,"
            "\"mem_total_mib\":32768,\"mem_avail_mib\":8192,\"mem_used_mib\":24576,"
            "\"disk_total_mib\":1000000,\"disk_used_mib\":500000,\"disk_free_mib\":500000,"
            "\"uptime_s\":3600},"
            "{\"label\":\"down\",\"source\":\"live\",\"reachable\":false,\"error\":\"ssh timeout\"},"
            "{\"label\":\"nobox\",\"source\":\"no_route\",\"reachable\":false,\"error\":\"no route\"}]";
        struct dj_call c;
        ASSERT(dj_place_input(&c, rows, true, NULL));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_ok(&c));
        ASSERT_STR_EQ(dj_place_sel_str(&c, "peer"), "mac");
        ASSERT_EQ(dj_int(&c, "candidate_count"), 3);
        ASSERT_EQ(dj_int(&c, "eligible_count"), 1);
        /* 900 - 0 queued - 12/5 rounded down */
        ASSERT_EQ(dj_place_rank_int(&c, 0, "score"), 898);
        ASSERT_STR_EQ(dj_place_rank_str(&c, 1, "peer"), "down");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 1, "exclude_reason"), "unreachable");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 2, "peer"), "nobox");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 2, "exclude_reason"), "no_route");
        dj_end(&c);
        PASS();
    }

    TEST("dev.fleet.job place: ties break by spare, queue, rtt then order") {
        static const char rows[] =
            "[{\"peer\":\"p1\",\"peer_binary\":\"/opt/z23-dev\",\"reachable\":true,\"spare_cores_centi\":900,\"jobs_queued\":1},"
            "{\"label\":\"t0\",\"slot\":\"/opt/z23-dev\",\"reachable\":true,\"spare_cores_centi\":800},"
            "{\"label\":\"t2\",\"reachable\":true,\"spare_cores_centi\":800},"
            "{\"label\":\"t1\",\"reachable\":true,\"spare_cores_centi\":800,\"rtt_ms\":4}]";
        struct dj_call c;
        ASSERT(dj_place_input(&c, rows, true, NULL));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_ok(&c));
        /* every row scores 800: spare breaks the first tie, rtt the next,
         * input order the last; the label/slot aliases rank like peer. */
        ASSERT_STR_EQ(dj_place_sel_str(&c, "peer"), "p1");
        ASSERT_STR_EQ(dj_place_sel_str(&c, "peer_binary"), "/opt/z23-dev");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 0, "peer"), "p1");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 1, "peer"), "t0");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 2, "peer"), "t2");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 3, "peer"), "t1");
        dj_end(&c);
        PASS();
    }

    TEST("dev.fleet.job place: no eligible peer is an ok answer with advice") {
        static const char rows[] =
            "[{\"peer\":\"dead\",\"reachable\":false,\"spare_cores_centi\":900},"
            "{\"peer\":\"noroute\",\"reachable\":true,\"no_route\":true,\"spare_cores_centi\":900}]";
        struct dj_call c;
        ASSERT(dj_place_input(&c, rows, false, NULL));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_ok(&c));
        const struct json_value *sel = dj_place_selected(&c);
        ASSERT(sel && sel->type == JSON_NULL);
        ASSERT_STR_EQ(dj_str(&c, "advice"), "no eligible peer available");
        ASSERT_EQ(dj_int(&c, "candidate_count"), 2);
        ASSERT_EQ(dj_int(&c, "eligible_count"), 0);
        ASSERT(!json_get_bool(json_get(dj_place_rank(&c, 0), "eligible")));
        ASSERT_STR_EQ(dj_place_rank_str(&c, 0, "exclude_reason"), "unreachable");
        ASSERT_STR_EQ(dj_place_rank_str(&c, 1, "exclude_reason"), "no_route");
        dj_end(&c);
        PASS();
    }

    TEST("dev.fleet.job place: malformed candidates refuse as INVALID_CANDIDATES") {
        static const struct { const char *candidates; bool as_array; } cases[] = {
            {"[]", true},
            {"[]", false},
            {"not json", false},
            {"{\"peer\":\"x\"}", false},
            {"[{\"reachable\":true,\"spare_cores_centi\":10}]", true},
            {"[{\"peer\":\"bad name\",\"reachable\":true,\"spare_cores_centi\":10}]", true},
            {"[{\"peer\":\"x\",\"reachable\":\"yes\",\"spare_cores_centi\":10}]", true},
            {"[{\"peer\":\"x\",\"reachable\":true}]", true},
            {"[{\"peer\":\"x\",\"reachable\":true,\"spare_cores_centi\":\"10\"}]", true},
            {"[{\"peer\":\"x\",\"reachable\":true,\"spare_cores_centi\":1000000000000}]", true},
            {"[{\"peer\":\"x\",\"reachable\":true,\"spare_cores_centi\":10,\"peer_binary\":\"relative/z23-dev\"}]", true},
            {"[{\"peer\":\"x\",\"label\":\"y\",\"reachable\":true,\"spare_cores_centi\":10}]", true},
            {"[{\"peer\":\"x\",\"reachable\":true,\"spare_cores_centi\":10,\"peer_binary\":\"/a/z23-dev\",\"slot\":\"/b/z23-dev\"}]", true},
            {"[{\"peer\":\"x\",\"reachable\":true,\"spare_cores_centi\":10,\"arch\":123}]", true},
            {"[{\"peer\":\"x\",\"reachable\":true,\"spare_cores_centi\":10,\"jobs_queued\":-1}]", true},
        };
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            struct dj_call c;
            ASSERT(dj_place_input(&c, cases[i].candidates, cases[i].as_array, NULL));
            zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
            if (!dj_error_is(&c, "INVALID_CANDIDATES"))
                printf("place malformed case %zu refused as %s: %s\n", i,
                       c.reply.error.code, c.reply.error.message);
            ASSERT(dj_error_is(&c, "INVALID_CANDIDATES"));
            dj_end(&c);
        }
        /* one row over the 16-machine bound */
        char rows[1200];
        rows[0] = '[';
        size_t at = 1;
        for (int i = 0; i < 17; i++)
            at += (size_t)snprintf(rows + at, sizeof rows - at,
                "{\"peer\":\"m\",\"reachable\":true,\"spare_cores_centi\":1},");
        ASSERT(at > 2 && at < sizeof rows);
        rows[at - 1] = ']';
        struct dj_call c;
        ASSERT(dj_place_input(&c, rows, true, NULL));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "INVALID_CANDIDATES"));
        dj_end(&c);
        /* candidates absent, and candidates of a non-array, non-string type */
        dj_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", "place");
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "INVALID_CANDIDATES"));
        dj_end(&c);
        dj_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", "place");
        (void)json_push_kv_int(&c.input, "candidates", 7);
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "INVALID_CANDIDATES"));
        dj_end(&c);
        PASS();
    }

    TEST("dev.fleet.job place: refuses keys that belong to start or wait") {
        static const char rows[] =
            "[{\"peer\":\"x\",\"reachable\":true,\"spare_cores_centi\":1}]";
        struct dj_call c;
        ASSERT(dj_place_input(&c, rows, true, NULL) &&
               json_push_kv_str(&c.input, "peer", "r2"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "INVALID_INPUT"));
        dj_end(&c);
        dj_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", "start");
        (void)json_push_kv_str(&c.input, "cwd", g_repo);
        (void)json_push_kv_str(&c.input, "expected_head", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        (void)json_push_kv_str(&c.input, "task", "lint");
        (void)json_push_kv_str(&c.input, "candidates", rows);
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "INVALID_INPUT"));
        dj_end(&c);
        dj_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", "wait");
        (void)json_push_kv_str(&c.input, "job_id", "job1");
        (void)json_push_kv_str(&c.input, "required_arch", "x86_64");
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "INVALID_INPUT"));
        dj_end(&c);
        PASS();
    }

    TEST("dev.fleet.job place: registry and CLI admit the place contract") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(
            zcl_command_catalog(), "dev.fleet.job", NULL);
        char why[256];
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        bool built = json_push_kv_str(&input, "operation", "place") &&
            json_push_kv_str(&input, "candidates",
                "[{\"peer\":\"r2\",\"peer_binary\":\"/opt/z23-dev\",\"reachable\":true,\"spare_cores_centi\":800}]") &&
            json_push_kv_str(&input, "required_arch", "x86_64");
        bool valid = built && spec &&
            zcl_command_registry_input_validate(spec, &input, why, sizeof why);
        if (!valid)
            printf("place registry validation: %s\n", why);
        json_free(&input);
        ASSERT(valid);
        /* the release catalog exposes only the compatibility boundary */
        const char *args[] = {"fleet", "job", "--operation=place",
            "--candidates=[{\"peer\":\"r2\",\"reachable\":true,\"spare_cores_centi\":800}]",
            "--required_arch=x86_64", "--json"};
        int rc = zcl_native_command_main("dev", args, 6, "", 0, CHAIN_MAIN, false);
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_BLOCKED);
        args[3] = "--candidates=";
        int invalid = zcl_native_command_main("dev", args, 6, "", 0, CHAIN_MAIN, false);
        ASSERT_EQ(invalid, ZCL_COMMAND_EXIT_INVALID);
        PASS();
    }

    TEST("dev.fleet.job place: registry dispatches a native JSON array") {
        static const char rows[] =
            "[{\"peer\":\"r2\",\"peer_binary\":\"/opt/z23-dev\",\"reachable\":true,"
            "\"spare_cores_centi\":800,\"mem_avail_mib\":4096}]";
        const struct zcl_command_spec *spec = zcl_command_registry_find(
            zcl_command_catalog(), "dev.fleet.job", NULL);
        char why[256];
        struct dj_call c;
        ASSERT(dj_place_input(&c, rows, true, NULL));
        /* the registry input contract types a native JSON_ARRAY candidates;
         * the release catalog keeps this dev leaf handler-less (compat
         * boundary), so dispatch is the validated contract plus the native
         * handler, the same route dj_fleet_one uses. */
        bool valid = spec && zcl_command_registry_input_validate(spec, &c.input,
                                                                 why, sizeof why);
        if (!valid)
            printf("place registry validation: %s\n", why);
        ASSERT(valid);
        c.request.spec = spec;
        c.request.invoked_name = spec->path;
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_ok(&c));
        ASSERT_STR_EQ(dj_place_sel_str(&c, "peer"), "r2");
        ASSERT_EQ(dj_int(&c, "candidate_count"), 1);
        ASSERT_EQ(dj_int(&c, "eligible_count"), 1);
        dj_end(&c);
        PASS();
    }

_test_next:;
    return failures;
}

int test_dev_job(void);
int test_dev_job(void)
{
    int failures = 0;
    struct dj_call c, w;
    char id[128], plain[600];
    static struct zcl_dev_job_hooks hooks = {
        .launch = dj_launch, .runner_direct = true};

    dj_isolate();
    hooks.primary_checkout = g_repo;
    zcl_dev_job_set_hooks(&hooks);
    failures += dj_test_unknown_liveness(&hooks);
    failures += dj_fleet_peer_cases();
    failures += dj_auto_start_cases();
    failures += dj_fleet_followup_cases();
    failures += dj_followup_serialization_cases();
    failures += dj_fleet_registry_rejects_argv();
    failures += dj_fleet_refusal_cases();
    failures += dj_fleet_source_refusals();
    failures += dj_fleet_shape_cases();
    failures += dj_fleet_cache_local_cases();
    failures += dj_fleet_cache_refusals();
    failures += dj_fleet_cache_peer_case();
    failures += dj_fleet_cache_registry_case();
    failures += dj_fleet_cache_cli_case();
    failures += dj_fixed_goals();
    failures += dj_place_cases();
    failures += dj_android_cases(&hooks);

    TEST("dev.fleet.job: unsafe peer is rejected before SSH") {
        dj_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", "wait");
        (void)json_push_kv_str(&c.input, "peer", "-oProxyCommand=x");
        (void)json_push_kv_str(&c.input, "peer_binary", "/opt/z23/z23-dev");
        (void)json_push_kv_str(&c.input, "job_id", "job1");
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "INVALID_INPUT"));
        dj_end(&c);
        PASS();
    }
    TEST("dev.fleet.job: unknown group refuses before execution") {
        dj_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", "start");
        (void)json_push_kv_str(&c.input, "cwd", g_repo);
        (void)json_push_kv_str(&c.input, "expected_head", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        (void)json_push_kv_str(&c.input, "task", "test");
        (void)json_push_kv_str(&c.input, "group", "missing_group_xyz");
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_error_is(&c, "INVALID_INPUT"));
        dj_end(&c);
        PASS();
    }

    TEST("dev.fleet.job: local registered test constructs the admitted job") {
        const char *rev[] = {"git", "rev-parse", "HEAD", NULL};
        char head[128];
        ASSERT_EQ(zcl_spawn_capture_in_dir_observed(rev, g_repo, head, sizeof head, 15000, NULL), 0);
        head[strcspn(head, "\r\n")] = 0;
        g_no_child = true;
        dj_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", "start");
        (void)json_push_kv_str(&c.input, "cwd", g_repo);
        (void)json_push_kv_str(&c.input, "expected_head", head);
        (void)json_push_kv_str(&c.input, "task", "test");
        (void)json_push_kv_str(&c.input, "group", "dev_job");
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dj_ok(&c));
        ASSERT_STR_EQ(dj_str(&c, "preflight_head"), head);
        struct json_value handle;
        ASSERT(zcl_dev_job_read_handle(dj_str(&c, "job_id"), &handle));
        const struct json_value *argv = json_get(&handle, "argv");
        ASSERT_EQ(json_size(argv), 5u);
        ASSERT_STR_EQ(json_get_str(json_at(argv, 0)), "devbuild");
        ASSERT_STR_EQ(json_get_str(json_at(argv, 1)), "--wait");
        ASSERT_STR_EQ(json_get_str(json_at(argv, 2)), "make");
        ASSERT_STR_EQ(json_get_str(json_at(argv, 3)), "t-fast-exact");
        ASSERT_STR_EQ(json_get_str(json_at(argv, 4)), "ONLY=dev_job");
        json_free(&handle);
        dj_end(&c);
        g_no_child = false;
        PASS();
    }

    TEST("dev.job: argv[0] outside the allowlist is refused") {
        dj_start(&c, g_repo, "sh", "ok", true);
        ASSERT(dj_error_is(&c, "ARGV_NOT_ALLOWED"));
        dj_end(&c);
        PASS();
    }

    TEST("dev.job: a cwd that is not a registered worktree is refused") {
        test_make_tmpdir(plain, sizeof(plain), "dev_job", "plain");
        dj_start(&c, plain, "make", "ok", true);
        ASSERT(dj_error_is(&c, "CWD_NOT_WORKTREE"));
        dj_end(&c);
        PASS();
    }

    TEST("dev.job: linked worktree check excludes primary and foreign paths") {
        char linked[1100], canonical[PATH_MAX], primary[PATH_MAX], foreign[600];
        test_make_tmpdir(foreign, sizeof(foreign), "dev_job", "foreign");
        ASSERT(snprintf(linked, sizeof(linked), "%s-linked", g_repo) > 0);
        dj_git(g_repo, "worktree", "add", "--detach", linked, "HEAD");
        ASSERT(platform_directory_canonical_real(linked, canonical, sizeof(canonical)));
        ASSERT(platform_directory_canonical_real(g_repo, primary, sizeof(primary)));
        ASSERT(zcl_dev_job_linked_worktree_registered(canonical));
        ASSERT(!zcl_dev_job_linked_worktree_registered(primary));
        ASSERT(!zcl_dev_job_linked_worktree_registered(foreign));
        PASS();
    }

    TEST("dev.job: a scratch git repo that lists itself is refused as cwd") {
        char scratch[1024];
        test_make_tmpdir(scratch, sizeof(scratch), "dev_job", "scratch");
        dj_git(scratch, "init", "-q", NULL, NULL, NULL);
        dj_git(scratch, "commit", "-q", "--allow-empty", "-m", "scratch");
        dj_write_makefile(scratch);
        dj_start(&c, scratch, "make", "ok", true);
        ASSERT(dj_error_is(&c, "CWD_NOT_WORKTREE"));
        dj_end(&c);
        PASS();
    }

    TEST("dev.job: start returns in under 1 s; wait 1 s reports running") {
        dj_start(&c, g_repo, "make", "slow", true);
        ASSERT(dj_ok(&c));
        ASSERT(c.elapsed_ms < 1000);
        ASSERT_STR_EQ(dj_str(&c, "state"), "started");
        (void)snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id"));
        ASSERT(id[0] != '\0');
        dj_wait(&w, id, NULL, 1, 0);
        ASSERT(dj_ok(&w));
        ASSERT_STR_EQ(dj_str(&w, "state"), "running");
        ASSERT(w.elapsed_ms < 2500);
        dj_end(&w);
        dj_end(&c);
        PASS();
    }

    TEST("dev.job: a duplicate start attaches to the running job") {
        dj_start(&c, g_repo, "make", "slow", true);
        ASSERT(dj_ok(&c));
        ASSERT_STR_EQ(dj_str(&c, "state"), "attached");
        ASSERT_STR_EQ(dj_str(&c, "job_id"), id);
        dj_end(&c);
        PASS();
    }

    TEST("dev.job: wait after exit returns the exact rc and tail") {
        dj_wait(&w, id, NULL, 30, 0);
        dj_join_all(); /* the slow job's thread has exited: join it */
        ASSERT(dj_ok(&w));
        ASSERT_STR_EQ(dj_str(&w, "state"), "passed");
        ASSERT_EQ(dj_int(&w, "rc"), (int64_t)0);
        ASSERT(dj_array_has(&w, "tail", "slow-done"));
        dj_end(&w);
        PASS();
    }

    TEST("dev.job: timeout_s=9999 is clamped to 230 and reported") {
        dj_wait(&w, id, NULL, 9999, 0);
        ASSERT(dj_ok(&w));
        ASSERT_EQ(dj_int(&w, "timeout_s"), (int64_t)230);
        ASSERT(json_get_bool(json_get(&w.reply.data, "timeout_clamped")));
        dj_end(&w);
        PASS();
    }

    TEST("dev.job: a failing job reports failed, its rc and its error lines") {
        dj_start(&c, g_repo, "make", "bad", true);
        ASSERT(dj_ok(&c));
        (void)snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id"));
        dj_wait(&w, id, NULL, 30, 0);
        dj_join_all(); /* the failing job's thread has exited: join it */
        ASSERT_STR_EQ(dj_str(&w, "state"), "failed");
        ASSERT_EQ(dj_int(&w, "rc"), (int64_t)2);
        ASSERT(dj_array_has(&w, "fail_lines", "error: boom"));
        dj_end(&w);
        dj_end(&c);
        PASS();
    }

    TEST("dev.job: the tail never exceeds its line and byte caps") {
        dj_start(&c, g_repo, "make", "big", true);
        ASSERT(dj_ok(&c));
        (void)snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id"));
        dj_wait(&w, id, NULL, 30, 9999);
        dj_join_all(); /* the big job's thread has exited: join it */
        ASSERT_STR_EQ(dj_str(&w, "state"), "passed");
        ASSERT(dj_array_size(&w, "tail") <= ZCL_DEV_JOB_TAIL_MAX);
        ASSERT(dj_array_size(&w, "tail") >= 1);
        ASSERT(dj_array_lines_capped(&w, "tail"));
        ASSERT(dj_array_has(&w, "tail", "line-199-"));
        dj_end(&w);
        dj_end(&c);
        PASS();
    }

    TEST("dev.job: a child that vanished with no rc line reports lost") {
        g_no_child = true;
        dj_start(&c, g_repo, "make", "ok", false);
        g_no_child = false;
        ASSERT(dj_ok(&c));
        (void)snprintf(id, sizeof(id), "%s", dj_str(&c, "job_id"));
        dj_write_pid(id, dj_dead_pid());
        dj_wait(&w, id, NULL, 5, 0);
        ASSERT_STR_EQ(dj_str(&w, "state"), "lost");
        dj_end(&w);
        dj_end(&c);
        PASS();
    }

    TEST("dev.job: wait follows an external log ending in an rc= line") {
        char log[1100], dir[1100];
        FILE *f;
        (void)snprintf(dir, sizeof(dir), "%s/build", g_repo);
        (void)mkdir(dir, 0700);
        (void)snprintf(dir, sizeof(dir), "%s/build/scratch", g_repo);
        (void)mkdir(dir, 0700);
        (void)snprintf(log, sizeof(log), "%s/ext.log", dir);
        f = fopen(log, "w");
        ASSERT(f != NULL);
        (void)fputs("gate output\nFAIL one\nrc=3\n", f);
        (void)fclose(f);
        dj_wait(&w, NULL, log, 5, 0);
        if (!dj_ok(&w))
            fprintf(stderr, "dev_job: external wait refused: %s: %s\n",
                    w.reply.error.code, w.reply.error.message);
        ASSERT_STR_EQ(dj_str(&w, "state"), "failed");
        ASSERT_EQ(dj_int(&w, "rc"), (int64_t)3);
        ASSERT(dj_array_has(&w, "fail_lines", "FAIL one"));
        dj_end(&w);
        f = fopen(log, "w");
        ASSERT(f != NULL);
        (void)fputs("still going\n", f);
        (void)fclose(f);
        dj_wait(&w, NULL, log, 1, 0);
        ASSERT_STR_EQ(dj_str(&w, "state"), "running");
        dj_end(&w);
        PASS();
    }

    TEST("dev.job: only a complete terminal decimal rc marker completes a log") {
        static const struct { const char *text; bool valid; int rc; } cases[] = {
            {"rc=0\n", true, 0}, {"output\nrc=3\n", true, 3},
            {"rc=0007\r\n", true, 7}, {"rc=\n", false, 0},
            {"rc=garbage\n", false, 0}, {"rc=0junk\n", false, 0},
            {"rc=999999999999999999999999999999\n", false, 0},
            {"rc=-1\n", true, -1}, {"rc=+0\n", true, 0},
            {"rc=-\n", false, 0}, {"rc=+\n", false, 0},
            {"rc= 0\n", false, 0}, {"rc=0", false, 0},
            {"rc=0\ncontinuing output\n", false, 0},
            {"rc=0\n\n", false, 0}, {"prefixrc=0\n", false, 0}
        };
        char log[1100];
        (void)snprintf(log, sizeof(log), "%s/build/scratch/markers.log", g_repo);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            FILE *f = fopen(log, "wb");
            int rc = -17;
            ASSERT(f != NULL);
            ASSERT(fputs(cases[i].text, f) >= 0);
            ASSERT_EQ(fclose(f), 0);
            ASSERT_EQ(zcl_dev_job_log_rc(log, &rc), cases[i].valid);
            ASSERT_EQ(rc, cases[i].valid ? cases[i].rc : -17);
        }
        FILE *f = fopen(log, "wb");
        ASSERT(f != NULL);
        ASSERT(fprintf(f, "rc=%d\n", INT_MAX) > 0);
        ASSERT_EQ(fclose(f), 0);
        int rc = -17;
        ASSERT(zcl_dev_job_log_rc(log, &rc));
        ASSERT_EQ(rc, INT_MAX);
        f = fopen(log, "wb");
        ASSERT(f != NULL);
        ASSERT(fprintf(f, "rc=%d\n", INT_MIN) > 0);
        ASSERT_EQ(fclose(f), 0);
        ASSERT(zcl_dev_job_log_rc(log, &rc));
        ASSERT_EQ(rc, INT_MIN);
        f = fopen(log, "wb");
        ASSERT(f != NULL);
        ASSERT(fprintf(f, "rc=%llu\n", (unsigned long long)INT_MAX + 1ULL) > 0);
        ASSERT_EQ(fclose(f), 0);
        ASSERT(!zcl_dev_job_log_rc(log, &rc));
        f = fopen(log, "wb");
        ASSERT(f != NULL);
        ASSERT(fprintf(f, "rc=-%llu\n", (unsigned long long)(-(INT_MIN + 1)) + 2ULL) > 0);
        ASSERT_EQ(fclose(f), 0);
        ASSERT(!zcl_dev_job_log_rc(log, &rc));
        static const char binary[] = "rc=0\n\0hidden\nrc=0\n";
        f = fopen(log, "wb");
        ASSERT(f != NULL);
        ASSERT_EQ(fwrite(binary, 1, sizeof(binary) - 1, f), sizeof(binary) - 1);
        ASSERT_EQ(fclose(f), 0);
        ASSERT(!zcl_dev_job_log_rc(log, &rc));
        ASSERT(zcl_dev_job_read_tail(g_repo, 32, NULL) == NULL);
        /* The bounded tail must not invent a line boundary inside output. */
        f = fopen(log, "wb");
        ASSERT(f != NULL);
        char padding[4096];
        memset(padding, 'x', sizeof(padding));
        for (int i = 0; i < 16; i++)
            ASSERT_EQ(fwrite(padding, 1, sizeof(padding), f), sizeof(padding));
        ASSERT(fputs("rc=0\n", f) >= 0);
        ASSERT_EQ(fclose(f), 0);
        ASSERT(!zcl_dev_job_log_rc(log, &rc));
        f = fopen(log, "ab");
        ASSERT(f != NULL);
        ASSERT(fputs("rc=0\n", f) >= 0);
        ASSERT_EQ(fclose(f), 0);
        ASSERT(zcl_dev_job_log_rc(log, &rc));
        ASSERT_EQ(rc, 0);
        f = fopen(log, "wb");
        ASSERT(f != NULL);
        ASSERT(fputs("rc=garbage\n", f) >= 0);
        ASSERT_EQ(fclose(f), 0);
        dj_wait(&w, NULL, log, 1, 0);
        ASSERT_STR_EQ(dj_str(&w, "state"), "running");
        dj_end(&w);
        PASS();
    }

    TEST("dev.job: wait refuses an external log outside the allowed roots") {
        char log[1100];
        FILE *f;
        (void)snprintf(log, sizeof(log), "%s/../outside.log", g_repo);
        f = fopen(log, "w");
        ASSERT(f != NULL);
        (void)fputs("rc=0\n", f);
        (void)fclose(f);
        dj_wait(&w, NULL, log, 5, 0);
        ASSERT(dj_error_is(&w, "LOG_NOT_ALLOWED"));
        dj_end(&w);
        PASS();
    }

_test_next:;
    dj_join_all();
    zcl_dev_job_set_hooks(NULL);
    dj_restore();
    return failures;
}
#endif
