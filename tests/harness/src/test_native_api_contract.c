/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Native-command API contract tests (docs/dev/NATIVE_COMMAND_INTERFACE.md,
 * build/gen/API_REFERENCE.md). Sweeps, for the WHOLE catalog and without a live
 * node, invariants beyond test_command_registry_catalog.c:
 *
 *   1. every BRANCH leaf's menu (zcl.command_menu.v1) lists exactly its own
 *      immediate children, in the fixed 5-field child summary shape;
 *   2. every non-branch leaf's dotted machine id resolves back to itself
 *      through the space-separated CLI grammar (contract §3);
 *   3. the declared root/discovery aliases resolve through that same
 *      grammar to their canonical leaf;
 *   4. a second, disjoint set of leaves with a required input key
 *      (discover.describe, discover.schema, dev.app.describe,
 *      dev.app.plan — none of them ops.state) reject an empty input with a
 *      structured zcl.result.v1 error envelope: ok=false, a non-empty
 *      error.code, and exit code INVALID.
 */

#include "test/test_core.h"

#include "base/hex.h"
#include "chain/chainparams.h"
#include "core/core_io.h"
#include "config/command_catalog.h"
#include "config/args.h"
#include "codeindex/codeindex.h"
#include "controllers/transaction_controller.h"
#include "controllers/wallet_controller.h"
#include "controllers/wallet_helpers.h"
#include "wallet/wallet.h"
#include "dev_failure_store.h"
#include "kernel/command_registry.h"
#include "command/native_app_launch.h"
#include "command/native_command.h"
#include "controllers/rpc_client.h"
#include "controllers/status_native_handlers.h"
#include "controllers/wallet_native_handlers.h"
#include "json/json.h"
#include "keys/key_io.h"
#include "platform/time_compat.h"
#include "rpc/server.h"
#include "sim/simnet.h"
#include "support/cleanse.h"
#include "util/safe_alloc.h"
#include "util/spawn.h"
#include "wallet/keystore.h"
#include "wallet/sapling_keys.h"
#include "zanc/zanc.h"

#if !defined(_WIN32)
#include <arpa/inet.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#if !defined(_WIN32)
#include <netinet/in.h>
#include <poll.h>
#endif
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if !defined(_WIN32)
#include <sys/socket.h>
#endif
#include <sys/stat.h>
#include <unistd.h>

#if defined(_WIN32)
#include "platform/socket_compat.h"

#include <stdint.h>

typedef int socklen_t;

/* Loopback listener fixtures held as int fds; every socket()/bind()/listen()/
 * getsockname()/accept()/setsockopt()/recv()/write() call in this TU targets
 * one of them. close() does too except the pwrite probe's file fd, which is
 * armed explicitly at its call site. */
static int nac_socket(int domain, int type, int protocol)
{
    platform_socket_t s = platform_socket_open(domain, type, protocol,
                                               true, false);
    return s == PLATFORM_SOCKET_INVALID ? -1 : (int)(intptr_t)s;
}

static int nac_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
    size_t out = (size_t)*len;
    int rc = platform_socket_local_address((platform_socket_t)(intptr_t)fd,
                                           addr, &out);
    *len = (socklen_t)out;
    return rc;
}

static int nac_setsockopt(int fd, int level, int opt, const void *val,
                          socklen_t len)
{
    platform_socket_t sock = (platform_socket_t)(intptr_t)fd;
    if (level == SOL_SOCKET && opt == SO_REUSEADDR) {
        (void)val; (void)len;
        return platform_socket_set_reuse_address(sock, true);
    }
    return setsockopt(sock, level, opt, val, (int)len);
}

static int nac_accept(int fd)
{
    platform_socket_t s = platform_socket_accept(
        (platform_socket_t)(intptr_t)fd, NULL, NULL);
    return s == PLATFORM_SOCKET_INVALID ? -1 : (int)(intptr_t)s;
}

#define socket(domain, type, protocol) nac_socket(domain, type, protocol)
#define bind(fd, addr, len) \
    platform_socket_bind((platform_socket_t)(intptr_t)(fd), addr, len)
#define listen(fd, backlog) \
    platform_socket_listen((platform_socket_t)(intptr_t)(fd), backlog)
#define getsockname(fd, addr, len) nac_getsockname(fd, addr, len)
#define setsockopt(fd, level, opt, val, len) \
    nac_setsockopt(fd, level, opt, val, len)
#define accept(fd, addr, len) nac_accept(fd)
#define close(fd) \
    (platform_socket_close((platform_socket_t)(intptr_t)(fd)) == 0 ? 0 : -1)
#define recv(fd, buf, len, flags) \
    ((ssize_t)platform_socket_receive((platform_socket_t)(intptr_t)(fd), \
                                      buf, len))
#define write(fd, buf, len) \
    ((ssize_t)platform_socket_send((platform_socket_t)(intptr_t)(fd), \
                                   buf, len))
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static const struct zcl_command_spec *find_spec(
    const struct zcl_command_registry *reg, const char *path)
{
    for (size_t i = 0; i < reg->count; i++)
        if (strcmp(reg->commands[i].path, path) == 0)
            return &reg->commands[i];
    return NULL;
}

static bool exec_leaf(const struct zcl_command_registry *reg,
                      const struct zcl_command_spec *spec,
                      char *out, size_t out_size,
                      enum zcl_command_exit *exit_code)
{
    struct zcl_command_context ctx = {
        .registry = reg,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    size_t n = zcl_command_registry_execute_json(reg, spec, &ctx, &input,
                                                 false, spec->path, "normal", 0,
                                                 0, NULL,
                                                 out, out_size, exit_code);
    json_free(&input);
    return n > 0;
}

/* 1. Every branch menu is the fixed zcl.command_menu.v1 shape and lists only
 * its own immediate children — never grandchildren, never a leaf's argument
 * schema, aliases, example, or transport metadata (contract §8). */
static int test_every_branch_menu_lists_only_own_children(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("every branch menu is zcl.command_menu.v1 with only its own children") {
        int branches_checked = 0;
        for (size_t b = 0; b < reg->count; b++) {
            const struct zcl_command_spec *branch = &reg->commands[b];
            if (branch->mode != ZCL_COMMAND_MODE_BRANCH)
                continue;
            branches_checked++;

            size_t n = zcl_command_registry_menu_json(reg, branch->path, out,
                                                       sizeof(out));
            if (n == 0)
                printf("  [branch menu %s does not fit its budget]\n",
                       branch->path);
            ASSERT(n > 0);
            ASSERT(n <= ZCL_COMMAND_BRANCH_BUDGET);

            struct json_value doc;
            ASSERT(json_read(&doc, out, n) && doc.type == JSON_OBJ);
            ASSERT_STR_EQ(json_get_str(json_get(&doc, "schema")),
                         "zcl.command_menu.v1");
            ASSERT_STR_EQ(json_get_str(json_get(&doc, "path")), branch->path);

            const struct json_value *children = json_get(&doc, "children");
            ASSERT(children && children->type == JSON_ARR);

            size_t expected = 0;
            for (size_t i = 0; i < reg->count; i++) {
                const char *parent = reg->commands[i].parent;
                if (parent && strcmp(parent, branch->path) == 0)
                    expected++;
            }
            ASSERT_EQ(children->num_children, expected);

            for (size_t i = 0; i < children->num_children; i++) {
                const struct json_value *child = &children->children[i];
                /* Fixed child summary shape: path, summary, risk, latency,
                 * availability — nothing else leaks into a branch menu. */
                ASSERT_EQ(child->num_children, (size_t)5);
                const char *cpath = json_get_str(json_get(child, "path"));
                ASSERT(cpath != NULL && cpath[0]);
                const struct zcl_command_spec *cs = find_spec(reg, cpath);
                ASSERT(cs != NULL);
                ASSERT_STR_EQ(cs->parent, branch->path);
                ASSERT_STR_EQ(json_get_str(json_get(child, "availability")),
                             zcl_command_availability_name(cs->availability));
            }
            json_free(&doc);
        }
        /* root/core/apps/ops/dev.def declare ~40 branches; this floor catches
         * an accidental catalog thin-out without pinning an exact count. */
        ASSERT(branches_checked > 20);
        PASS();
    } _test_next:;
    return failures;
}

/* Split "a.b.c" into up to max_words NUL-terminated segments. */
static size_t split_path_words(const char *path,
                               char words_buf[][ZCL_COMMAND_MAX_PATH],
                               size_t max_words)
{
    size_t count = 0;
    size_t start = 0;
    size_t len = strlen(path);
    for (size_t i = 0; i <= len && count < max_words; i++) {
        if (path[i] == '.' || path[i] == '\0') {
            size_t seg_len = i - start;
            if (seg_len > 0 && seg_len < ZCL_COMMAND_MAX_PATH) {
                memcpy(words_buf[count], path + start, seg_len);
                words_buf[count][seg_len] = 0;
                count++;
            }
            start = i + 1;
        }
    }
    return count;
}

/* 2. Every non-branch leaf's dotted machine id ("core.chain.block.get") is
 * exactly what its space-separated CLI words ("core chain block get")
 * resolve to (contract §3: "Stable machine IDs use dots ... CLI paths use
 * spaces"). This sweeps the WHOLE catalog, not a sample. */
static int test_every_leaf_dot_path_resolves_from_cli_words(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("every leaf's dotted path resolves via its CLI words, 1:1, no alias") {
        int checked = 0;
        for (size_t i = 0; i < reg->count; i++) {
            const struct zcl_command_spec *spec = &reg->commands[i];
            if (spec->mode == ZCL_COMMAND_MODE_BRANCH)
                continue;

            char words_storage[8][ZCL_COMMAND_MAX_PATH];
            size_t n = split_path_words(spec->path, words_storage, 8);
            ASSERT(n > 0 && n <= 8);
            const char *words[8];
            for (size_t w = 0; w < n; w++)
                words[w] = words_storage[w];

            size_t consumed = 0;
            bool was_alias = true;
            char invoked[ZCL_COMMAND_MAX_PATH];
            const struct zcl_command_spec *resolved =
                zcl_command_registry_resolve_words(reg, words, n, &consumed,
                                                   &was_alias, invoked,
                                                   sizeof(invoked));
            ASSERT(resolved != NULL);
            ASSERT_STR_EQ(resolved->path, spec->path);
            ASSERT_EQ(consumed, n);
            ASSERT(!was_alias);
            checked++;
        }
        ASSERT(checked > 80);
        PASS();
    } _test_next:;
    return failures;
}

/* 3. Declared root/discovery aliases resolve through the same word-by-word
 * grammar to their canonical leaf, with was_alias=true (contract §16:
 * "Existing native commands ... become aliases pointing to registry command
 * IDs"). */
static int test_root_and_discover_aliases_resolve(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("declared aliases resolve to their canonical leaf via CLI words") {
        struct { const char *word; const char *canonical; } cases[] = {
            { "help", "discover.help" },
            { "search", "discover.search" },
        };
        for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
            const char *words[1] = { cases[c].word };
            size_t consumed = 0;
            bool was_alias = false;
            char invoked[ZCL_COMMAND_MAX_PATH];
            const struct zcl_command_spec *resolved =
                zcl_command_registry_resolve_words(reg, words, 1, &consumed,
                                                   &was_alias, invoked,
                                                   sizeof(invoked));
            ASSERT(resolved != NULL);
            ASSERT_STR_EQ(resolved->path, cases[c].canonical);
            ASSERT_EQ(consumed, (size_t)1);
            ASSERT(was_alias);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* 4. A second, disjoint set of READY leaves (none of them ops.state, already
 * covered by test_command_registry_catalog.c) reject an empty input with the
 * structured zcl.result.v1 error envelope: ok=false, status=failed, a named
 * error.code, and exit code INVALID — before any node contact. */
static int test_missing_required_input_fails_closed_structured(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("required-input leaves fail closed with a structured error, not a silent pass") {
        struct { const char *path; const char *expected_code; } cases[] = {
            { "discover.describe", "INVALID_INPUT" },
            { "discover.schema", "INVALID_INPUT" },
            { "dev.app.describe", "MISSING_APP_ID" },
            { "dev.app.plan", "MISSING_ARGS" },
        };
        for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
            const struct zcl_command_spec *s = find_spec(reg, cases[c].path);
            ASSERT(s != NULL);
            ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
            ASSERT(s->handler != NULL);

            enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "\"schema\":\"zcl.result.v1\"") != NULL);
            ASSERT(strstr(out, "\"ok\":false") != NULL);
            ASSERT(strstr(out, "\"status\":\"failed\"") != NULL);

            char code_needle[64];
            (void)snprintf(code_needle, sizeof(code_needle), "\"code\":\"%s\"",
                           cases[c].expected_code);
            ASSERT(strstr(out, code_needle) != NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

static size_t exec_dev_handler(
    const char *path, zcl_command_handler_fn handler, const char *source_root,
    const struct json_value *input, const char *view,
    char *out, size_t out_size, enum zcl_command_exit *exit_code)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *declared = find_spec(catalog, path);
    if (!declared)
        return 0;
    struct zcl_command_spec executable = *declared;
    executable.availability = ZCL_COMMAND_READY;
    executable.availability_reason = "";
    executable.compat_target = "";
    executable.handler = handler;
    struct zcl_command_registry local = {
        .commands = &executable,
        .count = 1,
    };
    struct zcl_command_context context = {
        .registry = catalog,
        .source_root = source_root,
        .operator_lane = "dev",
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
        .dev_build = true,
    };
    return zcl_command_registry_execute_json(
        &local, &executable, &context, input, false, path,
        view ? view : "normal", 0, 0, NULL, out, out_size, exit_code);
}

static bool validate_emitted_next(const struct json_value *root,
                                  size_t index, const char *expected_command)
{
    const struct json_value *next = json_get(root, "next");
    if (!next || next->type != JSON_ARR || index >= next->num_children)
        return false;
    const struct json_value *item = &next->children[index];
    const struct json_value *command = json_get(item, "command");
    const struct json_value *input = json_get(item, "input");
    if (!command || command->type != JSON_STR ||
        strcmp(json_get_str(command), expected_command) != 0 ||
        !input || input->type != JSON_OBJ)
        return false;
    const struct zcl_command_spec *next_spec =
        find_spec(zcl_command_catalog(), expected_command);
    char why[160] = {0};
    return next_spec &&
           zcl_command_registry_input_validate(next_spec, input, why,
                                               sizeof(why));
}

struct dev_failure_fixture {
    char home[PATH_MAX], repo[PATH_MAX];
    struct json_value empty, root, ref;
    char out[16384];
    enum zcl_command_exit exit_code;
    size_t len;
    char capsule[1023];
    struct zcl_dev_failure_record record;
};

#define API_REQUIRE(expr)                                                    \
    do {                                                                     \
        if (!(expr)) {                                                       \
            fprintf(stderr, "dev-failure API fixture failed at %s:%d: %s\n", \
                    __FILE__, __LINE__, #expr);                              \
            return false;                                                    \
        }                                                                    \
    } while (0)

static bool dev_failure_phase_empty_store(struct dev_failure_fixture *f)
{
    json_init(&f->empty);
    json_set_object(&f->empty);
    f->exit_code = ZCL_COMMAND_EXIT_INTERNAL;
    f->len = exec_dev_handler(
        "dev.diagnose.latest", zcl_native_handle_dev_diagnose_latest, f->repo,
        &f->empty, "normal", f->out, sizeof(f->out), &f->exit_code);
    API_REQUIRE(f->len > 0 && f->len <= 2048 &&
                f->exit_code == ZCL_COMMAND_EXIT_OK);
    json_init(&f->root);
    API_REQUIRE(json_read(&f->root, f->out, f->len));
    const struct json_value *data = json_get(&f->root, "data");
    API_REQUIRE(data && data->type == JSON_OBJ);
    API_REQUIRE(strcmp(json_get_str(json_get(data, "schema")),
                       "zcl.dev_failure_latest_result.v1") == 0);
    API_REQUIRE(json_get(data, "found") &&
                !json_get(data, "found")->val.b);
    API_REQUIRE(json_get(&f->root, "next")->num_children == 0);
    json_free(&f->root);
    return true;
}

static bool dev_failure_phase_record(struct dev_failure_fixture *f)
{
    char source[65], mutation[65], execution[65];
    memset(source, 'a', 64);
    memset(mutation, 'b', 64);
    memset(execution, 'c', 64);
    source[64] = mutation[64] = execution[64] = 0;
    char first_error[511];
    first_error[0] = 'x';
    for (size_t i = 1; i < sizeof(first_error) - 1; i++)
        first_error[i] = i % 2 ? '"' : '\\';
    first_error[sizeof(first_error) - 1] = 0;
    for (size_t i = 0; i < sizeof(f->capsule) - 1; i++)
        f->capsule[i] = i % 2 ? '"' : '\\';
    f->capsule[sizeof(f->capsule) - 1] = 0;
    char why[192] = {0};
    API_REQUIRE(zcl_dev_failure_record_failure(
        f->repo, source, mutation, execution, "verify.compile", first_error,
        f->capsule, "dev.ff", &f->record, why, sizeof(why)));
    return true;
}

static bool dev_failure_phase_latest_found(struct dev_failure_fixture *f)
{
    f->len = exec_dev_handler(
        "dev.diagnose.latest", zcl_native_handle_dev_diagnose_latest, f->repo,
        &f->empty, "normal", f->out, sizeof(f->out), &f->exit_code);
    API_REQUIRE(f->len > 0 && f->len <= 2048 &&
                f->exit_code == ZCL_COMMAND_EXIT_OK);
    json_init(&f->root);
    API_REQUIRE(json_read(&f->root, f->out, f->len));
    const struct json_value *data = json_get(&f->root, "data");
    API_REQUIRE(data && json_get(data, "found")->val.b);
    API_REQUIRE(strcmp(json_get_str(json_get(data, "failure_id")),
                       f->record.failure_id) == 0);
    API_REQUIRE(validate_emitted_next(&f->root, 0, "dev.diagnose.show"));
    const struct json_value *next = json_get(&f->root, "next");
    const struct json_value *next_input =
        json_get(&next->children[0], "input");
    API_REQUIRE(strcmp(json_get_str(json_get(next_input, "failure_id")),
                       f->record.failure_id) == 0);
    json_free(&f->root);
    return true;
}

static bool dev_failure_phase_show_summary(struct dev_failure_fixture *f)
{
    json_init(&f->ref);
    json_set_object(&f->ref);
    API_REQUIRE(json_push_kv_str(&f->ref, "failure_id", f->record.failure_id));
    f->len = exec_dev_handler(
        "dev.diagnose.show", zcl_native_handle_dev_diagnose_show, f->repo,
        &f->ref, "summary", f->out, sizeof(f->out), &f->exit_code);
    API_REQUIRE(f->len > 0 && f->len <= 2048 &&
                f->exit_code == ZCL_COMMAND_EXIT_OK);
    json_init(&f->root);
    API_REQUIRE(json_read(&f->root, f->out, f->len));
    const struct json_value *data = json_get(&f->root, "data");
    API_REQUIRE(data && strcmp(json_get_str(json_get(data, "schema")),
                               "zcl.dev_failure_show.v1") == 0);
    API_REQUIRE(!json_get(data, "record_sha3"));
    API_REQUIRE(!json_get(data, "failure_capsule"));
    API_REQUIRE(validate_emitted_next(&f->root, 0, "dev.ff"));
    json_free(&f->root);
    return true;
}

static bool dev_failure_phase_show_normal(struct dev_failure_fixture *f)
{
    f->len = exec_dev_handler(
        "dev.diagnose.show", zcl_native_handle_dev_diagnose_show, f->repo,
        &f->ref, "normal", f->out, sizeof(f->out), &f->exit_code);
    /* Response size bound, including the per-command latency fields
     * (budget_ms/elapsed_ms/budget_exceeded, ~55 bytes) in every envelope. */
    API_REQUIRE(f->len > 0 && f->len <= 2144 &&
                f->exit_code == ZCL_COMMAND_EXIT_OK);
    json_init(&f->root);
    API_REQUIRE(json_read(&f->root, f->out, f->len));
    const struct json_value *data = json_get(&f->root, "data");
    API_REQUIRE(json_get(data, "record_sha3") != NULL);
    API_REQUIRE(json_get(data, "first_source_mutation_sha256") != NULL);
    API_REQUIRE(json_get(data, "first_execution_id_sha3") != NULL);
    API_REQUIRE(json_get(data, "capsule_available")->val.b);
    API_REQUIRE(!json_get(data, "failure_capsule"));
    json_free(&f->root);
    return true;
}

static bool dev_failure_phase_show_full(struct dev_failure_fixture *f)
{
    f->len = exec_dev_handler(
        "dev.diagnose.show", zcl_native_handle_dev_diagnose_show, f->repo,
        &f->ref, "full", f->out, sizeof(f->out), &f->exit_code);
    API_REQUIRE(f->len > 0 && f->len <= 6144 &&
                f->exit_code == ZCL_COMMAND_EXIT_OK);
    json_init(&f->root);
    API_REQUIRE(json_read(&f->root, f->out, f->len));
    const struct json_value *data = json_get(&f->root, "data");
    API_REQUIRE(strcmp(json_get_str(json_get(data, "failure_capsule")),
                       f->capsule) == 0);
    API_REQUIRE(strcmp(json_get_str(json_get(data, "retry_command")),
                       "dev.ff") == 0);
    json_free(&f->root);
    return true;
}

static bool dev_failure_phase_uppercase_id(struct dev_failure_fixture *f)
{
    char uppercase[65];
    memset(uppercase, 'A', 64);
    uppercase[64] = 0;
    json_free(&f->ref);
    json_init(&f->ref);
    json_set_object(&f->ref);
    API_REQUIRE(json_push_kv_str(&f->ref, "failure_id", uppercase));
    f->len = exec_dev_handler(
        "dev.diagnose.show", zcl_native_handle_dev_diagnose_show, f->repo,
        &f->ref, "normal", f->out, sizeof(f->out), &f->exit_code);
    API_REQUIRE(f->len > 0 && f->exit_code == ZCL_COMMAND_EXIT_INVALID);
    API_REQUIRE(strstr(f->out, "\"code\":\"INVALID_FAILURE_ID\"") != NULL);
    return true;
}

static bool dev_failure_phase_missing_id(struct dev_failure_fixture *f)
{
    char missing[65];
    memset(missing, 'f', 64);
    missing[64] = 0;
    json_free(&f->ref);
    json_init(&f->ref);
    json_set_object(&f->ref);
    API_REQUIRE(json_push_kv_str(&f->ref, "failure_id", missing));
    f->len = exec_dev_handler(
        "dev.diagnose.show", zcl_native_handle_dev_diagnose_show, f->repo,
        &f->ref, "normal", f->out, sizeof(f->out), &f->exit_code);
    API_REQUIRE(f->len > 0 && f->exit_code == ZCL_COMMAND_EXIT_FAILED);
    API_REQUIRE(strstr(f->out, "\"code\":\"FAILURE_NOT_FOUND\"") != NULL);
    json_init(&f->root);
    API_REQUIRE(json_read(&f->root, f->out, f->len));
    API_REQUIRE(validate_emitted_next(&f->root, 0, "dev.diagnose.latest"));
    json_free(&f->root);
    return true;
}

static bool dev_failure_phase_corrupt_store(struct dev_failure_fixture *f)
{
    char latest_path[PATH_MAX];
    API_REQUIRE(snprintf(
        latest_path, sizeof(latest_path),
        "%s/.local/state/zclassic23-dev/workspaces/%s/latest-failure.json",
        f->home, f->record.workspace_id) > 0);
    int fd = open(latest_path, O_WRONLY | O_CLOEXEC);
#if defined(_WIN32)
    /* A real file fd: the TU-wide close macro targets sockets. */
    API_REQUIRE(fd >= 0 && pwrite(fd, "X", 1, 0) == 1 && _close(fd) == 0);
#else
    API_REQUIRE(fd >= 0 && pwrite(fd, "X", 1, 0) == 1 && close(fd) == 0);
#endif
    f->len = exec_dev_handler(
        "dev.diagnose.latest", zcl_native_handle_dev_diagnose_latest, f->repo,
        &f->empty, "normal", f->out, sizeof(f->out), &f->exit_code);
    API_REQUIRE(f->len > 0 && f->exit_code == ZCL_COMMAND_EXIT_INTERNAL);
    API_REQUIRE(strstr(f->out, "\"code\":\"FAILURE_STORE_INVALID\"") != NULL);
    json_free(&f->ref);
    json_free(&f->empty);
    return true;
}

#undef API_REQUIRE

static bool dev_failure_phases_show(struct dev_failure_fixture *f)
{
    return dev_failure_phase_show_summary(f) &&
           dev_failure_phase_show_normal(f) &&
           dev_failure_phase_show_full(f);
}

static bool dev_failure_phases_run(struct dev_failure_fixture *f)
{
    return dev_failure_phase_empty_store(f) &&
           dev_failure_phase_record(f) &&
           dev_failure_phase_latest_found(f) &&
           dev_failure_phases_show(f) &&
           dev_failure_phase_uppercase_id(f) &&
           dev_failure_phase_missing_id(f) &&
           dev_failure_phase_corrupt_store(f);
}

static bool run_dev_failure_api_fixture(void)
{
    bool ok = false;
    struct dev_failure_fixture f;
    char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
    if (getenv("HOME") && !saved_home)
        return false;
    test_make_tmpdir(f.home, sizeof(f.home), "native_api", "dev_failure");
    if (snprintf(f.repo, sizeof(f.repo), "%s/repo", f.home) <= 0 ||
        mkdir(f.repo, 0700) != 0 || setenv("HOME", f.home, 1) != 0)
        goto cleanup;

    ok = dev_failure_phases_run(&f);

cleanup:
    if (saved_home) {
        (void)setenv("HOME", saved_home, 1);
        free(saved_home);
    } else
        (void)unsetenv("HOME");
    test_rm_rf_recursive(f.home);
    return ok;
}

static int test_dev_failure_native_api(void)
{
    int failures = 0;
    TEST("native API: compiler failure projections are bounded, typed, and fail closed") {
        ASSERT(run_dev_failure_api_fixture());
        PASS();
    } _test_next:;
    return failures;
}

static int test_native_app_catalog_uses_strict_builtin_source(void)
{
    int failures = 0;
    TEST("native app list and inspect share the strict built-in catalog") {
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        struct zcl_command_request request = {
            .input = &input,
            .view = "normal",
            .invoked_name = "app.list",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.app_index.v1");
        zcl_native_handle_app_list(&request, &reply);
        const struct json_value *apps = json_get(&reply.data, "apps");
        ASSERT(apps && apps->type == JSON_ARR && apps->num_children == 3);
        ASSERT_STR_EQ(json_get_str(&apps->children[0]), "blog");
        ASSERT_STR_EQ(json_get_str(&apps->children[1]), "social");
        ASSERT_STR_EQ(json_get_str(&apps->children[2]), "yardsale");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "count")), 3);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "catalog")),
                      "built-in-strict-v1");
        zcl_command_reply_free(&reply);

        /* app.list's own handler keeps zcl.app_index.v1 and only adds the
         * launchable section (dev.app.list keeps the plain handler). */
        zcl_command_reply_init(&reply, "zcl.app_index.v1");
        zcl_native_handle_app_list_launchable(&request, &reply);
        apps = json_get(&reply.data, "apps");
        ASSERT(apps && apps->type == JSON_ARR && apps->num_children == 3);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "count")), 3);
        const struct json_value *launchable = json_get(&reply.data, "launchable");
        ASSERT(launchable && launchable->type == JSON_ARR &&
               launchable->num_children >= 1);
        ASSERT_STR_EQ(json_get_str(json_get(&launchable->children[0], "id")),
                      "skycombat");
        ASSERT_STR_EQ(json_get_str(json_get(&launchable->children[0], "kind")),
                      "desktop");
        ASSERT(json_get(&reply.data, "launchable_config") != NULL);
        zcl_command_reply_free(&reply);

        (void)json_push_kv_str(&input, "app_id", "blog");
        request.invoked_name = "app.inspect";
        zcl_command_reply_init(&reply, "zcl.app_inspect.v1");
        zcl_native_handle_app_inspect(&request, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "app_id")), "blog");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "manifest")),
                      "apps/blog/app.def");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "authority")),
                      "definition-only");
        zcl_command_reply_free(&reply);

        json_free(&input);
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "app_id", "missing");
        request.input = &input;
        zcl_command_reply_init(&reply, "zcl.app_inspect.v1");
        zcl_native_handle_app_inspect(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT_STR_EQ(reply.error.code, "UNKNOWN_APP");
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_native_app_inspect_launch_registry(void)
{
    int failures = 0;
    /* Restored after _test_next, so a failed check cannot leave the next
     * test reading this fixture's XDG_CONFIG_HOME. */
    char saved_copy[PATH_MAX] = "";
    bool env_set = false, had_env = false;
    TEST("app.inspect answers for launch-registry Apps that app.list shows") {
        char root[PATH_MAX], tsv[PATH_MAX + 32];
        ASSERT(test_mkdtemp(root, sizeof(root), "app_inspect"));
        ASSERT(snprintf(tsv, sizeof(tsv), "%s/z23", root) > 0);
        ASSERT(mkdir(tsv, 0700) == 0);
        ASSERT(snprintf(tsv, sizeof(tsv), "%s/z23/apps.tsv", root) > 0);
        /* /bin/true is absent on macOS; both supported hosts provide this
         * system executable. Fail explicitly if the fixture is unavailable. */
        ASSERT(access("/usr/bin/true", X_OK) == 0);
        FILE *f = fopen(tsv, "w");
        ASSERT(f != NULL);
        ASSERT(fputs("skyfixture\tsf\t/usr/bin/true\t-\t-\n", f) >= 0);
        ASSERT(fclose(f) == 0);
        /* The registry refuses a group- or world-writable apps.tsv; fopen
         * follows the umask (0002 under the land queue), so set 0600. */
        ASSERT(chmod(tsv, 0600) == 0);
        const char *saved = getenv("XDG_CONFIG_HOME");
        had_env = saved != NULL;
        if (saved)
            snprintf(saved_copy, sizeof(saved_copy), "%s", saved);
        ASSERT(setenv("XDG_CONFIG_HOME", root, 1) == 0);
        env_set = true;

        struct zcl_command_request request;
        struct zcl_command_reply reply;
        struct json_value input;
        const char *const ids[] = {"skyfixture", "sf", "skycombat", "blog",
                                   "nosuchapp"};
        for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
            memset(&request, 0, sizeof(request));
            json_init(&input);
            json_set_object(&input);
            (void)json_push_kv_str(&input, "app_id", ids[i]);
            request.input = &input;
            request.invoked_name = "app.inspect";
            zcl_command_reply_init(&reply, "zcl.app_inspect.v1");
            zcl_native_handle_app_inspect(&request, &reply);
            const char *status = json_get_str(json_get(&reply.data, "status"));
            if (i < 2) {
                ASSERT_STR_EQ(reply.error.code, "");
                ASSERT_STR_EQ(status, "installed");
                ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "app_id")),
                              "skyfixture");
            } else if (i == 2) {
                /* Listed by app.list as a built-in row: never UNKNOWN_APP. */
                ASSERT(strcmp(reply.error.code, "UNKNOWN_APP") != 0);
                ASSERT(status != NULL);
            } else if (i == 3) {
                ASSERT_STR_EQ(status, "checkout-only");
            } else {
                ASSERT_STR_EQ(reply.error.code, "UNKNOWN_APP");
            }
            zcl_command_reply_free(&reply);
            json_free(&input);
        }
        (void)unlink(tsv);
        PASS();
    } _test_next:;
    if (env_set) {
        if (had_env)
            (void)setenv("XDG_CONFIG_HOME", saved_copy, 1);
        else
            (void)unsetenv("XDG_CONFIG_HOME");
    }
    return failures;
}

/* ── wf/status-front-door ─────────────────────────────────────────
 * The flagless `z23 status` front door (core.status.brief) is tested
 * against zcl_native_status_brief_body:
 *   - schema-skew tolerance: a PRESENT schema in the zcl.public_status.*
 *     family that is not the exact version degrades to a best-effort brief;
 *     an ABSENT schema, or a malformed field on a MATCHING v2 document,
 *     still fails closed.
 *   - the ~250ms front-door deadline: a peer that accepts the connection
 *     but never answers must not hold the call for the generic 10s RPC
 *     ceiling. */

static const char *g_status_body_rpc_fixture;

static char *status_body_mock_rpc(const char *method, const char *params_json)
{
    (void)params_json;
    if (strcmp(method, "agent") == 0 && g_status_body_rpc_fixture)
        return strdup(g_status_body_rpc_fixture);
    return strdup("null");
}

static char *status_frontdoor_mock_rpc(const char *method,
                                       const char *params_json)
{
    (void)params_json;
    if (strcmp(method, "dumpstate") == 0 && g_status_body_rpc_fixture)
        return strdup(g_status_body_rpc_fixture);
    return strdup("null");
}

static int test_native_bridge_resident_binding(void)
{
    int failures = 0;
    TEST("native bridge: resident RPC binding survives the lazy ensure seam") {
        zcl_native_bridge_bind_rpc("/tmp/zcl-resident-dev", 18252);
        zcl_native_bridge_ensure_rpc();
        ASSERT_STR_EQ(node_rpc_client_datadir(), "/tmp/zcl-resident-dev");
        node_rpc_client_set_test_hook(status_body_mock_rpc);
        char *reply = node_rpc_call_at_deadline(
            "/tmp/zcl-other-wallet", 18262, "fixture", "[]", 1, 1);
        ASSERT(reply != NULL);
        free(reply);
        ASSERT_STR_EQ(node_rpc_client_datadir(), "/tmp/zcl-resident-dev");
        node_rpc_client_set_test_hook(NULL);
        zcl_native_bridge_bind_rpc("", 0);
        PASS();
    } _test_next:;
    return failures;
}

static char *status_full_height_mock_rpc(const char *method, const char *params_json)
{
    (void)params_json;
    if (strcmp(method, "getblockcount") == 0) return strdup("100");
    if (strcmp(method, "getpeerinfo") == 0)
        return strdup("[{\"startingheight\":105,\"best_height\":1000000}]");
    if (strcmp(method, "getblockchaininfo") == 0)
        return strdup("{\"best_header_height\":110}");
    if (strcmp(method, "healthcheck") == 0) return strdup("{}");
    return strdup("null");
}

static int test_status_full_advertised_height(void)
{
    int failures = 0;
    struct json_value args = {0}, data = {0};
    char *body = NULL;
    TEST("full status: peer height cannot raise validated sync target") {
        json_set_object(&args);
        ASSERT(json_push_kv_bool(&args, "full", true));
        node_rpc_client_set_test_hook(status_full_height_mock_rpc);
        struct zcl_native_body_err err = {0};
        body = zcl_native_status_body(&args, &err);
        ASSERT(body != NULL);
        ASSERT(json_read(&data, body, strlen(body)) && data.type == JSON_OBJ);
        ASSERT_EQ(json_get_int(json_get(&data, "max_peer_height")), 1000000);
        ASSERT_STR_EQ(json_get_str(json_get(&data, "max_peer_height_trust")),
                      "untrusted_peer_advertisement");
        ASSERT_EQ(json_get_int(json_get(&data, "height")), 100);
        ASSERT_EQ(json_get_int(json_get(&data, "header_height")), 110);
        ASSERT_EQ(json_get_int(json_get(&data, "target_height")), 110);
        ASSERT_STR_EQ(json_get_str(json_get(&data, "target_height_source")),
                      "target_node.validated_header_tip");
        ASSERT_EQ(json_get_int(json_get(&data, "sync_gap")), 10);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    free(body);
    json_free(&data);
    json_free(&args);
    return failures;
}

static int test_status_frontdoor_preserves_rpc_error(void)
{
    int failures = 0;
    TEST("zcl_native_status_body: JSON-RPC failures keep the transport/auth "
         "diagnosis instead of masquerading as a candidate schema failure") {
        node_rpc_client_set_test_hook(status_frontdoor_mock_rpc);
        static const char cookie_error[] =
            "{\"error\":{\"code\":-32603,\"message\":"
            "\"cannot read RPC auth cookie — is the node running and is the "
            "selected datadir correct?\"}}";
        g_status_body_rpc_fixture = cookie_error;
        struct zcl_native_body_err err = {0};
        char *body = zcl_native_status_body(NULL, &err);
        ASSERT(body == NULL);
        ASSERT_EQ((int)err.status, (int)ZCL_NATIVE_BODY_UNAVAILABLE);
        ASSERT(strstr(err.message, "RPC failed") != NULL);
        ASSERT(strstr(err.message, "cannot read RPC auth cookie") != NULL);
        ASSERT(strstr(err.message, "/tmp/") == NULL);
        ASSERT(strstr(err.message, ".cookie") == NULL);
        ASSERT(strstr(err.message, "missing state object") == NULL);

        static const char healthy[] =
            "{\"state\":{\"schema\":\"zcl.status_frontdoor.v1\","
            "\"serving\":true}}";
        g_status_body_rpc_fixture = healthy;
        err = (struct zcl_native_body_err){0};
        body = zcl_native_status_body(NULL, &err);
        ASSERT(body != NULL);
        struct json_value data;
        json_init(&data);
        ASSERT(json_read(&data, body, strlen(body)) && data.type == JSON_OBJ);
        ASSERT(json_get_bool(json_get(&data, "serving")));
        ASSERT_STR_EQ(json_get_str(json_get(&data, "status_source")),
                      "status_frontdoor");
        json_free(&data);
        free(body);
        PASS();
    } _test_next:;
    g_status_body_rpc_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_status_brief_body_schema_skew_tolerance(void)
{
    int failures = 0;
    TEST("zcl_native_status_brief_body: present-but-older schema degrades "
        "gracefully; absent schema and matching-v2-malformed still fail "
        "closed") {
        node_rpc_client_set_test_hook(status_body_mock_rpc);

        /* (a) An older node (v1) still carries the fields this CLI knows
         * under the same names -- those must surface, ok:true, not a hard
         * schema error. */
        static const char older[] =
            "{\"schema\":\"zcl.public_status.v1\","
            "\"served_height\":42,\"served_height_known\":true,"
            "\"serving\":true,\"healthy\":true,"
            "\"primary_blocker\":\"none\"}";
        g_status_body_rpc_fixture = older;
        struct zcl_native_body_err err = {0};
        char *body = zcl_native_status_brief_body(NULL, &err);
        ASSERT(body != NULL);
        struct json_value data;
        ASSERT(json_read(&data, body, strlen(body)) &&
              data.type == JSON_OBJ);
        ASSERT_EQ(json_get_int(json_get(&data, "hstar")), (int64_t)42);
        ASSERT(json_get_bool(json_get(&data, "serving")));
        ASSERT(json_get_bool(json_get(&data, "healthy")));
        ASSERT_STR_EQ(json_get_str(json_get(&data, "primary_blocker")),
                      "none");
        ASSERT(json_get_bool(json_get(&data, "partial_result")));
        ASSERT_STR_EQ(json_get_str(json_get(&data, "schema_skew")),
                      "zcl.public_status.v1");
        json_free(&data);
        free(body);

        /* (b) An ABSENT schema key still fails with the version-skew error. */
        static const char no_schema[] = "{\"served_height\":42}";
        g_status_body_rpc_fixture = no_schema;
        err = (struct zcl_native_body_err){0};
        body = zcl_native_status_brief_body(NULL, &err);
        ASSERT(body == NULL);
        ASSERT_EQ((int)err.status, (int)ZCL_NATIVE_BODY_INTERNAL);
        ASSERT(strstr(err.message, "predates the CLI contract") != NULL);

        /* (c) A MATCHING v2 schema with a malformed field still fails closed. */
        static const char malformed_v2[] =
            "{\"schema\":\"zcl.public_status.v2\","
            "\"served_height\":\"not-an-int\","
            "\"served_height_known\":true}";
        g_status_body_rpc_fixture = malformed_v2;
        err = (struct zcl_native_body_err){0};
        body = zcl_native_status_brief_body(NULL, &err);
        ASSERT(body == NULL);
        ASSERT_EQ((int)err.status, (int)ZCL_NATIVE_BODY_INTERNAL);
        ASSERT(strstr(err.message, "invalid zcl.public_status.v2") != NULL);
        ASSERT(strstr(err.message, "predates the CLI contract") == NULL);

        PASS();
    } _test_next:;
    g_status_body_rpc_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* The agent document's OPTIONAL explorer_url member: a non-empty https URL
 * copies into the brief; absent or plain-http stays omitted and never fails
 * the strict validator (an older node keeps validating 100%). */
static int test_status_brief_body_explorer_url_member(void)
{
    int failures = 0;
    TEST("zcl_native_status_brief_body: optional explorer_url copies through "
         "only as https; absent or plain-http stays omitted and still validates") {
        node_rpc_client_set_test_hook(status_body_mock_rpc);
        static const char head[] =
            "{\"schema\":\"zcl.public_status.v3\","
            "\"partial_result\":false,"
            "\"served_height\":1980120,\"served_height_known\":true,"
            "\"header_height\":1980120,\"header_height_known\":true,"
            "\"peer_best_height\":1980120,\"peer_best_height_known\":true,"
            "\"target_height\":1980120,\"target_height_known\":true,"
            "\"gap\":0,\"chain_evidence_consistent\":true,\"serving\":true,"
            "\"sync_state\":\"synced\",\"healthy\":true,"
            "\"primary_blocker\":\"none\",\"peers\":{\"total\":8},"
            "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
            "\"budget_ms\":250,\"partial_result\":false,"
            "\"budget_exceeded\":false},"
            "\"conditions\":{\"schema\":\"zcl.condition_engine_summary.v2\","
            "\"active_count\":0},"
            "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
            "\"rss_mb\":64},"
            "\"reducer\":{\"tip_advance_age_seconds\":2},"
            "\"security_posture\":{\"schema\":\"zcl.security_posture.v1\","
            "\"anchor_backfill_gap\":false,\"nullifier_backfill_gap\":false}";
        char doc[1024];
        struct zcl_native_body_err err = {0};
        struct json_value data;
        char *body = NULL;
        const char *url = NULL;

        (void)snprintf(doc, sizeof doc, "%s,\"explorer_url\":"
                                     "\"https://node.example:21443/explorer\"}",
                       head);
        g_status_body_rpc_fixture = doc;
        body = zcl_native_status_brief_body(NULL, &err);
        ASSERT(body != NULL);
        json_init(&data);
        ASSERT(json_read(&data, body, strlen(body)) && data.type == JSON_OBJ);
        url = json_get_str(json_get(&data, "explorer_url"));
        ASSERT(url != NULL);
        ASSERT_STR_EQ(url, "https://node.example:21443/explorer");
        json_free(&data);
        free(body);

        (void)snprintf(doc, sizeof doc, "%s}", head);
        g_status_body_rpc_fixture = doc;
        err = (struct zcl_native_body_err){0};
        body = zcl_native_status_brief_body(NULL, &err);
        ASSERT(body != NULL);
        json_init(&data);
        ASSERT(json_read(&data, body, strlen(body)) && data.type == JSON_OBJ);
        ASSERT(json_get(&data, "explorer_url") == NULL);
        json_free(&data);
        free(body);

        (void)snprintf(doc, sizeof doc, "%s,\"explorer_url\":"
                                     "\"http://node.example:21443/explorer\"}",
                       head);
        g_status_body_rpc_fixture = doc;
        err = (struct zcl_native_body_err){0};
        body = zcl_native_status_brief_body(NULL, &err);
        ASSERT(body != NULL);
        json_init(&data);
        ASSERT(json_read(&data, body, strlen(body)) && data.type == JSON_OBJ);
        ASSERT(json_get(&data, "explorer_url") == NULL);
        json_free(&data);
        free(body);

        PASS();
    } _test_next:;
    g_status_body_rpc_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_status_brief_body_front_door_deadline(void)
{
    int failures = 0;
    char *dir = NULL;
    int blackhole = -1;
    TEST("zcl_native_status_brief_body: a peer that accepts the connection "
        "but never answers is bounded by the ~250ms front-door deadline, "
        "not the generic 10s RPC ceiling") {
        /* Force the REAL out-of-process HTTP path (no test hook). */
        node_rpc_client_set_test_hook(NULL);

        /* A bound+listening socket completes connect() via the kernel accept
         * queue with nobody calling accept(): "TCP up, nobody home". */
        blackhole = socket(AF_INET, SOCK_STREAM, 0);
        ASSERT(blackhole >= 0);
        struct sockaddr_in addr = { 0 };
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(0);
        int reuse = 1;
        setsockopt(blackhole, SOL_SOCKET, SO_REUSEADDR, &reuse,
                  sizeof(reuse));
        ASSERT(bind(blackhole, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        socklen_t alen = sizeof(addr);
        ASSERT(getsockname(blackhole, (struct sockaddr *)&addr, &alen) == 0);
        uint16_t port = ntohs(addr.sin_port);
        ASSERT(listen(blackhole, 1) == 0);

        char dir_template[] = "/tmp/zcl-status-frontdoor-XXXXXX";
        dir = strdup(mkdtemp(dir_template));
        ASSERT(dir != NULL);
        char cookie_path[320];
        (void)snprintf(cookie_path, sizeof(cookie_path), "%s/.cookie", dir);
        FILE *cf = fopen(cookie_path, "w");
        ASSERT(cf != NULL);
        (void)fprintf(cf, "dummyuser:dummypass\n");
        (void)fclose(cf);

        node_rpc_client_init(dir, (int)port);
        ASSERT(setenv("ZCL_STATUS_DEADLINE_MS", "200", 1) == 0);

        int64_t t0 = platform_time_monotonic_ms();
        struct zcl_native_body_err err = {0};
        char *body = zcl_native_status_brief_body(NULL, &err);
        int64_t elapsed_ms = platform_time_monotonic_ms() - t0;

        (void)unsetenv("ZCL_STATUS_DEADLINE_MS");

        /* Well under the generic 10s (ZCL_RPC_DEADLINE_MS) ceiling: proves
         * the front-door budget bounds the call. Margin for CI jitter. */
        ASSERT(elapsed_ms < 3000);
        ASSERT(body == NULL);
        ASSERT_EQ((int)err.status, (int)ZCL_NATIVE_BODY_UNAVAILABLE);
        ASSERT(strstr(err.message, "did not answer within the deadline") !=
              NULL);
        PASS();
    } _test_next:;
    if (blackhole >= 0)
        close(blackhole);
    if (dir) {
        char rmcmd[512];
        (void)snprintf(rmcmd, sizeof(rmcmd), "rm -rf %s", dir);
         TEST_DISCARD(system(rmcmd));
        free(dir);
    }
    node_rpc_client_set_test_hook(NULL);
    node_rpc_client_init("", 0);
    return failures;
}

/* ── mutating core.wallet.* leaves: E2E over a stubbed wallet RPC ──────────
 * These leaves are dedicated handlers that reach the node over node_rpc_call.
 * With the ZCL_TESTING test hook installed we drive the real registry handlers
 * through their plan/commit contract with NO live node: address.new persists
 * an address, and transaction.send only broadcasts on the confirmed call. */
static int g_wallet_send_calls;
static int g_wallet_z_sendmany_calls;
static int g_wallet_raw_broadcast_calls;
static int g_wallet_multisig_compose_calls;
static bool g_wallet_raw_reject;
static char g_wallet_z_sendmany_params[4096];
static char g_wallet_sapling_address[128];

/* Raw-transaction and multisig stub answers, split out of wallet_stub_rpc
 * to keep that dispatcher under the cyclomatic cap. */
static char *wallet_stub_raw_rpc(const char *method)
{
    if (method && strcmp(method, "createrawtransaction") == 0)
        return strdup("\"0400008085202f89000000000000000000000000\"");
    if (method && strcmp(method, "signrawtransaction") == 0)
        return strdup("{\"hex\":\"0400008085202f89000000000000000000000000\","
                      "\"complete\":true}");
    if (method && strcmp(method, "sendrawtransaction") == 0) {
        g_wallet_raw_broadcast_calls++;
        if (g_wallet_raw_reject)
            return strdup("\"TX rejected: failed verification "
                          "(bad signature, proof, or structure)\"");
        return strdup(
            "\"bb11bb22cc33dd44ee55ff66aa77bb88"
            "cc99dd00ee11ff22aa33bb44cc55dd77\"");
    }
    if (method && strcmp(method, "createmultisig") == 0) {
        g_wallet_multisig_compose_calls++;
        return strdup(
            "{\"address\":\"t3TypedMultisigAddress000000000000000\","
            "\"redeemScript\":\"512102aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa51ae\"}");
    }
    return NULL;
}

/* Send-family stub answers, split out of wallet_stub_rpc to keep that
 * dispatcher under the cyclomatic cap. */
static bool wallet_stub_send_rpc(const char *method, const char *params_json,
                                 char **reply)
{
    if (method && strcmp(method, "sendtoaddress") == 0) {
        g_wallet_send_calls++;
        *reply = strdup(
            "\"aa11bb22cc33dd44ee55ff66aa77bb88"
            "cc99dd00ee11ff22aa33bb44cc55dd66\"");
        return true;
    }
    if (method && strcmp(method, "z_sendmany") == 0) {
        g_wallet_z_sendmany_calls++;
        (void)snprintf(g_wallet_z_sendmany_params,
                       sizeof(g_wallet_z_sendmany_params), "%s",
                       params_json ? params_json : "");
        *reply = strdup(
            "{\"state\":\"committed\",\"replayed\":false,\"txid\":"
            "\"cc11bb22cc33dd44ee55ff66aa77bb88"
            "cc99dd00ee11ff22aa33bb44cc55dd88\"}");
        return true;
    }
    return false;
}

static char *wallet_stub_rpc(const char *method, const char *params_json)
{
    if (method && strcmp(method, "rescanwitnesses") == 0)
        return strdup("\"No readable header-bound endpoint\"");
    if (method && strcmp(method, "getnewaddress") == 0)
        return strdup("\"t1StubTransparentAddress00000000000\"");
    if (method && strcmp(method, "z_getnewaddress") == 0) {
        char wire[132];
        (void)snprintf(wire, sizeof(wire), "\"%s\"",
                       g_wallet_sapling_address);
        return strdup(wire);
    }
    if (method && strcmp(method, "getwalletinfo") == 0)
        return strdup("{\"balance\":\"0.00000000\",\"paytxfee\":\"0.00000250\"}");
    if (method && strcmp(method, "validateaddress") == 0)
        return strdup(
            "{\"isvalid\":true,\"ismine\":true,"
            "\"pubkey\":\"02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"iscompressed\":true}");
    char *sent = NULL;
    if (wallet_stub_send_rpc(method, params_json, &sent))
        return sent;
    char *raw = wallet_stub_raw_rpc(method);
    if (raw)
        return raw;
    return strdup("null");
}

static bool g_security_rpc_success;
static int g_security_rpc_calls;
static char *security_refusal_rpc(const char *method, const char *params_json)
{
    (void)params_json;
    g_security_rpc_calls++;
    if (g_security_rpc_success)
        return strdup("{\"locked\":true}");
    if (strcmp(method, "walletlock") == 0)
        return strdup("{\"code\":-28,\"message\":\"warming up\"}");
    return strdup("{\"error\":{\"code\":-32603,\"message\":"
                  "\"cannot read RPC auth cookie\"}}");
}
static bool security_restore_fd(int saved, FILE *stream)
{
    if (saved < 0) return true;
    bool ok = dup2(saved, fileno(stream)) >= 0;
#if defined(_WIN32)
    ok &= _close(saved) == 0;
#else
    ok &= close(saved) == 0;
#endif
    clearerr(stream);
    return ok;
}
static bool security_cli_capture(FILE *input, FILE *output, const char *leaf,
                                 char *wire, size_t cap, int *rc)
{
    if (fputs("{\"passphrase\":\"dummy-fixture-passphrase\"}", input) < 0 ||
        fflush(input) != 0 || fseek(input, 0, SEEK_SET) != 0)
        return false;
    if (fflush(stdout) != 0 || dup2(fileno(input), fileno(stdin)) < 0 ||
        dup2(fileno(output), fileno(stdout)) < 0)
        return false;
    clearerr(stdin);
    const char *args[] = {"wallet", "security", leaf, "--input=-", "--format=json"};
    *rc = zcl_native_command_main("core", args, 5, "", 0, CHAIN_MAIN, false);
    if (fflush(stdout) != 0 || fseek(output, 0, SEEK_SET) != 0)
        return false;
    size_t n = fread(wire, 1, cap - 1, output);
    return !ferror(output) && n < cap - 1;
}
static bool security_wire_refused(const char *wire, int rc)
{
    return rc == ZCL_COMMAND_EXIT_FAILED && g_security_rpc_calls == 1 &&
        strstr(wire, "\"code\":\"WALLET_RPC_ERROR\"") &&
        strstr(wire, "\"mutated\":false") &&
        strstr(wire, "cannot read RPC auth cookie") &&
        !strstr(wire, "\"data\":") && !strstr(wire, "dummy-fixture-passphrase");
}
static bool security_stdin_refusal(const char *leaf)
{
    FILE *input = tmpfile(), *output = tmpfile();
    int saved_in = -1, saved_out = -1, rc = -1;
    char wire[4096] = {0};
    bool ok = false;
    if (!input || !output) goto cleanup;
    saved_in = dup(fileno(stdin));
    saved_out = dup(fileno(stdout));
    if (saved_in < 0 || saved_out < 0) goto cleanup;
    ok = security_cli_capture(input, output, leaf, wire, sizeof(wire), &rc);
    ok &= security_wire_refused(wire, rc);
cleanup:
    ok &= fflush(stdout) == 0;
    ok &= security_restore_fd(saved_in, stdin);
    ok &= security_restore_fd(saved_out, stdout);
    if (input && fclose(input) != 0) ok = false;
    if (output && fclose(output) != 0) ok = false;
    return ok;
}
/* Runs one CLI invocation with stdout redirected into a temp file. */
static bool uniform_cli_in(const char *root, const char *datadir,
                           const char *const *args, int count, char *wire,
                           size_t cap, int *rc)
{
    FILE *output = tmpfile();
    int saved = dup(fileno(stdout));
    bool ok = false;
    if (!output || saved < 0 || fflush(stdout) != 0 ||
        dup2(fileno(output), fileno(stdout)) < 0)
        goto cleanup;
    *rc = zcl_native_command_main(root, args, count, datadir, 0, CHAIN_MAIN,
                                false);
    ok = fflush(stdout) == 0 && fseek(output, 0, SEEK_SET) == 0;
    if (ok) {
        size_t n = fread(wire, 1, cap - 1, output);
        wire[n] = '\0';
        ok = !ferror(output) && n < cap - 1;
    }
cleanup:
    ok &= security_restore_fd(saved, stdout);
    if (output)
        fclose(output);
    return ok;
}

static bool uniform_cli(const char *root, const char *const *args, int count,
                        char *wire, size_t cap, int *rc)
{
    return uniform_cli_in(root, "", args, count, wire, cap, rc);
}

static bool uniform_write(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    bool ok = f && fputs(text, f) >= 0;
    if (f && fclose(f) != 0)
        ok = false;
    return ok && chmod(path, 0600) == 0;
}

static bool guide_cli_data(const char *const *args, int count,
                           char *data, size_t cap, int *rc)
{
    char wire[16384];
    struct json_value reply;
    json_init(&reply);
    bool ok = uniform_cli("code", args, count, wire, sizeof(wire), rc) &&
              json_read(&reply, wire, strlen(wire));
    const struct json_value *value = json_get(&reply, "data");
    if (ok && *rc == ZCL_COMMAND_EXIT_OK)
        ok = value && json_write(value, data, cap) > 0;
    json_free(&reply);
    return ok;
}

static int test_guide_positional_paths(void)
{
    int failures = 0, rc = 0;
    char dir[PATH_MAX], path[PATH_MAX], sub[PATH_MAX], rules[PATH_MAX];
    char actual[16384], expected[16384];
    const char *old = getenv("ZCL_DEV_SOURCE_ROOT");
    char *saved = old ? strdup(old) : NULL;
    test_make_tmpdir(dir, sizeof(dir), "native_api", "guide_paths");
    snprintf(path, sizeof(path), "%s/AGENTS.md", dir);
    snprintf(sub, sizeof(sub), "%s/sub", dir);
    snprintf(rules, sizeof(rules), "%s/sub/AGENTS.md", dir);
    TEST_CASE("guide multiple positional paths equal structured paths without changing arity") {
        ASSERT(!old || saved);
        ASSERT(uniform_write(path, "# Local rules\n\n- Preserve this fixture.\n"));
        ASSERT_EQ(mkdir(sub, 0700), 0);
        ASSERT(uniform_write(rules, "# Nested rules\n\n- Preserve the second path.\n"));
        ASSERT_EQ(setenv("ZCL_DEV_SOURCE_ROOT", dir, 1), 0);
        const char *structured[] = {"guide", "--input={\"paths\":[\"a.c\",\"sub/b.c\"]}"};
        const char *multiple[] = {"guide", "a.c", "sub/b.c"};
        const char *csv[] = {"guide", "a.c,sub/b.c"};
        const char *single[] = {"guide", "a.c"};
        const char *one[] = {"guide", "--input={\"paths\":[\"a.c\"]}"};
        ASSERT(guide_cli_data(structured, 2, expected, sizeof(expected), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(expected, "Preserve the second path.") != NULL);
        ASSERT(guide_cli_data(multiple, 3, actual, sizeof(actual), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strcmp(actual, expected) == 0);
        ASSERT(guide_cli_data(csv, 2, actual, sizeof(actual), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strcmp(actual, expected) == 0);
        ASSERT(guide_cli_data(one, 2, expected, sizeof(expected), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(guide_cli_data(single, 2, actual, sizeof(actual), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strcmp(actual, expected) == 0);
        const char *unsafe[] = {"guide", "a.c", "../outside.c"};
        const char *conflict[] = {"guide", "--paths=a.c", "a.c", "b.c"};
        const char *input_conflict[] = {"guide", "--input={\"paths\":[\"a.c\"]}", "a.c", "b.c"};
        const char *other[] = {"owner", "a.c", "b.c"};
        const char *const *bad[] = {unsafe, conflict, input_conflict, other};
        const int counts[] = {3, 4, 4, 3};
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ASSERT(guide_cli_data(bad[i], counts[i], actual, sizeof(actual), &rc));
            ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        }
        const char *many[] = {"guide", "a", "b", "c", "d", "e", "f", "g", "h",
                              "i", "j", "k", "l", "m", "n", "o", "p", "q"};
        ASSERT(guide_cli_data(many, 18, actual, sizeof(actual), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
    } TEST_END
    if (saved) {
        TEST_DISCARD(setenv("ZCL_DEV_SOURCE_ROOT", saved, 1));
        free(saved);
    } else {
        TEST_DISCARD(unsetenv("ZCL_DEV_SOURCE_ROOT"));
    }
    TEST_DISCARD(unlink(path));
    TEST_DISCARD(unlink(rules));
    TEST_DISCARD(rmdir(sub));
    TEST_DISCARD(rmdir(dir));
    return failures;
}

struct uniform_dir {
    char dir[PATH_MAX], file[PATH_MAX], link[PATH_MAX], opt[PATH_MAX + 16];
    /* Maximum JSON document, newline, overflow sentinel and NUL. */
    char wire[65536 + 3];
    int rc;
};

/* Let the shell tokenize the trusted built-in example, then execute its
 * argv through the linked CLI, never through a possibly stale binary. */
static bool packet_advertised_cli(char *wire, size_t cap, int *rc)
{
    const struct zcl_command_spec *spec = find_spec(zcl_command_catalog(), "code.packet");
    char command[4096], words[4096];
    const char *argv[24];
    if (!spec || snprintf(command, sizeof(command), "set -- %s; printf '%%s\\n' \"$@\"",
                          spec->example) >= (int)sizeof(command)) return false;
    const char *shell[] = {"sh", "-c", command, NULL};
    if (zcl_spawn_capture(shell, words, sizeof(words), 5000) != 0) return false;
    int n = 0;
    char *save = NULL;
    for (char *p = strtok_r(words, "\n", &save); p && n < 24; p = strtok_r(NULL, "\n", &save))
        argv[n++] = p;
    return n >= 3 && !strcmp(argv[0], "z23") && !strcmp(argv[1], "code") &&
           uniform_cli("code", argv + 2, n - 2, wire, cap, rc);
}

struct packet_help_fixture {
    char root[PATH_MAX];
    char *saved_root;
    bool rebound;
};

static bool packet_help_open(struct packet_help_fixture *f)
{
    const char *old = getenv("ZCL_DEV_SOURCE_ROOT");
    f->saved_root = old ? strdup(old) : NULL;
    if (old && !f->saved_root) return false;
    test_make_tmpdir(f->root, sizeof(f->root), "native_api", "packet_help");
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/tools", f->root);
    if (mkdir(path, 0700) != 0) return false;
    snprintf(path, sizeof(path), "%s/tools/command", f->root);
    if (mkdir(path, 0700) != 0) return false;
    snprintf(path, sizeof(path), "%s/tools/command/native_dev_land.c", f->root);
    if (!uniform_write(path, "int dl_hold(void)\n{\n    return 1;\n}\n")) return false;
    struct codeindex *ci = codeindex_open(f->root);
    if (!ci) return false;
    codeindex_close(ci);
    f->rebound = setenv("ZCL_DEV_SOURCE_ROOT", f->root, 1) == 0;
    return f->rebound;
}

static void packet_help_close(struct packet_help_fixture *f)
{
    if (f->rebound) {
        if (f->saved_root) TEST_DISCARD(setenv("ZCL_DEV_SOURCE_ROOT", f->saved_root, 1));
        else TEST_DISCARD(unsetenv("ZCL_DEV_SOURCE_ROOT"));
    }
    free(f->saved_root);
    if (f->root[0]) test_rm_rf_recursive(f->root);
}

static int test_packet_advertised_example(void)
{
    int failures = 0, rc = 0;
    char wire[32768];
    struct packet_help_fixture fixture = {0};
    TEST_CASE("packet advertised example executes through linked CLI on an isolated index") {
        ASSERT(packet_help_open(&fixture));
        ASSERT(packet_advertised_cli(wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(wire, "fn:external:dl_hold") != NULL);
        const struct zcl_command_spec *spec = find_spec(zcl_command_catalog(), "code.packet");
        ASSERT(strstr(spec->semantics, "20 to 120") != NULL);
    } TEST_END
    packet_help_close(&fixture);
    return failures;
}

static int test_packet_input_recovery(void)
{
    int failures = 0, rc = 0;
    char wire[32768];
    struct packet_help_fixture fixture = {0};
    TEST_CASE("packet array and input-spelling errors guide recovery without coercing input") {
        ASSERT(packet_help_open(&fixture));
        const char *csv[] = {"packet", "Inspect", "--files=tools/command/native_dev_land.c"};
        const char *string_array[] = {"packet", "Inspect", "--files=[\"tools/command/native_dev_land.c\"]"};
        const char *const *bad[] = {csv, string_array};
        for (size_t i = 0; i < 2; i++) {
            ASSERT(uniform_cli("code", bad[i], 3, wire, sizeof(wire), &rc));
            ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(wire, "JSON array of strings") != NULL);
            ASSERT(strstr(wire, "--input=JSON") != NULL);
        }
        const char *separate[] = {"packet", "--input", "{\"goal\":\"Inspect\",\"symbols\":[\"dl_hold\"]}"};
        ASSERT(uniform_cli("code", separate, 3, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(wire, "fn:external:dl_hold") != NULL);
        const char *missing[] = {"packet", "--input"};
        ASSERT(uniform_cli("code", missing, 2, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(strstr(wire, "--input=JSON") != NULL);
        const char *large[] = {"packet", "--input={\"goal\":\"Inspect\",\"symbols\":[\"dl_hold\"],\"max_lines\":420}"};
        ASSERT(uniform_cli("code", large, 2, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(strstr(wire, "20 to 120") != NULL);
        ASSERT(packet_advertised_cli(wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
    } TEST_END
    packet_help_close(&fixture);
    return failures;
}

static void uniform_open(struct uniform_dir *u)
{
    test_make_tmpdir(u->dir, sizeof(u->dir), "native_api", "uniform_input");
    snprintf(u->file, sizeof(u->file), "%s/in.json", u->dir);
    snprintf(u->link, sizeof(u->link), "%s/link.json", u->dir);
    snprintf(u->opt, sizeof(u->opt), "--input-file=%s", u->file);
}

static int test_uniform_help(void)
{
    int failures = 0;
    struct uniform_dir *u = calloc(1, sizeof(*u));
    TEST_CASE("every leaf prints its description and input schema on --help and -h") {
        const char *help[] = {"vitals", "table", "--help"};
        ASSERT(u);
        ASSERT(uniform_cli("fleet", help, 3, u->wire, sizeof(u->wire), &u->rc));
        ASSERT_EQ(u->rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(u->wire, "fleet.vitals.table") != NULL);
        ASSERT(strstr(u->wire, "zcl.command_schema.v1") != NULL);
        ASSERT(strstr(u->wire, "unknown input key") == NULL);
        help[2] = "-h";
        ASSERT(uniform_cli("fleet", help, 3, u->wire, sizeof(u->wire), &u->rc));
        ASSERT_EQ(u->rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(u->wire, "zcl.command_schema.v1") != NULL);
    } TEST_END
    free(u);
    return failures;
}

#if defined(__linux__)
static bool host_build_plan_capture(const char *const *args, char *wire,
                                    size_t cap, char *err, size_t errcap, int *rc)
{
    FILE *output = tmpfile();
    int saved = dup(fileno(stderr));
    bool ok = false;
    if (!output || saved < 0 || fflush(stderr) != 0 ||
        dup2(fileno(output), fileno(stderr)) < 0)
        goto cleanup;
    ok = uniform_cli("ops", args, 6, wire, cap, rc) &&
         fflush(stderr) == 0 && fseek(output, 0, SEEK_SET) == 0;
    if (ok) {
        size_t n = fread(err, 1, errcap - 1, output);
        err[n] = '\0';
        ok = !ferror(output) && n < errcap - 1;
    }
cleanup:
    ok &= security_restore_fd(saved, stderr);
    if (output) fclose(output);
    return ok;
}

static int test_host_build_child_help(void)
{
    int failures = 0, rc = 0, control_rc = 0;
    char wire[32768], control[32768], err[1024], control_err[1024];
    TEST_CASE("host build plan passes child help through the delimiter") {
        const char *args[] = {"host", "build", "--plan", "--", "/bin/echo", "ordinary"};
        ASSERT(host_build_plan_capture(args, control, sizeof(control), control_err,
                                       sizeof(control_err), &control_rc));
        ASSERT((control_rc == 0 && strstr(control, "cpu_quota=") != NULL) ||
               (control_rc == 75 && control[0] == '\0' &&
                (strcmp(control_err, "devbuild requires at least eight online CPUs\n") == 0 ||
                 strcmp(control_err, "devbuild: no build CPU set could be planned\n") == 0)));
        args[5] = "--help";
        ASSERT(host_build_plan_capture(args, wire, sizeof(wire), err, sizeof(err), &rc));
        ASSERT_EQ(rc, control_rc);
        ASSERT(strcmp(wire, control) == 0 && strcmp(err, control_err) == 0);
        args[5] = "-h";
        ASSERT(host_build_plan_capture(args, wire, sizeof(wire), err, sizeof(err), &rc));
        ASSERT_EQ(rc, control_rc);
        ASSERT(strcmp(wire, control) == 0 && strcmp(err, control_err) == 0);
        const char *help[] = {"host", "build", "--help"};
        ASSERT(uniform_cli("ops", help, 3, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(wire, "zcl.command_schema.v1") != NULL);
    } TEST_END
    return failures;
}
#endif

/* Leaves whose raw argv readers once bypassed the generic --help handling or
 * printed text instead of the result envelope. Each must answer --help with
 * its JSON spec, and a run against an empty scratch datadir with no node must
 * still yield one zcl.result.v1 document. */
static const char *const contract_leaves[] = {
    "ops.debug.explain", "ops.debug.producer", "ops.debug.profile",
    "ops.debug.rom", "fleet.objectives", "fleet.goals", "fleet.triggers.list",
    "dev.train.status", "dev.train.build", "dev.train.check",
    "dev.train.drop", "dev.train.keep", "ops.mesh.device.host.client",
    "ops.mesh.device.host.package.run", "ops.mesh.device.host.receiver",
    "ops.mesh.device.host.shell", "ops.mesh.terminal",
};

bool native_contract_single_result(const char *wire)
{
    size_t n = strlen(wire);
    if (n < 2 || wire[0] != '{' || wire[n - 1] != '\n' ||
        memchr(wire, '\n', n - 1) != NULL)
        return false;
    struct json_value doc;
    bool ok = json_read(&doc, wire, n - 1) && doc.type == JSON_OBJ &&
              strcmp(json_get_str_or(&doc, "schema", ""),
                     "zcl.result.v1") == 0;
    json_free(&doc);
    return ok;
}

static int test_leaf_json_contract(void)
{
    int failures = 0;
    struct uniform_dir *u = calloc(1, sizeof(*u));
    TEST_CASE("every contract leaf answers --help and a no-node run in JSON") {
        ASSERT(u);
        char datadir[PATH_MAX];
        test_make_tmpdir(datadir, sizeof(datadir), "native_api", "leaf_contract");
        for (size_t i = 0; i < sizeof(contract_leaves) / sizeof(contract_leaves[0]); i++) {
            const char *path = contract_leaves[i];
            const char *help[] = {"--help"};
            ASSERT(uniform_cli_in(path, datadir, help, 1, u->wire,
                                  sizeof(u->wire), &u->rc));
            ASSERT_EQ(u->rc, ZCL_COMMAND_EXIT_OK);
            ASSERT(u->wire[0] == '{');
            ASSERT(strstr(u->wire, path) != NULL);
            ASSERT(strstr(u->wire, "zcl.command_schema.v1") != NULL);
            bool captured = uniform_cli_in(path, datadir, NULL, 0, u->wire,
                                           sizeof(u->wire), &u->rc);
            if (!captured)
                printf("  no-node run of %s exceeded capture or failed I/O\n", path);
            ASSERT(captured);
            if (!native_contract_single_result(u->wire))
                printf("  no-node run of %s is not one zcl.result.v1 document\n", path);
            ASSERT(native_contract_single_result(u->wire));
        }
    } TEST_END
    free(u);
    return failures;
}

static int test_projection_cursor_decimal_bounds(void)
{
    int failures = 0;
    TEST_CASE("projection cursors reject signs, suffixes and overflow") {
        const char *cursors[] = {"10abc", "-1", "+10", " 10", "10 ",
            "99999999999999999999999999999999999999", "1"};
        struct json_value body, row;
        json_init(&body); json_set_array(&body);
        json_init(&row); json_set_int(&row, 7);
        ASSERT(json_push_back(&body, &row));
        for (size_t i = 0; i < sizeof(cursors) / sizeof(cursors[0]); i++) {
            struct zcl_command_request request = {.cursor = cursors[i]};
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "test");
            errno = ERANGE;
            zcl_native_bridge_project(&request, &body, &reply);
            const struct json_value *items = json_get(&reply.data, "items");
            bool ok = items && items->num_children == (i == 6 ? 0u : 1u);
            zcl_command_reply_free(&reply);
            ASSERT(ok);
        }
        json_free(&row); json_free(&body);
        PASS();
    } TEST_END;
    return failures;
}

static int test_agent_cursor_input_refused(void)
{
    int failures = 0, rc = -1;
    char wire[8192];
    TEST_CASE("worker and receiver reject a cursor in public JSON input") {
        const char *worker[] = {"agent", "worker", "--input={\"action\":\"status\",\"cursor\":0}"};
        const char *receiver[] = {"agent", "receive", "--input={\"action\":\"status\",\"receiver\":\"box\",\"cursor\":0}"};
        ASSERT(uniform_cli("dev", worker, 3, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(strstr(wire, "unknown input key 'cursor'") != NULL);
        ASSERT(uniform_cli("dev", receiver, 3, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(strstr(wire, "unknown input key 'cursor'") != NULL);
    } TEST_END
    return failures;
}

static int test_uniform_input_file(void)
{
    int failures = 0;
    struct uniform_dir *u = calloc(1, sizeof(*u));
    TEST_CASE("--input-file is read exactly like --input on any leaf") {
        ASSERT(u);
        uniform_open(u);
        const char *bad[] = {"vitals", "table", u->opt};
        const char *disc[] = {"schema", u->opt};
        ASSERT(uniform_write(u->file, "{\"bogus\":1}\n"));
        ASSERT(uniform_cli("fleet", bad, 3, u->wire, sizeof(u->wire), &u->rc));
        ASSERT_EQ(u->rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(strstr(u->wire, "unknown input key 'bogus'") != NULL);
        ASSERT(strstr(u->wire, "--help") != NULL);
        ASSERT(uniform_write(u->file, "{\"path\":\"discover.search\"}\n"));
        ASSERT(uniform_cli("discover", disc, 2, u->wire, sizeof(u->wire),
                           &u->rc));
        ASSERT_EQ(u->rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(u->wire, "discover.search") != NULL);
        test_cleanup_tmpdir(u->dir);
    } TEST_END
    free(u);
    return failures;
}

static int test_uniform_input_file_refusals(void)
{
    int failures = 0;
    struct uniform_dir *u = calloc(1, sizeof(*u));
    TEST_CASE("--input-file refuses symlinks, relative paths and --input together") {
        ASSERT(u);
        uniform_open(u);
        ASSERT(uniform_write(u->file, "{}\n"));
        ASSERT_EQ(symlink(u->file, u->link), 0);
        char link_opt[PATH_MAX + 16];
        snprintf(link_opt, sizeof(link_opt), "--input-file=%s", u->link);
        const char *via_link[] = {"vitals", "table", link_opt};
        const char *relative[] = {"vitals", "table", "--input-file=in.json"};
        const char *both[] = {"vitals", "table", "--input={}", u->opt};
        ASSERT(uniform_cli("fleet", via_link, 3, u->wire, sizeof(u->wire),
                           &u->rc));
        ASSERT_EQ(u->rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(strstr(u->wire, "BAD_INPUT") != NULL);
        ASSERT(uniform_cli("fleet", relative, 3, u->wire, sizeof(u->wire),
                           &u->rc));
        ASSERT(strstr(u->wire, "BAD_INPUT") != NULL);
        ASSERT(uniform_cli("fleet", both, 4, u->wire, sizeof(u->wire), &u->rc));
        ASSERT(strstr(u->wire, "BAD_FLAG") != NULL);
        test_cleanup_tmpdir(u->dir);
    } TEST_END
    free(u);
    return failures;
}

static char g_format_params[1024];
static char *format_capture_rpc(const char *method, const char *params)
{
    (void)method;
    snprintf(g_format_params, sizeof(g_format_params), "%s", params ? params : "");
    return strdup("{\"ok\":false,\"code\":\"STUB\",\"message\":\"stub\"}");
}

static int test_format_flag_binds_leaf_input(void)
{
    int failures = 0;
    TEST_CASE("--format=entry binds fleet.wiki.write input; json stays output; other leaves refuse it") {
        char wire[16384];
        int rc = 0;
        const char *entry[] = {"wiki", "write", "s", "t", "body", "--format=entry"};
        const char *json[] = {"wiki", "write", "s", "t", "body", "--format=json"};
        const char *other[] = {"board", "list", "--format=entry"};
        node_rpc_client_set_test_hook(format_capture_rpc);
        g_format_params[0] = '\0';
        ASSERT(uniform_cli("fleet", entry, 6, wire, sizeof(wire), &rc));
        ASSERT(strstr(wire, "BAD_FLAG") == NULL);
        ASSERT(strstr(g_format_params, "\"format\":\"entry\"") != NULL);
        g_format_params[0] = '\0';
        ASSERT(uniform_cli("fleet", json, 6, wire, sizeof(wire), &rc));
        ASSERT(strstr(wire, "BAD_FLAG") == NULL);
        ASSERT(strstr(g_format_params, "\"format\"") == NULL);
        g_format_params[0] = '\0';
        ASSERT(uniform_cli("fleet", other, 3, wire, sizeof(wire), &rc));
        ASSERT(strstr(wire, "BAD_FLAG") != NULL);
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_EQ(g_format_params[0], '\0');
        node_rpc_client_set_test_hook(NULL);
    } TEST_END
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* '-' and '_' are one character in a CLI flag name: --before-created-at names
 * the declared key before_created_at, the exact spelling is unchanged, and
 * both spellings in one call are the same key given twice. */
static int test_flag_key_folds_dash_and_underscore(void)
{
    int failures = 0;
    TEST_CASE("fleet board list: --before-created-at binds before_created_at; the pair is a duplicate") {
        char wire[16384];
        int rc = 0;
        const char *dashed[] = {"board", "list", "--before-created-at=5",
                                "--before-id=abababababababababababababababababababababababababababababababab"};
        const char *exact[] = {"board", "list", "--before_created_at=5",
                               "--before_id=abababababababababababababababababababababababababababababababab"};
        const char *twice[] = {"board", "list", "--before-created-at=5",
                               "--before_created_at=6", "--before-id=abababababababababababababababababababababababababababababababab"};
        node_rpc_client_set_test_hook(format_capture_rpc);
        g_format_params[0] = '\0';
        ASSERT(uniform_cli("fleet", dashed, 4, wire, sizeof(wire), &rc));
        ASSERT(strstr(wire, "BAD_FLAG") == NULL);
        ASSERT(strstr(g_format_params, "\"before_created_at\"") != NULL);
        ASSERT(strstr(g_format_params, "\"before_id\"") != NULL);
        ASSERT(strstr(g_format_params, "before-") == NULL);
        char folded_params[sizeof(g_format_params)];
        snprintf(folded_params, sizeof(folded_params), "%s", g_format_params);
        const char *spaced[] = {"board", "list", "--before-created-at", "5",
                                "--before-id=abababababababababababababababababababababababababababababababab"};
        g_format_params[0] = 0;
        ASSERT(uniform_cli("fleet", spaced, 5, wire, sizeof(wire), &rc));
        ASSERT_STR_EQ(g_format_params, folded_params);
        g_format_params[0] = '\0';
        ASSERT(uniform_cli("fleet", exact, 4, wire, sizeof(wire), &rc));
        ASSERT(strstr(wire, "BAD_FLAG") == NULL);
        ASSERT_STR_EQ(g_format_params, folded_params);
        g_format_params[0] = '\0';
        ASSERT(uniform_cli("fleet", twice, 5, wire, sizeof(wire), &rc));
        ASSERT(rc != 0);
        ASSERT_EQ(g_format_params[0], '\0');
        node_rpc_client_set_test_hook(NULL);
    } TEST_END
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_double_dash_target_flags_bind_client(void)
{
    int failures = 0;
    TEST_CASE("--datadir= and --rpcport= bind the client on a leaf without those inputs, like the single-dash spelling") {
        char wire[16384], dir_double[PATH_MAX], dir_single[PATH_MAX];
        char flag_double[PATH_MAX + 16], flag_single[PATH_MAX + 16];
        int rc = 0;
        test_make_tmpdir(dir_double, sizeof(dir_double), "native_api", "dd_double");
        test_make_tmpdir(dir_single, sizeof(dir_single), "native_api", "dd_single");
        snprintf(flag_double, sizeof(flag_double), "--datadir=%s", dir_double);
        snprintf(flag_single, sizeof(flag_single), "-datadir=%s", dir_single);
        const char *dbl[] = {"board", "list", flag_double, "--rpcport=39071"};
        const char *sgl[] = {"board", "list", flag_single, "-rpcport=39072"};
        node_rpc_client_set_test_hook(format_capture_rpc);
        g_format_params[0] = '\0';
        ASSERT(uniform_cli("fleet", dbl, 4, wire, sizeof(wire), &rc));
        ASSERT(strstr(wire, "BAD_FLAG") == NULL);
        ASSERT_STR_EQ(zcl_native_command_datadir(), dir_double);
        ASSERT_EQ(zcl_native_command_rpc_port(), 39071);
        ASSERT(zcl_native_command_datadir_is_explicit());
        ASSERT(strstr(g_format_params, "datadir") == NULL);
        ASSERT(uniform_cli("fleet", sgl, 4, wire, sizeof(wire), &rc));
        ASSERT(strstr(wire, "BAD_FLAG") == NULL);
        ASSERT_STR_EQ(zcl_native_command_datadir(), dir_single);
        ASSERT_EQ(zcl_native_command_rpc_port(), 39072);
        node_rpc_client_set_test_hook(NULL);
    } TEST_END
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_library_profile_and_node_arguments(void)
{
    int failures = 0;
    char previous[512]; (void)snprintf(previous, sizeof(previous), "%s", zcl_native_command_datadir());
    int previous_port = zcl_native_command_rpc_port();
    TEST_CASE("app.library keeps explicit app input separate from the client target") {
        char wire[8192]; int rc = 0;
        const char *separate[] = {"library", "--input={\"datadir\":\"relative/profile\"}"};
        ASSERT(uniform_cli_in("app", "/fixture/node", separate, 2, wire, sizeof(wire), &rc));
        ASSERT(rc != 0 && strstr(wire, "BAD_INPUT"));
        ASSERT_STR_EQ(zcl_native_command_datadir(), "/fixture/node");
        const char *dual[] = {"library", "--datadir=relative/profile"};
        ASSERT(uniform_cli_in("app", "/fixture/node", dual, 2, wire, sizeof(wire), &rc));
        ASSERT(rc != 0 && strstr(wire, "BAD_INPUT"));
        ASSERT_STR_EQ(zcl_native_command_datadir(), "relative/profile");
    } TEST_END
    zcl_native_bridge_bind_rpc(previous, previous_port);
    return failures;
}
static char *flag_capture_rpc(const char *method, const char *params)
{
    (void)method;
    snprintf(g_format_params, sizeof(g_format_params), "%s", params ? params : "");
    return strdup("{\"ok\":true,\"posts\":[],\"has_more\":false}");
}

static int test_space_separated_value_flags(void)
{
    int failures = 0;
    TEST_CASE("spaced and joined inputs bind identically; missing values are refused") {
        char wire[16384];
        int rc = 0;
        const char *spaced[] = {"board", "list", "--kind", "task"};
        const char *joined[] = {"board", "list", "--kind=task"};
        node_rpc_client_set_test_hook(flag_capture_rpc);
        g_format_params[0] = '\0';
        ASSERT(uniform_cli("fleet", spaced, 4, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, 0);
        ASSERT(strstr(wire, "BAD_FLAG") == NULL);
        ASSERT(strstr(g_format_params, "\"kind\":\"task\"") != NULL);
        char spaced_params[sizeof(g_format_params)];
        snprintf(spaced_params, sizeof(spaced_params), "%s", g_format_params);
        g_format_params[0] = 0;
        ASSERT(uniform_cli("fleet", joined, 3, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, 0);
        ASSERT(strstr(wire, "BAD_FLAG") == NULL);
        ASSERT(strstr(g_format_params, "\"kind\":\"task\"") != NULL);
        ASSERT_STR_EQ(g_format_params, spaced_params);
        const char *missing[] = {"board", "list", "--kind", "--open"};
        for (int argc = 3; argc <= 4; argc++) {
            g_format_params[0] = 0;
            ASSERT(uniform_cli("fleet", missing, argc, wire, sizeof(wire), &rc));
            ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(wire, "BAD_FLAG") && strstr(wire, "--kind requires a value"));
            ASSERT_EQ(g_format_params[0], 0);
        }
        const char *boolean[] = {"board", "list", "--open"};
        ASSERT(uniform_cli("fleet", boolean, 3, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, 0);
        ASSERT(strstr(g_format_params, "\"open\":true") != NULL);
        node_rpc_client_set_test_hook(NULL);
    } TEST_END
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_enrol_flag_order(void)
{
    int failures = 0;
    TEST_CASE("enrollment binds boolean flags and diagnoses unknown keys") {
        char wire[16384];
        int rc = 0;
        const char *join[] = {"join", "--qr", "badtoken",
                              "--onion=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"};
        ASSERT(uniform_cli("fleet", join, 4, wire, sizeof(wire), &rc));
        ASSERT(strstr(wire, "FLEET_INVITE_INVALID") != NULL);
        const char *invite[] = {"invite", "--bogus", "laptop"};
        ASSERT(uniform_cli("fleet", invite, 3, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(strstr(wire, "INVALID_INPUT") && strstr(wire, "bogus"));
        ASSERT(strstr(wire, "ttl_hours") && !strstr(wire, "TOO_MANY_ARGS"));
        const char *negative[] = {"invite", "--ttl-hours", "-1"};
        ASSERT(uniform_cli("fleet", negative, 3, wire, sizeof(wire), &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(strstr(wire, "INVALID_INPUT") && strstr(wire, "ttl_hours"));
    } TEST_END
    return failures;
}

/* A refusal by the phone spend rule reaches the caller as a released key (the
 * app shows "nothing was sent"), and its amount is not written to the log.
 * Any other released reason is logged as before. */
static const char *g_spend_rule_reply;

static char *spend_rule_stub_rpc(const char *method, const char *params_json)
{
    if (method && strcmp(method, "z_sendmany") == 0 && g_spend_rule_reply)
        return strdup(g_spend_rule_reply);
    return wallet_stub_rpc(method, params_json);
}

static bool spend_rule_commit_input(const struct zcl_command_spec *spec,
                                    struct json_value *commit)
{
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "wallet_scope", "dev");
    (void)json_push_kv_str(&in, "from", "zs1StubSource");
    (void)json_push_kv_str(&in, "to", "zs1StubRecipient");
    (void)json_push_kv_str(&in, "amount", "0.1");
    (void)json_push_kv_str(&in, "idempotency_key", "spend-rule-1");
    struct zcl_command_request req = {
        .spec = spec, .input = &in, .view = "normal",
    };
    struct zcl_command_reply plan;
    zcl_command_reply_init(&plan, spec->output_schema);
    zcl_native_handle_wallet_shielded_send(&req, &plan);
    const char *text = plan.exit_code == ZCL_COMMAND_EXIT_OK
        ? json_get_str(json_get(&plan.data, "commit_input")) : NULL;
    bool ok = text && json_read(commit, text, strlen(text));
    zcl_command_reply_free(&plan);
    json_free(&in);
    return ok;
}

static bool spend_rule_send(const struct zcl_command_spec *spec,
                            struct zcl_command_reply *reply, char *logtext,
                            size_t cap)
{
    zcl_command_reply_init(reply, spec->output_schema);
    struct json_value commit;
    json_init(&commit);
    if (!spend_rule_commit_input(spec, &commit)) {
        json_free(&commit);
        return false;
    }
    struct zcl_command_request req = {
        .spec = spec, .input = &commit, .view = "normal",
    };
    FILE *cap_file = tmpfile();
    int saved = dup(fileno(stderr));
    bool ok = cap_file && saved >= 0 && fflush(stderr) == 0 &&
              dup2(fileno(cap_file), fileno(stderr)) >= 0;
    if (ok) {
        zcl_native_handle_wallet_shielded_send(&req, reply);
        ok = fflush(stderr) == 0 && fseek(cap_file, 0, SEEK_SET) == 0;
        size_t n = ok ? fread(logtext, 1, cap - 1, cap_file) : 0;
        logtext[n] = '\0';
    }
    ok &= security_restore_fd(saved, stderr);
    if (cap_file)
        fclose(cap_file);
    json_free(&commit);
    return ok;
}

static int test_wallet_spend_rule_refusal_code(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("core.wallet.shielded.send: a spend-rule refusal reaches the caller "
         "with its reason and its amount is not logged") {
        const struct zcl_command_spec *spec =
            find_spec(reg, "core.wallet.shielded.send");
        ASSERT(spec != NULL);
        node_rpc_client_set_test_hook(spend_rule_stub_rpc);
        struct zcl_command_reply reply;
        char logtext[8192];

        g_spend_rule_reply =
            "{\"state\":\"released\",\"message\":\"Error: spend refused \xe2\x80\x94 "
            "insufficient_post_checkpoint_funds (short by 7654321 zat; funds "
            "received at or before the floor are not usable yet)\"}";
        ASSERT(spend_rule_send(spec, &reply, logtext, sizeof(logtext)));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(reply.error.code, "SEND_REFUSED_KEY_RELEASED");
        ASSERT(!reply.error.mutated);
        ASSERT(strstr(reply.error.message, "nothing was sent") != NULL);
        ASSERT(strstr(reply.error.message, "7654321") != NULL);
        ASSERT(strstr(logtext, "refused by the spend rule") != NULL);
        ASSERT(strstr(logtext, "7654321") == NULL);
        ASSERT(strstr(logtext, "short by") == NULL);
        zcl_command_reply_free(&reply);

        g_spend_rule_reply =
            "{\"state\":\"released\",\"message\":\"Error: spend refused \xe2\x80\x94 "
            "spend-after-checkpoint check failed: behind_tip\"}";
        ASSERT(spend_rule_send(spec, &reply, logtext, sizeof(logtext)));
        ASSERT_STR_EQ(reply.error.code, "SEND_REFUSED_KEY_RELEASED");
        ASSERT(strstr(reply.error.message, "behind_tip") != NULL);
        zcl_command_reply_free(&reply);

        /* The key could not be released: the node answers a plain RPC error
         * that carries the refusal text. The caller keeps it; the log does
         * not. */
        g_spend_rule_reply =
            "{\"error\":{\"code\":-4,\"message\":\"Error: spend refused \xe2\x80\x94 "
            "insufficient_post_checkpoint_funds (short by 7654321 zat; funds "
            "received at or before the floor are not usable yet)\"}}";
        ASSERT(spend_rule_send(spec, &reply, logtext, sizeof(logtext)));
        ASSERT_STR_EQ(reply.error.code, "WALLET_RPC_ERROR");
        ASSERT(strstr(reply.error.message, "7654321") != NULL);
        ASSERT(strstr(logtext, "refused by the spend rule") != NULL);
        ASSERT(strstr(logtext, "7654321") == NULL);
        ASSERT(strstr(logtext, "short by") == NULL);
        zcl_command_reply_free(&reply);

        g_spend_rule_reply =
            "{\"state\":\"released\",\"message\":\"Insufficient shielded "
            "funds\"}";
        ASSERT(spend_rule_send(spec, &reply, logtext, sizeof(logtext)));
        ASSERT_STR_EQ(reply.error.code, "SEND_REFUSED_KEY_RELEASED");
        ASSERT(strstr(logtext, "Insufficient shielded funds") != NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    g_spend_rule_reply = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_wallet_security_refusal_flags(void)
{
    int failures = 0;
    struct zcl_command_reply reply;
    TEST("wallet security refuses without overwriting mutation flags") {
        g_security_rpc_success = false;
        g_security_rpc_calls = 0;
        node_rpc_client_set_test_hook(security_refusal_rpc);
        zcl_command_reply_init(&reply, "zcl.wallet_security.v1");
        zcl_native_handle_wallet_security_lock(NULL, &reply);
        bool refused = reply.exit_code == ZCL_COMMAND_EXIT_FAILED &&
            !reply.error.mutated && reply.data.num_children == 0 &&
            strcmp(reply.error.code, "WALLET_RPC_ERROR") == 0;
        zcl_command_reply_free(&reply);
        ASSERT(refused && g_security_rpc_calls == 1);
        g_security_rpc_calls = 0;
        ASSERT(security_stdin_refusal("unlock"));
        g_security_rpc_calls = 0;
        ASSERT(security_stdin_refusal("encrypt"));
        g_security_rpc_success = true;
        zcl_command_reply_init(&reply, "zcl.wallet_security.v1");
        zcl_native_handle_wallet_security_lock(NULL, &reply);
        bool accepted = reply.exit_code == ZCL_COMMAND_EXIT_OK &&
            reply.error.mutated && json_get_bool(json_get(&reply.data, "locked"));
        zcl_command_reply_free(&reply);
        ASSERT(accepted);
        zcl_command_reply_init(&reply, "zcl.wallet_security.v1");
        zcl_native_handle_wallet_security_status(NULL, &reply);
        bool read_only = reply.exit_code == ZCL_COMMAND_EXIT_OK && !reply.error.mutated;
        zcl_command_reply_free(&reply);
        ASSERT(read_only);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    g_security_rpc_success = false;
    return failures;
}
static bool wallet_send_amount_result(const struct zcl_command_reply *reply,
                                     bool valid)
{
    if (!valid)
        return reply->exit_code == ZCL_COMMAND_EXIT_INVALID &&
            strcmp(reply->error.code, "INVALID_AMOUNT") == 0 &&
            json_get(&reply->data, "stage") == NULL &&
            json_get(&reply->data, "commit_input") == NULL;
    const char *stage = json_get_str(json_get(&reply->data, "stage"));
    const char *commit = json_get_str(json_get(&reply->data, "commit_input"));
    return reply->exit_code == ZCL_COMMAND_EXIT_OK &&
        stage && strcmp(stage, "plan") == 0 && commit && commit[0];
}

static int test_wallet_send_amount_admission(void)
{
    int failures = 0;
    const struct zcl_command_spec *spec =
        find_spec(zcl_command_catalog(), "core.wallet.transaction.send");
    TEST("wallet send preview refuses non-finite amounts before planning") {
        ASSERT(spec != NULL);
        const char *texts[] = {"1e999", "inf", "nan", "1junk", "-1",
                               "", "1.25", "0", "1e-999"};
        const double reals[] = {(double)INFINITY, (double)NAN,
                                 -(double)INFINITY, -1.0, 1.25, 0.0};
        const int sends_before = g_wallet_send_calls;
        node_rpc_client_set_test_hook(wallet_stub_rpc);
        bool rows_ok = true;
        for (size_t i = 0; i < 15; ++i) {
            struct json_value input;
            json_init(&input);
            json_set_object(&input);
            (void)json_push_kv_str(&input, "address",
                                  "t1Dest0000000000000000000000000000");
            (void)json_push_kv_bool(&input, "confirm", false);
            if (i < 9)
                (void)json_push_kv_str(&input, "amount", texts[i]);
            else
                (void)json_push_kv_real(&input, "amount", reals[i - 9]);
            struct zcl_command_request req = {
                .spec = spec, .input = &input, .view = "normal",
            };
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, spec->output_schema);
            zcl_native_handle_wallet_transaction_send(&req, &reply);
            bool valid = (i >= 6 && i < 9) || i >= 13;
            bool row_ok = wallet_send_amount_result(&reply, valid);
            rows_ok &= row_ok && !reply.error.mutated &&
                g_wallet_send_calls == sends_before;
            zcl_command_reply_free(&reply);
            json_free(&input);
        }
        node_rpc_client_set_test_hook(NULL);
        ASSERT(rows_ok);
        PASS();
    } _test_next:;
    return failures;
}

static int test_wallet_mutating_native_e2e(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();

    TEST("core.wallet mutating leaves execute plan/commit over a stubbed RPC") {
        g_wallet_send_calls = 0;
        g_wallet_z_sendmany_calls = 0;
        g_wallet_raw_broadcast_calls = 0;
        g_wallet_multisig_compose_calls = 0;
        g_wallet_raw_reject = false;
        g_wallet_z_sendmany_params[0] = '\0';
        node_rpc_client_set_test_hook(wallet_stub_rpc);

        /* 1. address.new persists and returns a fresh transparent address. */
        const struct zcl_command_spec *new_spec =
            find_spec(reg, "core.wallet.address.new");
        ASSERT(new_spec != NULL);
        ASSERT(new_spec->availability == ZCL_COMMAND_READY);
        ASSERT(new_spec->handler != NULL);
        struct json_value empty;
        json_init(&empty);
        json_set_object(&empty);
        struct zcl_command_request req_new = {
            .spec = new_spec, .input = &empty, .view = "normal",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, new_spec->output_schema);
        zcl_native_handle_wallet_address_new(&req_new, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "address")),
                      "t1StubTransparentAddress00000000000");
        ASSERT(json_get_bool(json_get(&reply.data, "created")));
        ASSERT(reply.error.mutated);
        zcl_command_reply_free(&reply);
        json_free(&empty);

        /* The native CLI can target a regtest node without itself receiving
         * -regtest. Validate the node-returned Sapling encoding instead of
         * rejecting it against the CLI process's default mainnet HRP. */
        const struct zcl_command_spec *znew_spec =
            find_spec(reg, "core.wallet.shielded.address");
        ASSERT(znew_spec != NULL);
        uint8_t diversifier[11] = {0};
        uint8_t pk_d[32] = {0};
        chain_params_select(CHAIN_REGTEST);
        ASSERT(sapling_encode_payment_address(
            diversifier, pk_d,
            chain_params_get()->bech32HRPs[BECH32_SAPLING_PAYMENT_ADDRESS],
            g_wallet_sapling_address, sizeof(g_wallet_sapling_address)));
        chain_params_select(CHAIN_MAIN);
        json_init(&empty);
        json_set_object(&empty);
        struct zcl_command_request req_znew = {
            .spec = znew_spec, .input = &empty, .view = "normal",
        };
        zcl_command_reply_init(&reply, znew_spec->output_schema);
        zcl_native_handle_wallet_shielded_address(&req_znew, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "address")),
                      g_wallet_sapling_address);
        ASSERT(json_get_bool(json_get(&reply.data, "created")));
        ASSERT(reply.error.mutated);
        zcl_command_reply_free(&reply);
        json_free(&empty);

        /* 2. address.public-key exposes only the resident public key. */
        const struct zcl_command_spec *pubkey_spec =
            find_spec(reg, "core.wallet.address.public-key");
        ASSERT(pubkey_spec != NULL);
        ASSERT(pubkey_spec->availability == ZCL_COMMAND_READY);
        ASSERT(pubkey_spec->effect == ZCL_COMMAND_EFFECT_READ);
        ASSERT(pubkey_spec->risk == ZCL_COMMAND_RISK_READ);
        struct json_value pubkey_in;
        json_init(&pubkey_in);
        json_set_object(&pubkey_in);
        (void)json_push_kv_str(&pubkey_in, "address",
                               "t1StubTransparentAddress00000000000");
        struct zcl_native_body_err pubkey_err = {
            .status = ZCL_NATIVE_BODY_OK,
        };
        char *pubkey_body =
            zcl_native_address_public_key_body(&pubkey_in, &pubkey_err);
        ASSERT(pubkey_body != NULL);
        ASSERT_EQ(pubkey_err.status, ZCL_NATIVE_BODY_OK);
        struct json_value pubkey_doc;
        json_init(&pubkey_doc);
        ASSERT(json_read(&pubkey_doc, pubkey_body, strlen(pubkey_body)));
        ASSERT_STR_EQ(json_get_str(json_get(&pubkey_doc, "pubkey")),
                      "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        ASSERT(json_get_bool(json_get(&pubkey_doc, "compressed")));
        ASSERT(json_get_bool(json_get(&pubkey_doc, "owned")));
        ASSERT(json_get(&pubkey_doc, "privkey") == NULL);
        json_free(&pubkey_doc);
        free(pubkey_body);
        json_free(&pubkey_in);

        /* 3. transaction.send WITHOUT confirm returns a plan and DOES NOT
         *    broadcast (g_wallet_send_calls stays 0). */
        const struct zcl_command_spec *send_spec =
            find_spec(reg, "core.wallet.transaction.send");
        ASSERT(send_spec != NULL);
        ASSERT(send_spec->availability == ZCL_COMMAND_READY);
        ASSERT(send_spec->confirmation == ZCL_COMMAND_CONFIRM_PLAN_COMMIT);
        struct json_value plan_in;
        json_init(&plan_in);
        json_set_object(&plan_in);
        (void)json_push_kv_str(&plan_in, "address",
                               "t1Dest0000000000000000000000000000");
        (void)json_push_kv_real(&plan_in, "amount", 1.25);
        struct zcl_command_request req_plan = {
            .spec = send_spec, .input = &plan_in, .view = "normal",
        };
        zcl_command_reply_init(&reply, send_spec->output_schema);
        zcl_native_handle_wallet_transaction_send(&req_plan, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT(!json_get_bool(json_get(&reply.data, "committed")));
        ASSERT(!reply.error.mutated);
        /* No next-action naming this same leaf: push_next_array() rejects it
         * and the whole envelope would fail. */
        ASSERT_EQ(reply.next_count, 0);
        ASSERT_EQ(g_wallet_send_calls, 0);
        /* The committing input travels as data, and must validate against
         * this leaf — re-running it with that input is what commits. */
        const char *commit_input =
            json_get_str(json_get(&reply.data, "commit_input"));
        ASSERT(commit_input && commit_input[0]);
        struct json_value commit_next;
        json_init(&commit_next);
        ASSERT(json_read(&commit_next, commit_input, strlen(commit_input)));
        char why[160] = {0};
        ASSERT(zcl_command_registry_input_validate(send_spec, &commit_next,
                                                   why, sizeof(why)));
        ASSERT(json_get_bool(json_get(&commit_next, "confirm")));
        json_free(&commit_next);
        /* The plan reply must actually serialize. */
        {
            char rendered[8192];
            enum zcl_command_exit rc = ZCL_COMMAND_EXIT_OK;
            struct zcl_command_context sctx = {
                .registry = reg,
                .granted_capabilities = ~(uint64_t)0,
                .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
            };
            size_t n = zcl_command_registry_execute_json(
                reg, send_spec, &sctx, &plan_in, false, send_spec->path,
                "normal", 0, 0, NULL, rendered, sizeof(rendered), &rc);
            ASSERT(n > 0);
            ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
            ASSERT(strstr(rendered, "\"stage\":\"plan\"") != NULL);
        }
        zcl_command_reply_free(&reply);
        json_free(&plan_in);

        /* 4. transaction.send WITH confirm:true broadcasts and returns a txid;
         *    exactly one sendtoaddress call fired. */
        struct json_value commit_in;
        json_init(&commit_in);
        json_set_object(&commit_in);
        (void)json_push_kv_str(&commit_in, "address",
                               "t1Dest0000000000000000000000000000");
        (void)json_push_kv_real(&commit_in, "amount", 1.25);
        (void)json_push_kv_bool(&commit_in, "confirm", true);
        struct zcl_command_request req_commit = {
            .spec = send_spec, .input = &commit_in, .view = "normal",
        };
        zcl_command_reply_init(&reply, send_spec->output_schema);
        zcl_native_handle_wallet_transaction_send(&req_commit, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")),
                      "committed");
        ASSERT(json_get_bool(json_get(&reply.data, "committed")));
        ASSERT(reply.error.mutated);
        ASSERT(json_get_str(json_get(&reply.data, "txid")) != NULL);
        ASSERT_EQ(g_wallet_send_calls, 1);
        zcl_command_reply_free(&reply);
        json_free(&commit_in);

        /* 5. shielded.send plans the exact scope/amount/memo without an RPC,
         *    then synchronously returns the z_sendmany transaction id. */
        const struct zcl_command_spec *shield_spec =
            find_spec(reg, "core.wallet.shielded.send");
        ASSERT(shield_spec != NULL);
        ASSERT(shield_spec->availability == ZCL_COMMAND_READY);
        ASSERT(shield_spec->confirmation == ZCL_COMMAND_CONFIRM_PLAN_COMMIT);
        ASSERT(shield_spec->mode == ZCL_COMMAND_MODE_SYNC);

        struct json_value shield_plan;
        json_init(&shield_plan);
        json_set_object(&shield_plan);
        (void)json_push_kv_str(&shield_plan, "wallet_scope", "dev");
        (void)json_push_kv_str(&shield_plan, "from", "zs1StubSource");
        (void)json_push_kv_str(&shield_plan, "to", "zs1StubRecipient");
        (void)json_push_kv_str(&shield_plan, "amount", "0.1");
        (void)json_push_kv_str(&shield_plan, "memo_hex", "aabb");
        (void)json_push_kv_str(&shield_plan, "idempotency_key", "lab-1");
        struct zcl_command_request shield_req = {
            .spec = shield_spec, .input = &shield_plan, .view = "normal",
        };
        zcl_command_reply_init(&reply, shield_spec->output_schema);
        zcl_native_handle_wallet_shielded_send(&shield_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "wallet_scope")),
                      "dev");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "amount")),
                      "0.10000000");
        ASSERT_EQ(g_wallet_z_sendmany_calls, 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "fee_zat")), 250);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "amount_zat")), 10000000);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "total_zat")), 10000250);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "total")), "0.10000250");
        const char *shield_commit_text =
            json_get_str(json_get(&reply.data, "commit_input"));
        ASSERT(shield_commit_text && shield_commit_text[0]);
        struct json_value shield_commit;
        json_init(&shield_commit);
        ASSERT(json_read(&shield_commit, shield_commit_text,
                         strlen(shield_commit_text)));
        char shield_why[160] = {0};
        ASSERT(zcl_command_registry_input_validate(
            shield_spec, &shield_commit, shield_why, sizeof(shield_why)));
        ASSERT_STR_EQ(json_get_str(json_get(&shield_commit, "wallet_scope")),
                      "dev");
        ASSERT_STR_EQ(json_get_str(json_get(&shield_commit, "amount")),
                      "0.10000000");
        ASSERT_STR_EQ(json_get_str(json_get(&shield_commit, "memo_hex")),
                      "aabb");
        ASSERT(json_get_bool(json_get(&shield_commit, "confirm")));
        zcl_command_reply_free(&reply);
        json_free(&shield_plan);

        shield_req.input = &shield_commit;
        zcl_command_reply_init(&reply, shield_spec->output_schema);
        zcl_native_handle_wallet_shielded_send(&shield_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")),
                      "committed");
        ASSERT(json_get_bool(json_get(&reply.data, "committed")));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "fee_zat")), 250);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "txid")),
                      "cc11bb22cc33dd44ee55ff66aa77bb88"
                      "cc99dd00ee11ff22aa33bb44cc55dd88");
        ASSERT(json_get(&reply.data, "operation_id") == NULL);
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_wallet_z_sendmany_calls, 1);
        struct json_value sent_params;
        json_init(&sent_params);
        ASSERT(json_read(&sent_params, g_wallet_z_sendmany_params,
                         strlen(g_wallet_z_sendmany_params)));
        ASSERT(sent_params.type == JSON_ARR);
        ASSERT_EQ(json_size(&sent_params), 5);
        ASSERT_EQ(json_get_int(json_at(&sent_params, 2)), 1);
        ASSERT_STR_EQ(json_get_str(json_at(&sent_params, 3)), "0.00000250");
        ASSERT_STR_EQ(json_get_str(json_at(&sent_params, 4)), "lab-1");
        ASSERT_STR_EQ(json_get_str(json_at(&sent_params, 0)),
                      "zs1StubSource");
        const struct json_value *sent_recipients = json_at(&sent_params, 1);
        ASSERT(sent_recipients && sent_recipients->type == JSON_ARR);
        ASSERT_EQ(json_size(sent_recipients), 1);
        const struct json_value *sent_recipient =
            json_at(sent_recipients, 0);
        ASSERT_STR_EQ(json_get_str(json_get(sent_recipient, "address")),
                      "zs1StubRecipient");
        ASSERT_STR_EQ(json_get_str(json_get(sent_recipient, "amount")),
                      "0.10000000");
        ASSERT_STR_EQ(json_get_str(json_get(sent_recipient, "memo_hex")),
                      "aabb");
        json_free(&sent_params);
        zcl_command_reply_free(&reply);
        json_free(&shield_commit);

        /* Isolated pre-funded laboratories are a typed custody lane, not a
         * CLI default.  They may exercise the same exact plan surface while
         * remaining outside the dev/prod portfolio. */
        json_init(&shield_plan);
        json_set_object(&shield_plan);
        (void)json_push_kv_str(&shield_plan, "wallet_scope", "test");
        (void)json_push_kv_str(&shield_plan, "from", "zs1LabSource");
        (void)json_push_kv_str(&shield_plan, "to", "zs1LabRecipient");
        (void)json_push_kv_str(&shield_plan, "amount", "0.00001000");
        (void)json_push_kv_str(&shield_plan, "idempotency_key", "lab-test-1");
        shield_req.input = &shield_plan;
        zcl_command_reply_init(&reply, shield_spec->output_schema);
        zcl_native_handle_wallet_shielded_send(&shield_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "wallet_scope")),
                      "test");
        ASSERT_EQ(g_wallet_z_sendmany_calls, 1);
        zcl_command_reply_free(&reply);
        json_free(&shield_plan);

        /* The full 512-byte binary memo must survive in commit_input. */
        char max_memo_hex[1025];
        memset(max_memo_hex, 'a', sizeof(max_memo_hex) - 1);
        max_memo_hex[sizeof(max_memo_hex) - 1] = '\0';
        json_init(&shield_plan);
        json_set_object(&shield_plan);
        (void)json_push_kv_str(&shield_plan, "wallet_scope", "dev");
        (void)json_push_kv_str(&shield_plan, "from", "zs1StubSource");
        (void)json_push_kv_str(&shield_plan, "to", "zs1StubRecipient");
        (void)json_push_kv_str(&shield_plan, "amount", "0.00000001");
        (void)json_push_kv_str(&shield_plan, "idempotency_key", "lab-memo-1");
        (void)json_push_kv_str(&shield_plan, "memo_hex", max_memo_hex);
        shield_req.input = &shield_plan;
        zcl_command_reply_init(&reply, shield_spec->output_schema);
        zcl_native_handle_wallet_shielded_send(&shield_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        shield_commit_text =
            json_get_str(json_get(&reply.data, "commit_input"));
        ASSERT(shield_commit_text && strlen(shield_commit_text) > 1024);
        json_init(&shield_commit);
        ASSERT(json_read(&shield_commit, shield_commit_text,
                         strlen(shield_commit_text)));
        ASSERT_EQ(strlen(json_get_str(json_get(&shield_commit, "memo_hex"))),
                  1024);
        json_free(&shield_commit);
        zcl_command_reply_free(&reply);
        json_free(&shield_plan);

        json_init(&shield_plan);
        json_set_object(&shield_plan);
        (void)json_push_kv_str(&shield_plan, "from", "zs1StubSource");
        (void)json_push_kv_str(&shield_plan, "to", "zs1StubRecipient");
        (void)json_push_kv_str(&shield_plan, "amount", "0.1");
        shield_req.input = &shield_plan;
        zcl_command_reply_init(&reply, shield_spec->output_schema);
        zcl_native_handle_wallet_shielded_send(&shield_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "INVALID_WALLET_SCOPE");
        ASSERT_EQ(g_wallet_z_sendmany_calls, 1);
        zcl_command_reply_free(&reply);
        json_free(&shield_plan);

        /* The phone sends the plan's own fields back as its commit: the
         * amount as the exact eight-place text the plan echoed, with the fee
         * and token of that plan, and no commit_input.  The handler must
         * accept that document, as it accepts the commit_input it builds. */
        json_init(&shield_plan);
        json_set_object(&shield_plan);
        (void)json_push_kv_str(&shield_plan, "wallet_scope", "prod");
        (void)json_push_kv_str(&shield_plan, "from", "zs1PhoneSource");
        (void)json_push_kv_str(&shield_plan, "to", "zs1PhoneRecipient");
        (void)json_push_kv_str(&shield_plan, "amount", "1.25000000");
        (void)json_push_kv_str(&shield_plan, "memo_hex", "6869");
        (void)json_push_kv_str(&shield_plan, "idempotency_key",
                               "0123456789abcdef0123456789abcdef");
        shield_req.input = &shield_plan;
        zcl_command_reply_init(&reply, shield_spec->output_schema);
        zcl_native_handle_wallet_shielded_send(&shield_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "amount")),
                      "1.25000000");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "amount_zat")),
                  125000000);
        char phone_token[64];
        (void)snprintf(phone_token, sizeof(phone_token), "%s",
                       json_get_str(json_get(&reply.data, "plan_token")));
        ASSERT_EQ(strlen(phone_token), 16);
        int64_t phone_fee = json_get_int(json_get(&reply.data, "fee_zat"));
        ASSERT_EQ(phone_fee, 250);
        zcl_command_reply_free(&reply);

        /* The same key and the same token with exactly one field changed
         * are not the plan: the token binds each of them.  These run before
         * the good commit, so the refusal cannot be the key's replay. */
        int sent_before_phone = g_wallet_z_sendmany_calls;
        for (int variant = 0; variant < 3; ++variant) {
            struct json_value changed;
            json_init(&changed);
            json_set_object(&changed);
            (void)json_push_kv_str(&changed, "wallet_scope", "prod");
            (void)json_push_kv_str(&changed, "from", "zs1PhoneSource");
            (void)json_push_kv_str(&changed, "to", variant == 1 ?
                                   "zs1PhoneOther" : "zs1PhoneRecipient");
            (void)json_push_kv_str(&changed, "amount", variant == 0 ?
                                   "1.26000000" : "1.25000000");
            (void)json_push_kv_int(&changed, "fee_zat",
                                   variant == 2 ? phone_fee + 1 : phone_fee);
            (void)json_push_kv_str(&changed, "memo_hex", "6869");
            (void)json_push_kv_str(&changed, "idempotency_key",
                                   "0123456789abcdef0123456789abcdef");
            (void)json_push_kv_str(&changed, "plan_token", phone_token);
            (void)json_push_kv_bool(&changed, "confirm", true);
            shield_req.input = &changed;
            zcl_command_reply_init(&reply, shield_spec->output_schema);
            zcl_native_handle_wallet_shielded_send(&shield_req, &reply);
            ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
            ASSERT_EQ(g_wallet_z_sendmany_calls, sent_before_phone);
            zcl_command_reply_free(&reply);
            json_free(&changed);
        }

        struct json_value phone_commit;
        json_init(&phone_commit);
        json_set_object(&phone_commit);
        (void)json_push_kv_str(&phone_commit, "wallet_scope", "prod");
        (void)json_push_kv_str(&phone_commit, "from", "zs1PhoneSource");
        (void)json_push_kv_str(&phone_commit, "to", "zs1PhoneRecipient");
        (void)json_push_kv_str(&phone_commit, "amount", "1.25000000");
        (void)json_push_kv_int(&phone_commit, "fee_zat", phone_fee);
        (void)json_push_kv_str(&phone_commit, "memo_hex", "6869");
        (void)json_push_kv_str(&phone_commit, "idempotency_key",
                               "0123456789abcdef0123456789abcdef");
        (void)json_push_kv_str(&phone_commit, "plan_token", phone_token);
        (void)json_push_kv_bool(&phone_commit, "confirm", true);
        shield_req.input = &phone_commit;
        zcl_command_reply_init(&reply, shield_spec->output_schema);
        zcl_native_handle_wallet_shielded_send(&shield_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")),
                      "committed");
        ASSERT(json_get_bool(json_get(&reply.data, "committed")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "plan_token")),
                      phone_token);
        ASSERT_EQ(g_wallet_z_sendmany_calls, sent_before_phone + 1);
        zcl_command_reply_free(&reply);
        json_free(&phone_commit);
        json_free(&shield_plan);

        /* 5. raw create/sign do not broadcast; raw broadcast itself obeys
         *    the plan/commit boundary. */
        const struct zcl_command_spec *raw_create =
            find_spec(reg, "core.wallet.transaction.raw.create");
        const struct zcl_command_spec *raw_sign =
            find_spec(reg, "core.wallet.transaction.raw.sign");
        const struct zcl_command_spec *raw_broadcast =
            find_spec(reg, "core.wallet.transaction.raw.broadcast");
        ASSERT(raw_create && raw_sign && raw_broadcast);
        struct json_value raw_in, inputs, outputs;
        json_init(&raw_in); json_set_object(&raw_in);
        json_init(&inputs); json_set_array(&inputs);
        json_init(&outputs); json_set_object(&outputs);
        (void)json_push_kv(&raw_in, "inputs", &inputs);
        (void)json_push_kv(&raw_in, "outputs", &outputs);
        json_free(&inputs); json_free(&outputs);
        struct zcl_command_request raw_req = {
            .spec = raw_create, .input = &raw_in, .view = "normal",
        };
        zcl_command_reply_init(&reply, raw_create->output_schema);
        zcl_native_handle_wallet_raw_create(&raw_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const char *raw_hex = json_get_str(json_get(&reply.data, "raw_hex"));
        ASSERT(raw_hex && raw_hex[0]);
        char raw_copy[128];
        (void)snprintf(raw_copy, sizeof(raw_copy), "%s", raw_hex);
        zcl_command_reply_free(&reply);
        json_free(&raw_in);

        json_init(&raw_in); json_set_object(&raw_in);
        (void)json_push_kv_str(&raw_in, "raw_hex", raw_copy);
        raw_req.spec = raw_sign; raw_req.input = &raw_in;
        zcl_command_reply_init(&reply, raw_sign->output_schema);
        zcl_native_handle_wallet_raw_sign(&raw_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "complete")));
        ASSERT_EQ(g_wallet_raw_broadcast_calls, 0);
        zcl_command_reply_free(&reply);

        raw_req.spec = raw_broadcast;
        zcl_command_reply_init(&reply, raw_broadcast->output_schema);
        zcl_native_handle_wallet_raw_broadcast(&raw_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT_EQ(g_wallet_raw_broadcast_calls, 0);
        zcl_command_reply_free(&reply);
        (void)json_push_kv_bool(&raw_in, "confirm", true);
        zcl_command_reply_init(&reply, raw_broadcast->output_schema);
        zcl_native_handle_wallet_raw_broadcast(&raw_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")),
                      "committed");
        ASSERT_EQ(g_wallet_raw_broadcast_calls, 1);
        zcl_command_reply_free(&reply);

        g_wallet_raw_reject = true;
        zcl_command_reply_init(&reply, raw_broadcast->output_schema);
        zcl_native_handle_wallet_raw_broadcast(&raw_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(reply.error.code, "BROADCAST_REJECTED");
        ASSERT(!reply.error.mutated);
        ASSERT_EQ(g_wallet_raw_broadcast_calls, 2);
        zcl_command_reply_free(&reply);
        g_wallet_raw_reject = false;
        json_free(&raw_in);

        /* 6. multisig composition accepts public material only and returns
         *    the exact typed two-transaction workflow without storing or
         *    spending anything. */
        const struct zcl_command_spec *multisig_compose = find_spec(
            reg, "core.wallet.transaction.multisig.compose");
        ASSERT(multisig_compose != NULL);
        ASSERT_EQ(multisig_compose->effect, ZCL_COMMAND_EFFECT_READ);
        struct json_value multisig_in, public_keys, public_key;
        json_init(&multisig_in); json_set_object(&multisig_in);
        (void)json_push_kv_int(&multisig_in, "required_signatures", 1);
        json_init(&public_keys); json_set_array(&public_keys);
        json_init(&public_key);
        json_set_str(&public_key,
            "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        (void)json_push_back(&public_keys, &public_key);
        json_free(&public_key);
        (void)json_push_kv(&multisig_in, "public_keys", &public_keys);
        json_free(&public_keys);
        char multisig_why[160] = {0};
        ASSERT(zcl_command_registry_input_validate(
            multisig_compose, &multisig_in, multisig_why,
            sizeof(multisig_why)));
        struct zcl_command_request multisig_request = {
            .spec = multisig_compose, .input = &multisig_in,
            .view = "normal",
        };
        zcl_command_reply_init(&reply, multisig_compose->output_schema);
        zcl_native_handle_wallet_multisig_compose(&multisig_request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "address")),
                      "t3TypedMultisigAddress000000000000000");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data,
                                            "redeem_script_hex")),
                      "512102aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      "aaaaaaaaaaaaaaaa51ae");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "required_signatures")),
                  1);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "public_key_count")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data,
                                            "spend_sign_command")),
                      "core.wallet.transaction.raw.sign");
        ASSERT_EQ(g_wallet_multisig_compose_calls, 1);
        ASSERT(!reply.error.mutated);
        zcl_command_reply_free(&reply);

        /* Invalid threshold fails locally before reaching the wallet RPC. */
        struct json_value invalid_multisig, invalid_keys;
        json_init(&invalid_multisig); json_set_object(&invalid_multisig);
        (void)json_push_kv_int(&invalid_multisig,
                               "required_signatures", 2);
        json_init(&invalid_keys); json_set_array(&invalid_keys);
        json_init(&public_key);
        json_set_str(&public_key,
            "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        (void)json_push_back(&invalid_keys, &public_key);
        json_free(&public_key);
        (void)json_push_kv(&invalid_multisig, "public_keys", &invalid_keys);
        json_free(&invalid_keys);
        multisig_request.input = &invalid_multisig;
        zcl_command_reply_init(&reply, multisig_compose->output_schema);
        zcl_native_handle_wallet_multisig_compose(&multisig_request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "INVALID_MULTISIG_POLICY");
        ASSERT_EQ(g_wallet_multisig_compose_calls, 1);
        zcl_command_reply_free(&reply);
        json_free(&invalid_multisig);
        json_free(&multisig_in);

        /* 7. export-key without confirm must NOT reveal a key. */
        const struct zcl_command_spec *xk_spec =
            find_spec(reg, "core.wallet.address.export-key");
        ASSERT(xk_spec != NULL);
        ASSERT(xk_spec->availability == ZCL_COMMAND_READY);
        struct json_value xk_in;
        json_init(&xk_in);
        json_set_object(&xk_in);
        (void)json_push_kv_str(&xk_in, "address",
                               "t1Dest0000000000000000000000000000");
        struct zcl_command_request req_xk = {
            .spec = xk_spec, .input = &xk_in, .view = "normal",
        };
        zcl_command_reply_init(&reply, xk_spec->output_schema);
        zcl_native_handle_wallet_address_export_key(&req_xk, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT(json_get(&reply.data, "privkey") == NULL);
        zcl_command_reply_free(&reply);
        json_free(&xk_in);

        /* 7. a missing required key fails closed with a typed error body. */
        struct json_value bad_in;
        json_init(&bad_in);
        json_set_object(&bad_in);
        struct zcl_command_request req_bad = {
            .spec = send_spec, .input = &bad_in, .view = "normal",
        };
        zcl_command_reply_init(&reply, send_spec->output_schema);
        zcl_native_handle_wallet_transaction_send(&req_bad, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "MISSING_ADDRESS");
        ASSERT(reply.error.message[0] != '\0');
        ASSERT(!reply.error.mutated);
        ASSERT_EQ(g_wallet_send_calls, 1);
        zcl_command_reply_free(&reply);
        json_free(&bad_in);

        /* A legacy bare-string RPC refusal is not a completed rescan. */
        const struct zcl_command_spec *rescan_spec =
            find_spec(reg, "core.wallet.rescan-witnesses");
        ASSERT(rescan_spec != NULL);
        struct json_value rescan_in;
        json_init(&rescan_in);
        json_set_object(&rescan_in);
        struct zcl_command_request req_rescan = {
            .spec = rescan_spec, .input = &rescan_in, .view = "normal",
        };
        zcl_command_reply_init(&reply, rescan_spec->output_schema);
        zcl_native_handle_wallet_rescan_witnesses(&req_rescan, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(reply.error.code, "WITNESS_RESCAN_FAILED");
        ASSERT(!reply.error.mutated);
        ASSERT(json_get(&reply.data, "completed") == NULL);
        zcl_command_reply_free(&reply);
        json_free(&rescan_in);

        node_rpc_client_set_test_hook(NULL);
        PASS();
    } _test_next:;
    /* Never leave a stub installed for the next group in this process. */
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* Transaction-lab proof: the typed handlers call the REAL raw-transaction
 * RPC actors, and the returned signed bytes are decoded and mined through
 * simnet/connect_block. */
struct raw_simnet_bridge {
    struct rpc_table *table;
    struct simnet *sim;
    int broadcast_calls;
    bool mined;
    bool generic_anchor_seen;
    uint8_t generic_anchor_digest[ZANC_DIGEST_LEN];
    struct uint256 txid;
};

static struct raw_simnet_bridge *g_raw_simnet_bridge;

static void raw_simnet_note_anchor(struct raw_simnet_bridge *bridge,
                                   const struct transaction *tx)
{
    if (tx->num_vout == 2) {
        struct zanc_message anchor;
        const struct script *script = &tx->vout[1].script_pub_key;
        bridge->generic_anchor_seen =
            tx->vout[1].value == 0 &&
            zanc_parse(script->data, script->size, &anchor) &&
            strcmp(anchor.label, "lab-proof@1") == 0;
        if (bridge->generic_anchor_seen)
            memcpy(bridge->generic_anchor_digest, anchor.digest,
                   ZANC_DIGEST_LEN);
    }
}

static char *raw_simnet_rpc(const char *method, const char *params_json)
{
    struct raw_simnet_bridge *bridge = g_raw_simnet_bridge;
    if (!bridge || !bridge->table || !bridge->sim || !method ||
        !params_json)
        return NULL;

    struct json_value params;
    json_init(&params);
    if (!json_read(&params, params_json, strlen(params_json))) {
        json_free(&params);
        return strdup("{\"code\":-1,\"message\":\"invalid lab RPC params\"}");
    }

    struct json_value result;
    json_init(&result);
    bool ok = rpc_table_execute(bridge->table, method, &params, &result);

    if (ok && strcmp(method, "sendrawtransaction") == 0) {
        bridge->broadcast_calls++;
        const char *raw_hex = json_get_str(json_at(&params, 0));
        struct transaction tx;
        transaction_init(&tx);
        if (!raw_hex || !decode_hex_tx(&tx, raw_hex)) {
            transaction_free(&tx);
            ok = false;
        } else {
            bridge->txid = tx.hash;
            raw_simnet_note_anchor(bridge, &tx);
            /* simnet_mint_txs takes ownership after a valid decoded request,
             * whether admission succeeds or not. */
            ok = simnet_mint_txs(bridge->sim, &tx, 1);
            bridge->mined = ok;
        }
        if (!ok) {
            json_free(&result);
            json_init(&result);
            json_set_object(&result);
            (void)json_push_kv_int(&result, "code", -1);
            (void)json_push_kv_str(&result, "message",
                                   "simnet rejected signed raw transaction");
        }
    }

    size_t need = json_write(&result, NULL, 0);
    char *out = zcl_malloc(need + 1, "raw simnet RPC result");
    if (out) {
        (void)json_write(&result, out, need + 1);
        out[need] = '\0';
    }
    json_free(&result);
    json_free(&params);
    return out;
}

static int test_raw_native_pipeline_mines_exact_signed_bytes(void)
{
    int failures = 0;
    struct simnet sim;
    memset(&sim, 0, sizeof(sim));
    bool sim_ready = false;
    struct basic_keystore *ks = NULL;
    struct wallet *wallet = NULL;
    bool wallet_ready = false;
    struct wallet_rpc_context saved_wallet_context = g_wallet_ctx;
    struct privkey funding_key = {0};
    struct privkey recipient_key = {0};

    TEST("raw typed create/sign/broadcast mines exact signed bytes in simnet") {
        ASSERT(simnet_init(&sim));
        sim_ready = true;

        wallet = zcl_malloc(sizeof(*wallet), "raw simnet wallet");
        ASSERT(wallet != NULL);
        wallet_init(wallet);
        wallet_ready = true;
        ks = &wallet->keystore;
        rpc_wallet_set_state(wallet, NULL, NULL, NULL, NULL, NULL);

        struct pubkey funding_pub;
        privkey_make_new(&funding_key, true);
        ASSERT(privkey_get_pubkey(&funding_key, &funding_pub));
        struct key_id funding_id = pubkey_get_id(&funding_pub);
        ASSERT(keystore_add_key(ks, &funding_key));

        struct script funding_script;
        script_for_p2pkh(&funding_script, &funding_id);
        struct uint256 funding_txid;
        int funding_height = simnet_tip_height(&sim) + 1;
        ASSERT(simnet_mint_coinbase_to(&sim, &funding_script, 1000000,
                                      &funding_txid));
        ASSERT(simnet_mint_to_height(
            &sim, funding_height + COINBASE_MATURITY));
        ASSERT(simnet_coin_exists(&sim, &funding_txid));

        struct pubkey recipient_pub;
        privkey_make_new(&recipient_key, true);
        ASSERT(privkey_get_pubkey(&recipient_key, &recipient_pub));
        struct tx_destination recipient = {0};
        recipient.type = DEST_KEY_ID;
        recipient.id.key = pubkey_get_id(&recipient_pub);
        const struct chain_params *cp = chain_params_get();
        size_t pk_len = 0, script_len = 0;
        const unsigned char *pk_prefix = chain_params_base58_prefix(
            cp, B58_PUBKEY_ADDRESS, &pk_len);
        const unsigned char *script_prefix = chain_params_base58_prefix(
            cp, B58_SCRIPT_ADDRESS, &script_len);
        char recipient_address[128];
        ASSERT(encode_destination(&recipient, pk_prefix, pk_len,
                                  script_prefix, script_len,
                                  recipient_address,
                                  sizeof(recipient_address)));

        struct rpc_table raw_table;
        rpc_table_init(&raw_table);
        register_rawtransaction_rpc_commands(&raw_table);
        char warmup_status[64];
        if (rpc_is_in_warmup(warmup_status, sizeof(warmup_status)))
            set_rpc_warmup_finished();
        rpc_rawtx_set_state(NULL, NULL, NULL, NULL);
        rpc_rawtx_set_keystore(ks);

        struct raw_simnet_bridge bridge = {
            .table = &raw_table,
            .sim = &sim,
        };
        uint256_set_null(&bridge.txid);
        g_raw_simnet_bridge = &bridge;
        node_rpc_client_set_test_hook(raw_simnet_rpc);

        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *create_spec = find_spec(
            reg, "core.wallet.transaction.raw.create");
        const struct zcl_command_spec *sign_spec = find_spec(
            reg, "core.wallet.transaction.raw.sign");
        const struct zcl_command_spec *broadcast_spec = find_spec(
            reg, "core.wallet.transaction.raw.broadcast");
        const struct zcl_command_spec *anchor_spec = find_spec(
            reg, "core.anchor.compose");
        const struct zcl_command_spec *anchor_inspect_spec = find_spec(
            reg, "core.anchor.inspect");
        ASSERT(create_spec && sign_spec && broadcast_spec && anchor_spec &&
               anchor_inspect_spec);
        ASSERT_STR_EQ(anchor_inspect_spec->positional_keys, "op_return_hex");
        ASSERT_STR_EQ(anchor_inspect_spec->example,
                      "z23 core anchor inspect <op_return_hex>");

        static const char anchor_digest_hex[] =
            "abababababababababababababababab"
            "abababababababababababababababab";
        struct json_value anchor_in;
        json_init(&anchor_in); json_set_object(&anchor_in);
        (void)json_push_kv_str(&anchor_in, "digest", anchor_digest_hex);
        (void)json_push_kv_str(&anchor_in, "hash_type", "sha3");
        (void)json_push_kv_str(&anchor_in, "label", "lab-proof@1");
        struct zcl_command_request request = {
            .spec = anchor_spec, .input = &anchor_in, .view = "normal",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, anchor_spec->output_schema);
        zcl_native_handle_core_anchor_compose(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "hash_type")),
                      "sha3-256");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "digest")),
                      anchor_digest_hex);
        const char *anchor_script = json_get_str(
            json_get(&reply.data, "op_return_hex"));
        ASSERT(anchor_script && strlen(anchor_script) < 512);
        char anchor_script_hex[512];
        (void)snprintf(anchor_script_hex, sizeof(anchor_script_hex), "%s",
                       anchor_script);
        zcl_command_reply_free(&reply);
        json_free(&anchor_in);

        struct json_value inspect_in;
        json_init(&inspect_in); json_set_object(&inspect_in);
        (void)json_push_kv_str(&inspect_in, "op_return_hex",
                               anchor_script_hex);
        request.spec = anchor_inspect_spec;
        request.input = &inspect_in;
        zcl_command_reply_init(&reply, anchor_inspect_spec->output_schema);
        zcl_native_handle_core_anchor_inspect(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "valid")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "digest")),
                      anchor_digest_hex);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "label")),
                      "lab-proof@1");
        zcl_command_reply_free(&reply);
        json_free(&inspect_in);

        const size_t canonical_hex_len = strlen(anchor_script_hex);
        ASSERT(canonical_hex_len + 2 < sizeof(anchor_script_hex));
        memcpy(anchor_script_hex + canonical_hex_len, "00", 3);
        json_init(&inspect_in); json_set_object(&inspect_in);
        (void)json_push_kv_str(&inspect_in, "op_return_hex",
                               anchor_script_hex);
        request.input = &inspect_in;
        zcl_command_reply_init(&reply, anchor_inspect_spec->output_schema);
        zcl_native_handle_core_anchor_inspect(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "INVALID_ZANC_ANCHOR");
        zcl_command_reply_free(&reply);
        json_free(&inspect_in);
        anchor_script_hex[canonical_hex_len] = '\0';

        char funding_hex[65];
        uint256_get_hex(&funding_txid, funding_hex);
        struct json_value create_in, inputs, input, outputs;
        json_init(&create_in); json_set_object(&create_in);
        json_init(&inputs); json_set_array(&inputs);
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "txid", funding_hex);
        (void)json_push_kv_int(&input, "vout", 0);
        (void)json_push_back(&inputs, &input);
        json_free(&input);
        json_init(&outputs); json_set_object(&outputs);
        (void)json_push_kv_real(&outputs, recipient_address, 0.008);
        (void)json_push_kv(&create_in, "inputs", &inputs);
        (void)json_push_kv(&create_in, "outputs", &outputs);
        (void)json_push_kv_str(&create_in, "op_return_hex",
                               anchor_script_hex);
        json_free(&inputs); json_free(&outputs);

        request.spec = create_spec;
        request.input = &create_in;
        zcl_command_reply_init(&reply, create_spec->output_schema);
        zcl_native_handle_wallet_raw_create(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "op_return_included")));
        const char *created = json_get_str(json_get(&reply.data, "raw_hex"));
        ASSERT(created && strlen(created) < 8192);
        char created_hex[8192];
        (void)snprintf(created_hex, sizeof(created_hex), "%s", created);
        zcl_command_reply_free(&reply);
        json_free(&create_in);

        ASSERT(funding_script.size <= 64);
        char funding_script_hex[129];
        zcl_hex_encode(funding_script.data, funding_script.size,
                       funding_script_hex);
        struct json_value sign_in, prevtxs, prevtx;
        json_init(&sign_in); json_set_object(&sign_in);
        (void)json_push_kv_str(&sign_in, "raw_hex", created_hex);
        json_init(&prevtxs); json_set_array(&prevtxs);
        json_init(&prevtx); json_set_object(&prevtx);
        (void)json_push_kv_str(&prevtx, "txid", funding_hex);
        (void)json_push_kv_int(&prevtx, "vout", 0);
        (void)json_push_kv_str(&prevtx, "scriptPubKey",
                               funding_script_hex);
        (void)json_push_kv_real(&prevtx, "amount", 0.01);
        (void)json_push_back(&prevtxs, &prevtx);
        json_free(&prevtx);
        (void)json_push_kv(&sign_in, "prevtxs", &prevtxs);
        json_free(&prevtxs);

        request.spec = sign_spec;
        request.input = &sign_in;
        zcl_command_reply_init(&reply, sign_spec->output_schema);
        zcl_native_handle_wallet_raw_sign(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get(&reply.data, "complete") && json_get(&reply.data, "complete")->type == JSON_BOOL);
        ASSERT(!json_get_bool(json_get(&reply.data, "complete")));
        zcl_command_reply_free(&reply);
        ASSERT(wallet_readiness_initialize(wallet, WALLET_READINESS_PENDING, false, 0));
        zcl_command_reply_init(&reply, sign_spec->output_schema);
        zcl_native_handle_wallet_raw_sign(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get(&reply.data, "complete") && json_get(&reply.data, "complete")->type == JSON_BOOL);
        ASSERT(!json_get_bool(json_get(&reply.data, "complete")));
        zcl_command_reply_free(&reply);
        ASSERT(wallet_readiness_complete(wallet, false, 0));
        zcl_command_reply_init(&reply, sign_spec->output_schema);
        zcl_native_handle_wallet_raw_sign(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "complete")));
        const char *signed_raw = json_get_str(
            json_get(&reply.data, "raw_hex"));
        ASSERT(signed_raw && strlen(signed_raw) < 8192);
        char signed_hex[8192];
        (void)snprintf(signed_hex, sizeof(signed_hex), "%s", signed_raw);
        zcl_command_reply_free(&reply);
        json_free(&sign_in);

        struct json_value broadcast_in;
        json_init(&broadcast_in); json_set_object(&broadcast_in);
        (void)json_push_kv_str(&broadcast_in, "raw_hex", signed_hex);
        request.spec = broadcast_spec;
        request.input = &broadcast_in;
        zcl_command_reply_init(&reply, broadcast_spec->output_schema);
        zcl_native_handle_wallet_raw_broadcast(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT_EQ(bridge.broadcast_calls, 0);
        ASSERT(simnet_coin_exists(&sim, &funding_txid));
        zcl_command_reply_free(&reply);

        (void)json_push_kv_bool(&broadcast_in, "confirm", true);
        zcl_command_reply_init(&reply, broadcast_spec->output_schema);
        zcl_native_handle_wallet_raw_broadcast(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")),
                      "committed");
        ASSERT_EQ(bridge.broadcast_calls, 1);
        ASSERT(bridge.mined);
        ASSERT(bridge.generic_anchor_seen);
        for (size_t i = 0; i < ZANC_DIGEST_LEN; i++)
            ASSERT_EQ(bridge.generic_anchor_digest[i], 0xab);
        ASSERT(!simnet_coin_exists(&sim, &funding_txid));
        int64_t recipient_value = 0;
        ASSERT(simnet_coin_value(&sim, &bridge.txid, 0, &recipient_value));
        ASSERT_EQ(recipient_value, 800000);
        char mined_hex[65];
        uint256_get_hex(&bridge.txid, mined_hex);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "txid")),
                      mined_hex);
        zcl_command_reply_free(&reply);
        json_free(&broadcast_in);
        PASS();
    } _test_next:;

    node_rpc_client_set_test_hook(NULL);
    g_raw_simnet_bridge = NULL;
    rpc_rawtx_set_keystore(NULL);
    rpc_rawtx_set_state(NULL, NULL, NULL, NULL);
    g_wallet_ctx = saved_wallet_context;
    if (wallet_ready) wallet_free(wallet);
    free(wallet);
    memory_cleanse(funding_key.vch, sizeof(funding_key.vch));
    memory_cleanse(recipient_key.vch, sizeof(recipient_key.vch));
    if (sim_ready) simnet_free(&sim);
    return failures;
}

/* ── mutating app.* feature leaves: E2E over a stubbed app RPC ─────────────
 * Driven through the ZCL_TESTING RPC hook with no live node: the plan leg
 * never reaches the RPC, the confirmed leg does exactly once, and a backing
 * RPC that succeeds WITHOUT doing the job (status="ready" with no wallet)
 * is reported BLOCKED with mutated=false rather than PASSED. */
static int g_app_name_register_calls;
static int g_app_blog_anchor_calls;
static int g_app_msg_send_calls;
static int g_app_token_send_calls;
static int g_app_market_content_calls;
static bool g_app_market_content_malformed;
static int g_app_market_purchase_plan_calls;
static int g_app_market_purchase_commit_calls;
static int g_app_market_purchase_status_calls;
static int g_app_market_purchase_retrieve_calls;

/* Name, blog, messaging and token-send stub answers, split out of
 * app_write_stub_rpc to keep that dispatcher under the cyclomatic cap. */
static char *app_write_chain_rpc(const char *method, const char *params_json,
                                 bool *matched)
{
    if (method && strcmp(method, "znam_intent") == 0) {
        *matched = true;
        g_app_name_register_calls++;
        bool commit = params_json &&
            strstr(params_json, "\"confirm\":true") != NULL;
        if (!commit)
            return strdup("{\"schema\":\"zcl.app_name_txresult.v1\","
                          "\"wallet_scope\":\"dev\",\"operation\":\"register\","
                          "\"plan_id\":\"33333333333333333333333333333333"
                          "33333333333333333333333333333333\","
                          "\"snapshot_status\":\"CURRENT\","
                          "\"state\":\"planned\",\"status\":\"planned\","
                          "\"actual_fee_zat\":500,\"maximum_fee_zat\":1000,"
                          "\"reserved_zat\":1000}");
        return strdup("{\"schema\":\"zcl.app_name_txresult.v1\","
                      "\"wallet_scope\":\"dev\",\"operation\":\"register\","
                      "\"status\":\"broadcast\","
                      "\"state\":\"mempool_accepted\","
                      "\"txid\":\"aa11bb22cc33dd44ee55ff66aa77bb88"
                      "cc99dd00ee11ff22aa33bb44cc55dd66\","
                      "\"actual_fee_zat\":500}");
    }
    if (method && strcmp(method, "blog_anchor") == 0) {
        *matched = true;
        g_app_blog_anchor_calls++;
        if (g_app_blog_anchor_calls == 1)
            return strdup("{\"schema\":\"zcl.app_blog_anchor.v1\","
                          "\"wallet_scope\":\"dev\","
                          "\"plan_id\":\"33333333333333333333333333333333"
                          "33333333333333333333333333333333\","
                          "\"blog_name\":\"alice\","
                          "\"event_id\":\"11111111111111111111111111111111"
                          "11111111111111111111111111111111\","
                          "\"event_verified\":true,\"status\":\"planned\","
                          "\"state\":\"planned\",\"maximum_fee_zat\":1000,"
                          "\"reserved_zat\":1000}");
        return strdup("{\"schema\":\"zcl.app_blog_anchor.v1\","
                      "\"wallet_scope\":\"dev\","
                      "\"plan_id\":\"33333333333333333333333333333333"
                      "33333333333333333333333333333333\","
                      "\"blog_name\":\"alice\","
                      "\"event_id\":\"11111111111111111111111111111111"
                      "11111111111111111111111111111111\","
                      "\"event_verified\":true,\"status\":\"broadcast\","
                      "\"txid\":\"22222222222222222222222222222222"
                      "22222222222222222222222222222222\",\"fee\":1000}");
    }
    if (method && strcmp(method, "msg_send") == 0) {
        *matched = true;
        g_app_msg_send_calls++;
        return strdup("{\"msg_id\":\"00112233445566778899aabbccddeeff"
                      "00112233445566778899aabbccddeeff\","
                      "\"peer_id\":7,\"status\":\"sent\"}");
    }
    if (method && strcmp(method, "zslp_intent") == 0) {
        *matched = true;
        g_app_token_send_calls++;
        if (g_app_token_send_calls == 1)
            return strdup("{\"schema\":\"zcl.app_token_txresult.v1\","
                          "\"status\":\"planned\",\"state\":\"planned\","
                          "\"wallet_scope\":\"dev\","
                          "\"operation\":\"send\","
                          "\"plan_id\":\"33333333333333333333333333333333"
                          "33333333333333333333333333333333\","
                          "\"token_id\":\"22222222222222222222222222222222"
                          "22222222222222222222222222222222\","
                          "\"units\":\"25\",\"actual_fee_zat\":10000,"
                          "\"maximum_fee_zat\":10000,\"reserved_zat\":10546}");
        return strdup("{\"status\":\"broadcast\","
                      "\"txid\":\"11111111111111111111111111111111"
                      "11111111111111111111111111111111\","
                      "\"token_id\":\"22222222222222222222222222222222"
                      "22222222222222222222222222222222\","
                      "\"units\":\"25\",\"actual_fee_zat\":10000}");
    }
    return NULL;
}

/* Market content and purchase stub answers, split out of app_write_stub_rpc
 * to keep that dispatcher under the cyclomatic cap. */
static char *app_write_market_rpc(const char *method, const char *params_json,
                                  bool *matched)
{
    if (method && strcmp(method, "zmarket_content_register") == 0) {
        *matched = true;
        g_app_market_content_calls++;
        if (g_app_market_content_malformed)
            return strdup("{\"schema\":\"zcl.market_content.v1\","
                          "\"mode\":\"commit\",\"committed\":false,"
                          "\"status\":\"registered\"}");
        bool commit = params_json &&
            strstr(params_json, "\"commit\"") != NULL;
        if (!commit)
            return strdup("{\"schema\":\"zcl.market_content.v1\","
                          "\"mode\":\"plan\",\"committed\":false,"
                          "\"status\":\"planned\","
                          "\"plan_token\":\"cccccccccccccccccccccccccccccccc"
                          "cccccccccccccccccccccccccccccccc\","
                          "\"registration_state\":\"unregistered\","
                          "\"offer_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}");
        return strdup("{\"schema\":\"zcl.market_content.v1\","
                      "\"mode\":\"commit\",\"committed\":true,"
                      "\"status\":\"registered\","
                      "\"plan_token\":\"cccccccccccccccccccccccccccccccc"
                      "cccccccccccccccccccccccccccccccc\","
                      "\"registration_state\":\"unregistered\","
                      "\"offer_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
                      "\"root_hash\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\","
                      "\"size_bytes\":8193,\"num_chunks\":1,"
                      "\"registered_at\":1700000000}");
    }
    if (method && strcmp(method, "zmarket_purchase_plan") == 0) {
        *matched = true;
        g_app_market_purchase_plan_calls++;
        return strdup("{\"ok\":true,\"schema\":\"zcl.market_purchase.v1\","
                      "\"plan_id\":\"11111111111111111111111111111111"
                      "11111111111111111111111111111111\","
                      "\"offer_id\":\"22222222222222222222222222222222"
                      "22222222222222222222222222222222\","
                      "\"buyer_pubkey\":\"33333333333333333333333333333333"
                      "33333333333333333333333333333333\","
                      "\"wallet_scope\":\"dev\",\"state\":\"planned\","
                      "\"chunk_start\":0,\"chunks_paid\":1,"
                      "\"amount_zat\":60000,\"maximum_fee_zat\":10000,"
                      "\"reserved_zat\":70000,\"expires_at\":1700000600,"
                      "\"idempotent_replay\":false,"
                      "\"payment_notification_queued\":false}");
    }
    if (method && strcmp(method, "zmarket_purchase_commit") == 0) {
        *matched = true;
        g_app_market_purchase_commit_calls++;
        return strdup("{\"ok\":true,\"schema\":\"zcl.market_purchase.v1\","
                      "\"plan_id\":\"11111111111111111111111111111111"
                      "11111111111111111111111111111111\","
                      "\"offer_id\":\"22222222222222222222222222222222"
                      "22222222222222222222222222222222\","
                      "\"buyer_pubkey\":\"33333333333333333333333333333333"
                      "33333333333333333333333333333333\","
                      "\"wallet_scope\":\"dev\","
                      "\"state\":\"mempool_accepted\","
                      "\"chunk_start\":0,\"chunks_paid\":1,"
                      "\"amount_zat\":60000,\"maximum_fee_zat\":10000,"
                      "\"reserved_zat\":70000,\"expires_at\":1700000600,"
                      "\"idempotent_replay\":false,"
                      "\"txid\":\"44444444444444444444444444444444"
                      "44444444444444444444444444444444\","
                      "\"claim_id\":\"55555555555555555555555555555555"
                      "55555555555555555555555555555555\","
                      "\"payment_notification_queued\":true}");
    }
    if (method && strcmp(method, "zmarket_purchase_status") == 0) {
        *matched = true;
        g_app_market_purchase_status_calls++;
        return strdup("{\"ok\":true,\"schema\":\"zcl.market_purchase.v1\","
                      "\"plan_id\":\"11111111111111111111111111111111"
                      "11111111111111111111111111111111\","
                      "\"offer_id\":\"22222222222222222222222222222222"
                      "22222222222222222222222222222222\","
                      "\"buyer_pubkey\":\"33333333333333333333333333333333"
                      "33333333333333333333333333333333\","
                      "\"wallet_scope\":\"dev\","
                      "\"state\":\"mempool_accepted\","
                      "\"chunk_start\":0,\"chunks_paid\":1,"
                      "\"amount_zat\":60000,\"maximum_fee_zat\":10000,"
                      "\"reserved_zat\":70000,\"expires_at\":1700000600,"
                      "\"idempotent_replay\":true,"
                      "\"txid\":\"44444444444444444444444444444444"
                      "44444444444444444444444444444444\","
                      "\"claim_id\":\"55555555555555555555555555555555"
                      "55555555555555555555555555555555\","
                      "\"payment_notification_queued\":false}");
    }
    if (method && strcmp(method, "zmarket_purchase_retrieve") == 0) {
        *matched = true;
        g_app_market_purchase_retrieve_calls++;
        return strdup("{\"ok\":true,\"schema\":\"zcl.market_purchase.v1\","
                      "\"plan_id\":\"11111111111111111111111111111111"
                      "11111111111111111111111111111111\","
                      "\"offer_id\":\"22222222222222222222222222222222"
                      "22222222222222222222222222222222\","
                      "\"buyer_pubkey\":\"33333333333333333333333333333333"
                      "33333333333333333333333333333333\","
                      "\"wallet_scope\":\"dev\",\"state\":\"confirmed\","
                      "\"chunk_start\":0,\"chunks_paid\":1,"
                      "\"amount_zat\":60000,\"maximum_fee_zat\":10000,"
                      "\"reserved_zat\":70000,\"expires_at\":1700000600,"
                      "\"idempotent_replay\":false,"
                      "\"download_state\":\"complete\","
                      "\"chunks_received\":1,\"num_chunks\":1,"
                      "\"bytes_received\":8193,\"size_bytes\":8193,"
                      "\"destination_published\":true}");
    }
    return NULL;
}

static char *app_write_stub_rpc(const char *method, const char *params_json)
{
    bool matched = false;
    char *reply = app_write_chain_rpc(method, params_json, &matched);
    if (matched)
        return reply;
    reply = app_write_market_rpc(method, params_json, &matched);
    if (matched)
        return reply;
    if (method && strcmp(method, "swap_initiate") == 0)
        return strdup("{\"swap_id\":\"stub\",\"role\":\"initiator\","
                      "\"state\":\"pending\",\"p2sh_address\":\"t3Stub\"}");
    return strdup("null");
}

static const char *g_oprindex_rebuild_body;

static char *oprindex_rebuild_body_rpc(const char *method, const char *params)
{
    (void)params;
    return strdup(method && strcmp(method, "oprindex_rebuild") == 0
                      ? g_oprindex_rebuild_body : "null");
}

static int test_oprindex_rebuild_requires_witness(void)
{
    int failures = 0;
    const struct zcl_command_spec *spec =
        find_spec(zcl_command_catalog(), "app.oprindex.rebuild");
    TEST("OP_RETURN reset requires explicit true backing witness") {
        ASSERT(spec);
        const char *bodies[] = {"{}", "{\"truncated\":false}",
                                "{\"truncated\":\"true\"}",
                                "{\"truncated\":true}"};
        struct json_value input = {0};
        json_set_object(&input);
        json_push_kv_bool(&input, "confirm", true);
        struct zcl_command_request req = {.spec = spec, .input = &input};
        bool ok = true;
        node_rpc_client_set_test_hook(oprindex_rebuild_body_rpc);
        for (size_t i = 0; i < sizeof(bodies)/sizeof(bodies[0]); i++) {
            g_oprindex_rebuild_body = bodies[i];
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, spec->output_schema);
            zcl_native_handle_oprindex_rebuild(&req, &reply);
            bool success = i == 3;
            ok = ok && (reply.exit_code == ZCL_COMMAND_EXIT_OK) == success &&
                 reply.error.mutated == success;
            if (!success) ok = ok && reply.error.message[0];
            zcl_command_reply_free(&reply);
        }
        node_rpc_client_set_test_hook(NULL);
        json_free(&input);
        ASSERT(ok);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_app_write_native_e2e(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();

    TEST("app.* write leaves execute plan/commit over a stubbed RPC") {
        g_app_name_register_calls = 0;
        g_app_blog_anchor_calls = 0;
        g_app_msg_send_calls = 0;
        g_app_token_send_calls = 0;
        g_app_market_content_calls = 0;
        g_app_market_content_malformed = false;
        g_app_market_purchase_plan_calls = 0;
        g_app_market_purchase_commit_calls = 0;
        g_app_market_purchase_status_calls = 0;
        g_app_market_purchase_retrieve_calls = 0;
        node_rpc_client_set_test_hook(app_write_stub_rpc);

        const struct zcl_command_spec *reg_spec =
            find_spec(reg, "app.names.register");
        ASSERT(reg_spec != NULL);
        ASSERT(reg_spec->availability == ZCL_COMMAND_READY);
        ASSERT(reg_spec->confirmation == ZCL_COMMAND_CONFIRM_PLAN_COMMIT);

        struct zcl_command_reply reply;

        /* 1. Planning calls the durable intent RPC, atomically reserves the
         * exact inputs/fee, and emits a minimal commit input. */
        struct json_value plan_in;
        json_init(&plan_in);
        json_set_object(&plan_in);
        (void)json_push_kv_str(&plan_in, "wallet_scope", "dev");
        (void)json_push_kv_str(&plan_in, "name", "alice");
        (void)json_push_kv_str(&plan_in, "type", "zaddr");
        (void)json_push_kv_str(&plan_in, "value", "zs1stub");
        (void)json_push_kv_str(&plan_in, "idempotency_key", "name-register-1");
        struct zcl_command_request req_plan = {
            .spec = reg_spec, .input = &plan_in, .view = "normal",
        };
        zcl_command_reply_init(&reply, reg_spec->output_schema);
        zcl_native_handle_name_register(&req_plan, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_app_name_register_calls, 1);
        ASSERT(json_get(&reply.data, "name") == NULL);
        ASSERT(json_get(&reply.data, "value") == NULL);
        const char *commit_input =
            json_get_str(json_get(&reply.data, "commit_input"));
        ASSERT(commit_input && commit_input[0]);
        struct json_value commit_next;
        json_init(&commit_next);
        ASSERT(json_read(&commit_next, commit_input, strlen(commit_input)));
        char why[160] = {0};
        ASSERT(zcl_command_registry_input_validate(reg_spec, &commit_next, why,
                                                   sizeof(why)));
        ASSERT(json_get_bool(json_get(&commit_next, "confirm")));
        /* The sanitized plan must serialize through the real envelope. */
        {
            char rendered[8192];
            enum zcl_command_exit rc = ZCL_COMMAND_EXIT_OK;
            struct zcl_command_context sctx = {
                .registry = reg,
                .granted_capabilities = ~(uint64_t)0,
                .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
            };
            size_t n = zcl_command_registry_execute_json(
                reg, reg_spec, &sctx, &plan_in, false, reg_spec->path,
                "normal", 0, 0, NULL, rendered, sizeof(rendered), &rc);
            ASSERT(n > 0);
            ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
            ASSERT(strstr(rendered, "\"stage\":\"plan\"") != NULL);
            ASSERT(strstr(rendered, "alice") == NULL);
            ASSERT(strstr(rendered, "zs1stub") == NULL);
        }
        ASSERT_EQ(g_app_name_register_calls, 2);
        zcl_command_reply_free(&reply);
        json_free(&plan_in);

        /* 2. commit leg: exactly one RPC, the broadcast txid surfaces. */
        struct zcl_command_request req_commit = {
            .spec = reg_spec, .input = &commit_next, .view = "normal",
        };
        zcl_command_reply_init(&reply, reg_spec->output_schema);
        zcl_native_handle_name_register(&req_commit, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")),
                      "committed");
        ASSERT(reply.error.mutated);
        ASSERT(json_get_str(json_get(&reply.data, "txid")) != NULL);
        ASSERT_EQ(g_app_name_register_calls, 3);
        zcl_command_reply_free(&reply);
        json_free(&commit_next);

        /* 3. a missing explicit wallet scope fails before any RPC. */
        struct json_value bad_in;
        json_init(&bad_in);
        json_set_object(&bad_in);
        (void)json_push_kv_str(&bad_in, "name", "alice");
        (void)json_push_kv_bool(&bad_in, "confirm", true);
        struct zcl_command_request req_bad = {
            .spec = reg_spec, .input = &bad_in, .view = "normal",
        };
        zcl_command_reply_init(&reply, reg_spec->output_schema);
        zcl_native_handle_name_register(&req_bad, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "WALLET_SCOPE_REQUIRED");
        ASSERT(!reply.error.mutated);
        ASSERT_EQ(g_app_name_register_calls, 3);
        zcl_command_reply_free(&reply);
        json_free(&bad_in);

        /* 5. Blog anchor plan/commit boundary. The event ID is public
         * commitment material, never a key. */
        const struct zcl_command_spec *blog_spec =
            find_spec(reg, "app.blog.anchor");
        ASSERT(blog_spec != NULL);
        ASSERT(blog_spec->availability == ZCL_COMMAND_READY);
        ASSERT(blog_spec->confirmation == ZCL_COMMAND_CONFIRM_PLAN_COMMIT);
        struct json_value blog_input;
        json_init(&blog_input);
        json_set_object(&blog_input);
        (void)json_push_kv_str(&blog_input, "wallet_scope", "dev");
        (void)json_push_kv_str(&blog_input, "name", "alice");
        (void)json_push_kv_str(
            &blog_input, "event_id",
            "1111111111111111111111111111111111111111111111111111111111111111");
        (void)json_push_kv_str(&blog_input, "idempotency_key",
                               "alice-post-1");
        struct zcl_command_request blog_request = {
            .spec = blog_spec, .input = &blog_input, .view = "normal",
        };
        zcl_command_reply_init(&reply, blog_spec->output_schema);
        zcl_native_handle_blog_anchor(&blog_request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_app_blog_anchor_calls, 1);
        const char *blog_plan_id =
            json_get_str(json_get(&reply.data, "plan_id"));
        ASSERT(blog_plan_id != NULL);
        char blog_plan_id_copy[65];
        (void)snprintf(blog_plan_id_copy, sizeof(blog_plan_id_copy), "%s",
                       blog_plan_id);
        zcl_command_reply_free(&reply);
        (void)json_push_kv_str(&blog_input, "plan_id", blog_plan_id_copy);
        (void)json_push_kv_bool(&blog_input, "confirm", true);
        zcl_command_reply_init(&reply, blog_spec->output_schema);
        zcl_native_handle_blog_anchor(&blog_request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")),
                      "committed");
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_app_blog_anchor_calls, 2);
        ASSERT(json_get_str(json_get(&reply.data, "txid")) != NULL);
        zcl_command_reply_free(&reply);
        json_free(&blog_input);

        /* 6. token.send plans one exact transaction and reserves its inputs;
         * commit names only the durable plan and explicit custody scope. */
        const struct zcl_command_spec *token_spec =
            find_spec(reg, "app.tokens.send");
        ASSERT(token_spec != NULL);
        ASSERT(token_spec->availability == ZCL_COMMAND_READY);
        struct json_value token_plan;
        json_init(&token_plan);
        json_set_object(&token_plan);
        (void)json_push_kv_str(&token_plan, "wallet_scope", "dev");
        (void)json_push_kv_str(
            &token_plan, "token_id",
            "2222222222222222222222222222222222222222222222222222222222222222");
        (void)json_push_kv_str(&token_plan, "to", "t1stub");
        (void)json_push_kv_str(&token_plan, "units", "25");
        (void)json_push_kv_str(&token_plan, "idempotency_key",
                               "native-token-send-1");
        struct zcl_command_request token_plan_req = {
            .spec = token_spec, .input = &token_plan, .view = "normal",
        };
        zcl_command_reply_init(&reply, token_spec->output_schema);
        zcl_native_handle_token_send(&token_plan_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_app_token_send_calls, 1);
        const char *token_plan_id =
            json_get_str(json_get(&reply.data, "plan_id"));
        ASSERT(token_plan_id != NULL);
        char token_plan_id_copy[65];
        (void)snprintf(token_plan_id_copy, sizeof(token_plan_id_copy), "%s",
                       token_plan_id);
        zcl_command_reply_free(&reply);
        (void)json_push_kv_str(&token_plan, "plan_id", token_plan_id_copy);
        (void)json_push_kv_bool(&token_plan, "confirm", true);
        zcl_command_reply_init(&reply, token_spec->output_schema);
        zcl_native_handle_token_send(&token_plan_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_app_token_send_calls, 2);
        ASSERT(json_get_str(json_get(&reply.data, "txid")) != NULL);
        char token_receipt[4096];
        size_t token_receipt_len = json_write(
            &reply.data, token_receipt, sizeof(token_receipt));
        ASSERT(token_receipt_len > 0 &&
               token_receipt_len < sizeof(token_receipt));
        ASSERT(strstr(token_receipt, "t1stub") == NULL);
        ASSERT(strstr(token_receipt, "\"to\"") == NULL);
        zcl_command_reply_free(&reply);
        json_free(&token_plan);

        /* 6. Private seller content is a two-step no-funds app write: plan
         * mints a token and mutates nothing, commit binds the bytes and is
         * the only mutating leg, and neither ever echoes the path. */
        const struct zcl_command_spec *content_spec =
            find_spec(reg, "app.market.content.register");
        ASSERT(content_spec != NULL);
        ASSERT_EQ(content_spec->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(content_spec->confirmation, ZCL_COMMAND_CONFIRM_PLAN_COMMIT);
        struct json_value content_input;
        json_init(&content_input);
        json_set_object(&content_input);
        (void)json_push_kv_str(
            &content_input, "offer_id",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        (void)json_push_kv_str(&content_input, "content_path",
                               "/owner/private/paid-content.bin");
        (void)json_push_kv_str(&content_input, "mode", "plan");
        struct zcl_command_request content_req = {
            .spec = content_spec, .input = &content_input, .view = "normal",
        };
        zcl_command_reply_init(&reply, content_spec->output_schema);
        zcl_native_handle_market_content_register(&content_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(!reply.error.mutated);
        ASSERT_EQ(g_app_market_content_calls, 1);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "status")),
                      "planned");
        ASSERT(!json_get_bool(json_get(&reply.data, "committed")));
        const char *content_plan_token =
            json_get_str(json_get(&reply.data, "plan_token"));
        ASSERT(content_plan_token && strlen(content_plan_token) == 64);
        char content_token_copy[65];
        (void)snprintf(content_token_copy, sizeof(content_token_copy), "%s",
                       content_plan_token);
        char content_rendered[4096];
        size_t content_len = json_write(&reply.data, content_rendered,
                                        sizeof(content_rendered));
        ASSERT(content_len > 0);
        ASSERT(strstr(content_rendered, "/owner/private") == NULL);
        ASSERT(strstr(content_rendered, "content_path") == NULL);
        zcl_command_reply_free(&reply);

        /* A fresh input object: json_push_kv appends rather than replaces,
         * so re-pushing "mode" would leave the first "plan" winning. */
        json_free(&content_input);
        json_init(&content_input);
        json_set_object(&content_input);
        (void)json_push_kv_str(
            &content_input, "offer_id",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        (void)json_push_kv_str(&content_input, "content_path",
                               "/owner/private/paid-content.bin");
        (void)json_push_kv_str(&content_input, "mode", "commit");
        (void)json_push_kv_str(&content_input, "plan_token",
                               content_token_copy);
        content_req.input = &content_input;
        zcl_command_reply_init(&reply, content_spec->output_schema);
        zcl_native_handle_market_content_register(&content_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_app_market_content_calls, 2);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "status")),
                      "registered");
        ASSERT(json_get_bool(json_get(&reply.data, "committed")));
        content_len = json_write(&reply.data, content_rendered,
                                 sizeof(content_rendered));
        ASSERT(content_len > 0);
        ASSERT(strstr(content_rendered, "/owner/private") == NULL);
        ASSERT(strstr(content_rendered, "content_path") == NULL);
        zcl_command_reply_free(&reply);

        /* A contradictory node receipt fails closed and claims no mutation;
         * the committed decision is copied before the body is released. */
        g_app_market_content_malformed = true;
        zcl_command_reply_init(&reply, content_spec->output_schema);
        zcl_native_handle_market_content_register(&content_req, &reply);
        g_app_market_content_malformed = false;
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INTERNAL);
        ASSERT_STR_EQ(reply.error.code, "BAD_RPC_BODY");
        ASSERT(!reply.error.mutated);
        ASSERT_EQ(g_app_market_content_calls, 3);
        zcl_command_reply_free(&reply);
        json_free(&content_input);

        /* 7. Buyer payment is three explicit typed operations. Plan reserves
         * value+fee and emits a path/address-free commit input; commit calls
         * the value-moving RPC once; status is read-only. */
        const struct zcl_command_spec *purchase_plan_spec =
            find_spec(reg, "app.market.purchase.plan");
        const struct zcl_command_spec *purchase_commit_spec =
            find_spec(reg, "app.market.purchase.commit");
        const struct zcl_command_spec *purchase_status_spec =
            find_spec(reg, "app.market.purchase.status");
        ASSERT(purchase_plan_spec && purchase_commit_spec &&
               purchase_status_spec);
        struct json_value purchase_input;
        json_init(&purchase_input);
        json_set_object(&purchase_input);
        (void)json_push_kv_str(&purchase_input, "wallet_scope", "dev");
        (void)json_push_kv_str(
            &purchase_input, "offer_id",
            "2222222222222222222222222222222222222222222222222222222222222222");
        (void)json_push_kv_str(&purchase_input, "source_address",
                               "zs1owner-private-source");
        (void)json_push_kv_int(&purchase_input, "chunk_start", 0);
        (void)json_push_kv_int(&purchase_input, "chunks_paid", 1);
        (void)json_push_kv_str(&purchase_input, "idempotency_key",
                               "native-contract-1");
        struct zcl_command_request purchase_plan_req = {
            .spec = purchase_plan_spec, .input = &purchase_input,
            .view = "normal",
        };
        zcl_command_reply_init(&reply, purchase_plan_spec->output_schema);
        zcl_native_handle_market_purchase_plan(&purchase_plan_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_app_market_purchase_plan_calls, 1);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        const char *purchase_commit_input =
            json_get_str(json_get(&reply.data, "commit_input"));
        ASSERT(purchase_commit_input && purchase_commit_input[0]);
        ASSERT(strstr(purchase_commit_input, "source_address") == NULL);
        ASSERT(strstr(purchase_commit_input, "private-source") == NULL);
        char purchase_rendered[4096];
        size_t purchase_len = json_write(&reply.data, purchase_rendered,
                                         sizeof(purchase_rendered));
        ASSERT(purchase_len > 0);
        ASSERT(strstr(purchase_rendered, "source_address") == NULL);
        ASSERT(strstr(purchase_rendered, "seller") == NULL);
        ASSERT(strstr(purchase_rendered, "memo") == NULL);
        struct json_value purchase_commit_input_json;
        json_init(&purchase_commit_input_json);
        ASSERT(json_read(&purchase_commit_input_json, purchase_commit_input,
                         strlen(purchase_commit_input)));
        char purchase_why[160] = {0};
        ASSERT(zcl_command_registry_input_validate(
            purchase_commit_spec, &purchase_commit_input_json, purchase_why,
            sizeof(purchase_why)));
        zcl_command_reply_free(&reply);
        json_free(&purchase_input);

        struct zcl_command_request purchase_commit_req = {
            .spec = purchase_commit_spec,
            .input = &purchase_commit_input_json, .view = "normal",
        };
        zcl_command_reply_init(&reply, purchase_commit_spec->output_schema);
        zcl_native_handle_market_purchase_commit(&purchase_commit_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_app_market_purchase_commit_calls, 1);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")),
                      "committed");
        ASSERT(json_get_str(json_get(&reply.data, "txid")) != NULL);
        ASSERT(json_get_str(json_get(&reply.data, "claim_id")) != NULL);
        zcl_command_reply_free(&reply);

        struct json_value purchase_status_input;
        json_init(&purchase_status_input);
        json_set_object(&purchase_status_input);
        (void)json_push_kv_str(
            &purchase_status_input, "plan_id",
            json_get_str(json_get(&purchase_commit_input_json, "plan_id")));
        struct zcl_command_request purchase_status_req = {
            .spec = purchase_status_spec, .input = &purchase_status_input,
            .view = "normal",
        };
        zcl_command_reply_init(&reply, purchase_status_spec->output_schema);
        zcl_native_handle_market_purchase_status(&purchase_status_req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(!reply.error.mutated);
        ASSERT_EQ(g_app_market_purchase_status_calls, 1);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "status");
        zcl_command_reply_free(&reply);
        json_free(&purchase_status_input);

        const struct zcl_command_spec *purchase_retrieve_spec =
            find_spec(reg, "app.market.purchase.retrieve");
        ASSERT(purchase_retrieve_spec != NULL);
        struct json_value purchase_retrieve_input;
        json_init(&purchase_retrieve_input);
        json_set_object(&purchase_retrieve_input);
        (void)json_push_kv_str(
            &purchase_retrieve_input, "plan_id",
            json_get_str(json_get(&purchase_commit_input_json, "plan_id")));
        (void)json_push_kv_str(&purchase_retrieve_input, "destination_path",
                               "/owner/private/purchased.bin");
        struct zcl_command_request purchase_retrieve_req = {
            .spec = purchase_retrieve_spec,
            .input = &purchase_retrieve_input, .view = "normal",
        };
        zcl_command_reply_init(&reply, purchase_retrieve_spec->output_schema);
        zcl_native_handle_market_purchase_retrieve(&purchase_retrieve_req,
                                                   &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_app_market_purchase_retrieve_calls, 1);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")),
                      "retrieved");
        char retrieved_rendered[4096];
        size_t retrieved_len = json_write(&reply.data, retrieved_rendered,
                                           sizeof(retrieved_rendered));
        ASSERT(retrieved_len > 0);
        ASSERT(strstr(retrieved_rendered, "destination_path") == NULL);
        ASSERT(strstr(retrieved_rendered, "/owner/private") == NULL);
        ASSERT(strstr(retrieved_rendered, "endpoint") == NULL);
        ASSERT(strstr(retrieved_rendered, "buyer_seed") == NULL);
        zcl_command_reply_free(&reply);
        json_free(&purchase_retrieve_input);
        json_free(&purchase_commit_input_json);

        /* 8. messaging.send picks the recipient key its channel names: the p2p
         *    channel demands peer_id and refuses before touching the node. */
        const struct zcl_command_spec *send_spec =
            find_spec(reg, "app.messaging.send");
        ASSERT(send_spec != NULL);
        ASSERT(send_spec->availability == ZCL_COMMAND_READY);
        struct json_value nopeer;
        json_init(&nopeer);
        json_set_object(&nopeer);
        (void)json_push_kv_str(&nopeer, "message", "hi");
        (void)json_push_kv_bool(&nopeer, "confirm", true);
        struct zcl_command_request req_nopeer = {
            .spec = send_spec, .input = &nopeer, .view = "normal",
        };
        zcl_command_reply_init(&reply, send_spec->output_schema);
        zcl_native_handle_message_send(&req_nopeer, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "MISSING_INPUT");
        ASSERT_EQ(g_app_msg_send_calls, 0);
        zcl_command_reply_free(&reply);
        json_free(&nopeer);

        struct json_value p2p;
        json_init(&p2p);
        json_set_object(&p2p);
        (void)json_push_kv_str(&p2p, "message", "hi");
        (void)json_push_kv_int(&p2p, "peer_id", 7);
        (void)json_push_kv_bool(&p2p, "confirm", true);
        struct zcl_command_request req_p2p = {
            .spec = send_spec, .input = &p2p, .view = "normal",
        };
        zcl_command_reply_init(&reply, send_spec->output_schema);
        zcl_native_handle_message_send(&req_p2p, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_app_msg_send_calls, 1);
        ASSERT(json_get_str(json_get(&reply.data, "msg_id")) != NULL);
        zcl_command_reply_free(&reply);
        /* The same input WITHOUT confirm must plan, not send again. */
        struct json_value p2p_plan;
        json_init(&p2p_plan);
        json_copy(&p2p_plan, &p2p);
        json_free(&p2p);
        json_init(&p2p);
        json_set_object(&p2p);
        (void)json_push_kv_str(&p2p, "message", "hi");
        (void)json_push_kv_int(&p2p, "peer_id", 7);
        struct zcl_command_request req_p2p_plan = {
            .spec = send_spec, .input = &p2p, .view = "normal",
        };
        zcl_command_reply_init(&reply, send_spec->output_schema);
        zcl_native_handle_message_send(&req_p2p_plan, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT(!json_get_bool(json_get(&reply.data, "spends_funds")));
        ASSERT_EQ(g_app_msg_send_calls, 1);
        zcl_command_reply_free(&reply);
        json_free(&p2p);
        json_free(&p2p_plan);

        node_rpc_client_set_test_hook(NULL);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* ── a bare {ok:false} ZSLP refusal must surface the node's own code/message ─
 * A body with no "error" key and no "status" field (e.g.
 * WALLET_NOT_ENCRYPTED) must be decoded as native_overlay_intent_command.c
 * does, not reported as a status mismatch. */
static char *zslp_wallet_not_encrypted_stub_rpc(const char *method,
                                                const char *params_json)
{
    (void)params_json;
    if (method && strcmp(method, "zslp_intent") == 0)
        return strdup("{\"ok\":false,\"code\":\"WALLET_NOT_ENCRYPTED\","
                      "\"message\":\"wallet must be encrypted before a "
                      "ZSLP transfer can be planned\",\"retryable\":false}");
    return NULL;
}

/* The ZSLP plan leg refuses an absent AND an empty required text field with
 * MISSING_INPUT before any RPC (the JSON reader returns "" for absent keys,
 * never NULL). */
static int test_zslp_plan_requires_named_inputs(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();

    TEST("zslp intent plan: an absent or empty required field is refused "
         "before any RPC") {
        g_app_token_send_calls = 0;
        node_rpc_client_set_test_hook(app_write_stub_rpc);

        const struct zcl_command_spec *token_spec =
            find_spec(reg, "app.tokens.send");
        ASSERT(token_spec != NULL);

        struct zcl_command_reply reply;
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "wallet_scope", "dev");
        (void)json_push_kv_str(
            &input, "token_id",
            "2222222222222222222222222222222222222222222222222222222222222222");
        (void)json_push_kv_str(&input, "to", "t1stub");
        (void)json_push_kv_str(&input, "units", "25");
        struct zcl_command_request request = {
            .spec = token_spec, .input = &input, .view = "normal",
        };

        /* No idempotency_key at all. */
        zcl_command_reply_init(&reply, token_spec->output_schema);
        zcl_native_handle_token_send(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "MISSING_INPUT");
        ASSERT(!reply.error.mutated);
        ASSERT_EQ(g_app_token_send_calls, 0);
        zcl_command_reply_free(&reply);

        /* An empty idempotency_key is the same request wearing a key. */
        (void)json_push_kv_str(&input, "idempotency_key", "");
        zcl_command_reply_init(&reply, token_spec->output_schema);
        zcl_native_handle_token_send(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "MISSING_INPUT");
        ASSERT(!reply.error.mutated);
        ASSERT_EQ(g_app_token_send_calls, 0);
        zcl_command_reply_free(&reply);
        json_free(&input);

        /* The same hole seen from the operation side: an empty recipient is
         * not a recipient. */
        struct json_value empty_to;
        json_init(&empty_to);
        json_set_object(&empty_to);
        (void)json_push_kv_str(&empty_to, "wallet_scope", "dev");
        (void)json_push_kv_str(
            &empty_to, "token_id",
            "2222222222222222222222222222222222222222222222222222222222222222");
        (void)json_push_kv_str(&empty_to, "to", "");
        (void)json_push_kv_str(&empty_to, "units", "25");
        (void)json_push_kv_str(&empty_to, "idempotency_key",
                               "native-token-send-2");
        struct zcl_command_request empty_to_request = {
            .spec = token_spec, .input = &empty_to, .view = "normal",
        };
        zcl_command_reply_init(&reply, token_spec->output_schema);
        zcl_native_handle_token_send(&empty_to_request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "MISSING_INPUT");
        ASSERT(!reply.error.mutated);
        ASSERT_EQ(g_app_token_send_calls, 0);
        zcl_command_reply_free(&reply);
        json_free(&empty_to);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_zslp_intent_refusal_surfaces_node_message(void)
{
    int failures = 0;
    TEST("zslp intent plan: a bare {ok:false} refusal surfaces the node's "
         "own code and message, not \"expected planned, got absent\"") {
        const struct zcl_command_spec *token_spec =
            find_spec(zcl_command_catalog(), "app.tokens.send");
        ASSERT(token_spec != NULL);
        struct json_value plan_in;
        json_init(&plan_in);
        json_set_object(&plan_in);
        (void)json_push_kv_str(&plan_in, "wallet_scope", "dev");
        (void)json_push_kv_str(
            &plan_in, "token_id",
            "2222222222222222222222222222222222222222222222222222222222222222");
        (void)json_push_kv_str(&plan_in, "to", "t1stub");
        (void)json_push_kv_str(&plan_in, "units", "25");
        (void)json_push_kv_str(&plan_in, "idempotency_key",
                               "native-token-send-refusal-1");
        struct zcl_command_request req = {
            .spec = token_spec, .input = &plan_in, .view = "normal",
        };
        struct zcl_command_reply reply;
        node_rpc_client_set_test_hook(zslp_wallet_not_encrypted_stub_rpc);
        zcl_command_reply_init(&reply, token_spec->output_schema);
        zcl_native_handle_token_send(&req, &reply);
        node_rpc_client_set_test_hook(NULL);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(reply.error.code, "WALLET_NOT_ENCRYPTED");
        ASSERT_STR_EQ(reply.error.message,
                      "wallet must be encrypted before a ZSLP transfer can "
                      "be planned");
        ASSERT(!reply.error.retryable);
        ASSERT(strstr(reply.error.message, "expected planned") == NULL);
        ASSERT(!reply.error.mutated);
        zcl_command_reply_free(&reply);
        json_free(&plan_in);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* ── a node that answers only PART of a reply must read as a slow node ─────
 * A deadline firing while the handler waits leaves only the header
 * fragment; rpc_client.c names the truncation instead of a body-shape
 * error. Driven through zcl_command_registry_execute_json over a REAL
 * socket and asserted on the RENDERED BYTES. */
struct partial_reply_server {
    int listen_fd;
    int accepted_fd;
};

static bool partial_reply_consume_request(int fd)
{
    char request[4096];
    size_t have = 0;
    while (have + 1 < sizeof(request)) {
        ssize_t got = recv(fd, request + have, sizeof(request) - have - 1, 0);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            return false;
        have += (size_t)got;
        request[have] = 0;
        char *headers_end = strstr(request, "\r\n\r\n");
        if (!headers_end)
            continue;
        char *content_length = strstr(request, "Content-Length:");
        if (!content_length || content_length >= headers_end)
            return false;
        errno = 0;
        char *end = NULL;
        unsigned long body_len = strtoul(
            content_length + strlen("Content-Length:"), &end, 10);
        size_t header_len = (size_t)(headers_end + 4 - request);
        if (errno != 0 || !end || end <= content_length ||
            body_len > sizeof(request) - header_len - 1)
            return false;
        if (have >= header_len + (size_t)body_len)
            return true;
    }
    return false;
}

static void *delayed_vault_plan_serve(void *arg)
{
    struct partial_reply_server *s = arg;
#if defined(_WIN32)
    platform_socket_pollfd pfd = {
        .fd = (platform_socket_t)(intptr_t)s->listen_fd,
        .events = PLATFORM_SOCKET_POLL_READ,
    };
    int ready = platform_socket_poll(&pfd, 1, 2000);
#else
    struct pollfd pfd = { .fd = s->listen_fd, .events = POLLIN };
    int ready;
    do {
        ready = poll(&pfd, 1, 2000);
    } while (ready < 0 && errno == EINTR);
#endif
    if (ready <= 0)
        return NULL;
    int fd = accept(s->listen_fd, NULL, NULL);
    if (fd < 0)
        return NULL;
    s->accepted_fd = fd;

    /* Consume the bounded POST first: closing with unread request bytes
     * may RST on Darwin and drop the response. */
    if (!partial_reply_consume_request(fd)) {
        close(fd);
        s->accepted_fd = -1;
        return NULL;
    }

    /* Longer than the deliberately tiny generic test deadline below, but
     * comfortably inside the compile-time vault proof budget. */
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 350 * 1000 * 1000 };
    (void)nanosleep(&ts, NULL);
    static const char body[] =
        "{\"result\":{\"ok\":true,\"idempotent_plan\":true},"
        "\"error\":null,\"id\":1}";
    char hdr[256];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n",
        sizeof(body) - 1);
    (void)!write(fd, hdr, (size_t)hlen);
    (void)!write(fd, body, sizeof(body) - 1);
    close(fd);
    s->accepted_fd = -1;
    return NULL;
}

static int test_vault_proof_commit_uses_long_rpc_deadline(void)
{
    int failures = 0;
    pthread_t th = 0;
    bool joined = false;
    struct partial_reply_server srv = { .listen_fd = -1, .accepted_fd = -1 };
    char *dir = NULL;

    TEST("vault.intent.commit: proof work can outlive the generic RPC "
         "deadline and still return a valid typed result") {
        node_rpc_client_set_test_hook(NULL);
        srv.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        ASSERT(srv.listen_fd >= 0);
        struct sockaddr_in addr = { 0 };
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(0);
        ASSERT(bind(srv.listen_fd, (struct sockaddr *)&addr,
                    sizeof(addr)) == 0);
        socklen_t alen = sizeof(addr);
        ASSERT(getsockname(srv.listen_fd, (struct sockaddr *)&addr,
                           &alen) == 0);
        ASSERT(listen(srv.listen_fd, 1) == 0);
        ASSERT(pthread_create(&th, NULL, delayed_vault_plan_serve, &srv) == 0);

        char dir_template[] = "/tmp/zcl-vault-proof-rpc-XXXXXX";
        dir = strdup(mkdtemp(dir_template));
        ASSERT(dir != NULL);
        char cookie_path[320];
        (void)snprintf(cookie_path, sizeof(cookie_path), "%s/.cookie", dir);
        FILE *cf = fopen(cookie_path, "w");
        ASSERT(cf != NULL);
        (void)fprintf(cf, "dummyuser:dummypass\n");
        (void)fclose(cf);
        zcl_native_bridge_bind_rpc(dir, (int)ntohs(addr.sin_port));
        ASSERT(setenv("ZCL_RPC_DEADLINE_MS", "100", 1) == 0);

        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        struct zcl_command_request request = { .input = &input };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.vault_intent_commit.v1");
        zcl_native_handle_vault_intent_commit(&request, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(&reply.data, "ok")));
        ASSERT(json_get_bool(json_get(&reply.data, "idempotent_plan")));
        zcl_command_reply_free(&reply);
        json_free(&input);
        (void)unsetenv("ZCL_RPC_DEADLINE_MS");
        PASS();
    } _test_next:;

    if (srv.listen_fd >= 0) {
        close(srv.listen_fd);
        srv.listen_fd = -1;
    }
    if (th) {
        (void)pthread_join(th, NULL);
        joined = true;
    }
    if (srv.accepted_fd >= 0)
        close(srv.accepted_fd);
    if (th && !joined)
        (void)pthread_join(th, NULL);
    if (dir) {
        char cookie_path[320];
        (void)snprintf(cookie_path, sizeof(cookie_path), "%s/.cookie", dir);
        (void)unlink(cookie_path);
        (void)rmdir(dir);
        free(dir);
    }
    (void)unsetenv("ZCL_RPC_DEADLINE_MS");
    zcl_native_bridge_bind_rpc("", 0);
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static void *partial_reply_serve(void *arg)
{
    struct partial_reply_server *s = arg;
    /* Send the response HEADERS only, then close: the shape of a proof
     * request whose method deadline fired (recv() sees EOF). */
    int fd = accept(s->listen_fd, NULL, NULL);
    if (fd < 0)
        return NULL;
    s->accepted_fd = fd;

    /* Consume the bounded request framing before closing: closing with
     * unread request bytes can RST the client before it reads the reply. */
    if (!partial_reply_consume_request(fd)) {
        close(fd);
        s->accepted_fd = -1;
        return NULL;
    }
    static const char hdr[] =
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: 64\r\nConnection: close\r\n\r\n";
    (void)!write(fd, hdr, sizeof(hdr) - 1);
    close(fd);
    s->accepted_fd = -1;
    return NULL;
}

static void *supervisor_refusal_serve(void *arg)
{
    struct partial_reply_server *s = arg;
#if defined(_WIN32)
    platform_socket_pollfd pfd = {.fd = (platform_socket_t)(intptr_t)s->listen_fd, .events = PLATFORM_SOCKET_POLL_READ};
    int ready = platform_socket_poll(&pfd, 1, 2000);
#else
    struct pollfd pfd = {.fd = s->listen_fd, .events = POLLIN};
    int ready;
    do { ready = poll(&pfd, 1, 2000); } while (ready < 0 && errno == EINTR);
#endif
    if (ready <= 0) return NULL;
    int fd = accept(s->listen_fd, NULL, NULL);
    if (fd < 0) return NULL;
    s->accepted_fd = fd;
    if (partial_reply_consume_request(fd)) {
        static const char body[] = "{\"result\":null,\"error\":\"dumpstate: dump function returned false\",\"id\":1}";
        char hdr[256];
        int n = snprintf(hdr, sizeof hdr, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", sizeof(body) - 1);
        if (n > 0 && (size_t)n < sizeof hdr) {
            (void)!write(fd, hdr, (size_t)n);
            (void)!write(fd, body, sizeof(body) - 1);
        }
    }
    close(fd); s->accepted_fd = -1;
    return NULL;
}

static int test_supervisor_key_wire_refusal(void)
{
    int failures = 0;
    pthread_t th = 0;
    struct partial_reply_server srv = {.listen_fd = -1, .accepted_fd = -1};
    char dir[PATH_MAX] = {0};
    struct json_value input = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.ops_state.v1");
    TEST("ops.state names the supervisor keyed refusal from real RPC wire") {
        srv.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        ASSERT(srv.listen_fd >= 0);
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET; addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT(bind(srv.listen_fd, (struct sockaddr *)&addr, sizeof addr) == 0);
        socklen_t len = sizeof addr;
        ASSERT(getsockname(srv.listen_fd, (struct sockaddr *)&addr, &len) == 0);
        ASSERT(listen(srv.listen_fd, 1) == 0);
        test_make_tmpdir(dir, sizeof dir, "native_api", "supervisor-rpc");
        struct stat st;
        ASSERT(dir[0] && stat(dir, &st) == 0 && S_ISDIR(st.st_mode));
        char cookie[PATH_MAX + 16]; snprintf(cookie, sizeof cookie, "%s/.cookie", dir);
        FILE *f = fopen(cookie, "w"); ASSERT(f);
        bool written = fputs("dummyuser:dummypass\n", f) >= 0;
        if (fclose(f) != 0) written = false;
        ASSERT(written);
        ASSERT(pthread_create(&th, NULL, supervisor_refusal_serve, &srv) == 0);
        node_rpc_client_set_test_hook(NULL);
        zcl_native_bridge_bind_rpc(dir, (int)ntohs(addr.sin_port));
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "subsystem", "supervisor"));
        ASSERT(json_push_kv_str(&input, "key", "summary"));
        struct zcl_command_request request = {.input = &input};
        zcl_native_handle_ops_state(&request, &reply);
        ASSERT_STR_EQ(reply.error.code, "STATE_KEY_UNAVAILABLE");
        ASSERT(!reply.error.mutated);
        PASS();
    } _test_next:;
    if (srv.listen_fd >= 0) close(srv.listen_fd);
    if (th) (void)pthread_join(th, NULL);
    if (srv.accepted_fd >= 0) close(srv.accepted_fd);
    if (dir[0]) { char cookie[PATH_MAX + 16]; snprintf(cookie, sizeof cookie, "%s/.cookie", dir); unlink(cookie); rmdir(dir); }
    zcl_native_bridge_bind_rpc("", 0);
    json_free(&input); zcl_command_reply_free(&reply);
    return failures;
}

static int test_partial_rpc_reply_names_the_timeout(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char *dir = NULL;
    pthread_t th = 0;
    bool joined = false;
    struct partial_reply_server srv = { .listen_fd = -1, .accepted_fd = -1 };
    char *out = malloc(ZCL_COMMAND_LIST_BUDGET + 1);

    TEST("core.wallet.utxo.list: a node that closes after only the HTTP "
        "headers renders a named transport truncation, never "
        "'unparseable body'") {
        ASSERT(out != NULL);
        node_rpc_client_set_test_hook(NULL);

        srv.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        ASSERT(srv.listen_fd >= 0);
        struct sockaddr_in addr = { 0 };
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(0);
        int reuse = 1;
        setsockopt(srv.listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse,
                   sizeof(reuse));
        ASSERT(bind(srv.listen_fd, (struct sockaddr *)&addr,
                    sizeof(addr)) == 0);
        socklen_t alen = sizeof(addr);
        ASSERT(getsockname(srv.listen_fd, (struct sockaddr *)&addr,
                           &alen) == 0);
        uint16_t port = ntohs(addr.sin_port);
        ASSERT(listen(srv.listen_fd, 1) == 0);
        ASSERT(pthread_create(&th, NULL, partial_reply_serve, &srv) == 0);

        char dir_template[] = "/tmp/zcl-partial-reply-XXXXXX";
        dir = strdup(mkdtemp(dir_template));
        ASSERT(dir != NULL);
        char cookie_path[320];
        (void)snprintf(cookie_path, sizeof(cookie_path), "%s/.cookie", dir);
        FILE *cf = fopen(cookie_path, "w");
        ASSERT(cf != NULL);
        (void)fprintf(cf, "dummyuser:dummypass\n");
        (void)fclose(cf);
        node_rpc_client_init(dir, (int)port);
        /* Proves EOF classification, not latency; allow a generous
         * scheduler window so starvation cannot become a client timeout. */
        ASSERT(setenv("ZCL_RPC_DEADLINE_MS", "2000", 1) == 0);

        const struct zcl_command_spec *s =
            find_spec(reg, "core.wallet.utxo.list");
        ASSERT(s != NULL);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
        bool dispatched = exec_leaf(reg, s, out,
                                    ZCL_COMMAND_LIST_BUDGET + 1, &code);
        (void)unsetenv("ZCL_RPC_DEADLINE_MS");
        ASSERT(dispatched);

        /* The rendered bytes are the contract: a busy node is named as one. */
        ASSERT(strstr(out, "unparseable body") == NULL);
        if (strstr(out, "truncated reply") == NULL)
            fprintf(stderr, "partial reply rendered unexpected body: %s\n",
                    out);
        ASSERT(strstr(out, "truncated reply") != NULL);
        ASSERT(strstr(out, "\"ok\":false") != NULL);
        PASS();
    } _test_next:;
    if (srv.listen_fd >= 0) {
        int lf = srv.listen_fd;
        srv.listen_fd = -1;
        if (th) {
            (void)pthread_join(th, NULL);
            joined = true;
        }
        if (srv.accepted_fd >= 0)
            close(srv.accepted_fd);
        close(lf);
    }
    if (th && !joined)
        (void)pthread_join(th, NULL);
    if (dir) {
        char rmcmd[512];
        (void)snprintf(rmcmd, sizeof(rmcmd), "rm -rf %s", dir);
         TEST_DISCARD(system(rmcmd));
        free(dir);
    }
    free(out);
    (void)unsetenv("ZCL_RPC_DEADLINE_MS");
    node_rpc_client_init("", 0);
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static char *board_unavailable_rpc(const char *method, const char *params)
{
    (void)method;
    (void)params;
    return NULL;
}

static int test_board_unavailable_guides_instance_selection(void)
{
    int failures = 0;
    TEST("board unavailable guides explicit instance selection without startup") {
        const struct zcl_command_spec *spec =
            find_spec(zcl_command_catalog(), "fleet.board.status");
        ASSERT(spec != NULL);
        struct zcl_command_request req = {.spec = spec, .view = "normal"};
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, spec->output_schema);
        node_rpc_client_set_test_hook(board_unavailable_rpc);
        zcl_native_handle_fleet_board_status(&req, &reply);
        node_rpc_client_set_test_hook(NULL);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_TRANSIENT);
        ASSERT_STR_EQ(reply.error.code, "NODE_UNAVAILABLE");
        ASSERT(!reply.error.mutated);
        ASSERT(strstr(reply.error.message, "-rpcport=") != NULL);
        ASSERT(strstr(reply.error.message, "-daemon") == NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* A node whose image lacks the fleet_board RPC answers JSON-RPC -32601
 * "Method not found", bare or enveloped; distinct from a NULL (no answer)
 * reply. fleet.board.status is a ready menu leaf, so that answer is the
 * peer-lacks sentence, not UNKNOWN_OP and not BOARD_RPC_UNSUPPORTED. */
static char *board_method_not_found_bare_rpc(const char *method,
                                             const char *params)
{
    (void)method;
    (void)params;
    return strdup("{\"code\":-32601,\"message\":\"Method not found\"}");
}

static char *board_method_not_found_enveloped_rpc(const char *method,
                                                   const char *params)
{
    (void)method;
    (void)params;
    return strdup("{\"result\":null,\"error\":{\"code\":-32601,"
                 "\"message\":\"Method not found\"},\"id\":1}");
}

/* One case body shared by the bare and enveloped fixtures: only the hook
 * differs, so the assertions cannot silently drift between the two. */
static int test_board_method_not_found_case(node_rpc_test_fn hook)
{
    int failures = 0;
    TEST("board method-not-found on ready status says the peer lacks it") {
        const struct zcl_command_spec *spec =
            find_spec(zcl_command_catalog(), "fleet.board.status");
        ASSERT(spec != NULL);
        ASSERT(spec->availability == ZCL_COMMAND_READY);
        ASSERT(spec->handler != NULL);
        struct zcl_command_request req = {.spec = spec, .view = "normal"};
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, spec->output_schema);
        node_rpc_client_set_test_hook(hook);
        zcl_native_handle_fleet_board_status(&req, &reply);
        node_rpc_client_set_test_hook(NULL);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "PEER_LACKS_OP");
        ASSERT_STR_EQ(reply.error.message, "peer lacks op status, restart node");
        ASSERT(strcmp(reply.error.code, "NODE_UNAVAILABLE") != 0);
        ASSERT(strcmp(reply.error.code, "BOARD_RPC_UNSUPPORTED") != 0);
        ASSERT(strstr(reply.error.code, "UNKNOWN_OP") == NULL);
        ASSERT(strstr(reply.error.message, "UNKNOWN_OP") == NULL);
        ASSERT(!reply.error.mutated);
        ASSERT(strstr(reply.error.message, "did not answer") == NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_board_method_not_found_bare(void)
{
    return test_board_method_not_found_case(board_method_not_found_bare_rpc);
}

static int test_board_method_not_found_enveloped(void)
{
    return test_board_method_not_found_case(
        board_method_not_found_enveloped_rpc);
}

/* Capture the linked production parser/CLI, never an independently built
 * executable whose source may differ from this test generation. */
static bool read_cli_recovery(int fd, char *out, size_t cap)
{
    if (!out || cap < 2) return false;
    if (lseek(fd, 0, SEEK_SET) < 0) return false;
    ssize_t got = read(fd, out, cap - 1);
    if (got <= 0) return false;
    out[got] = '\0';
    char extra;
    return read(fd, &extra, 1) == 0;
}

static bool capture_cli_recovery(size_t row, char *out, size_t cap, int *rc)
{
    static const char *const options[] = {"--after=-1", "--heartbeat-ms=99"};
    const char *const args[] = {"find", "9223372036854775808", "--format=json"};
    char dir[PATH_MAX], path[PATH_MAX];
    test_make_tmpdir(dir, sizeof(dir), "native_api", "cli_recovery");
    int n = snprintf(path, sizeof(path), "%s/stdout", dir);
    bool ok = false;
    int saved = -1, fd = -1;
    if (n <= 0 || (size_t)n >= sizeof(path)) goto cleanup;
    fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || fflush(stdout) != 0) goto cleanup;
    saved = dup(STDOUT_FILENO);
    if (saved < 0) goto cleanup;
    if (dup2(fd, STDOUT_FILENO) < 0) goto cleanup;
    if (row < 2)
        *rc = zcl_native_dev_events_flags_for_test(&options[row], 1);
    else
        *rc = zcl_native_command_main("code", args, 3, dir, 0,
                                      CHAIN_MAIN, true);
    ok = fflush(stdout) == 0;
cleanup:
    if (saved >= 0) {
        if (dup2(saved, STDOUT_FILENO) < 0) ok = false;
        close(saved);
    }
    if (ok) ok = read_cli_recovery(fd, out, cap);
    if (fd >= 0) close(fd);
    test_cleanup_tmpdir(dir);
    return ok;
}

static bool cli_recovery_matches(const struct json_value *doc, size_t row)
{
    const struct json_value *error = json_get(doc, "error");
    const struct json_value *next = json_get(doc, "next");
    if (!next || next->type != JSON_ARR) return false;
    const char *action = json_get_str(json_get(error, "next_action"));
    if (row == 2)
        return next->num_children == 0 &&
               strcmp(action, "inspect the command contract") == 0;
    if (!validate_emitted_next(doc, 0, "discover.schema")) return false;
    const struct json_value *item = &next->children[0];
    const char *reason = json_get_str(json_get(item, "reason"));
    const char *path = json_get_str(json_get(json_get(item, "input"), "path"));
    const char *expected = row == 0
        ? "inspect the schema and set --after to a nonnegative integer"
        : "inspect the schema and set --heartbeat-ms to 100..300000";
    return next->num_children == 1 && strcmp(path, "dev.loop.events") == 0 &&
           strcmp(reason, expected) == 0 &&
           strcmp(action, reason) == 0;
}

static int test_cli_error_recovery_next(void)
{
    int failures = 0;
    TEST("CLI invalid event options and empty-next errors name their recovery") {
        for (size_t row = 0; row < 3; row++) {
            char out[8192];
            int rc = -1;
            ASSERT(capture_cli_recovery(row, out, sizeof(out), &rc));
            ASSERT_EQ(rc, row == 2 ? ZCL_COMMAND_EXIT_INTERNAL : ZCL_COMMAND_EXIT_INVALID);
            struct json_value doc;
            json_init(&doc);
            bool parsed = json_read(&doc, out, strlen(out));
            bool matched = parsed && cli_recovery_matches(&doc, row);
            bool envelope = parsed &&
                strcmp(json_get_str(json_get(&doc, "schema")), "zcl.result.v1") == 0 &&
                !json_get_bool(json_get(&doc, "ok"));
            const char *code = json_get_str(json_get(json_get(&doc, "error"), "code"));
            bool code_ok = strcmp(code, row == 2 ? "BAD_INPUT" :
                                  "INVALID_SUBSCRIPTION_CURSOR") == 0;
            json_free(&doc);
            ASSERT(envelope);
            ASSERT(code_ok);
            ASSERT(matched);
        }
        PASS();
    } _test_next:;
    return failures;
}

static unsigned g_logs_rpc_calls;
static bool g_logs_rpc_null;
static bool g_logs_rpc_params_match;

static char *logs_serialization_mock_rpc(const char *method, const char *params)
{
    ++g_logs_rpc_calls;
    g_logs_rpc_params_match = strcmp(method, "getnodelog") == 0 &&
        strcmp(params, "[\"blocker\",300,50,\"all\"]") == 0;
    return g_logs_rpc_null ? NULL : zcl_strdup("{}", "logs RPC fixture");
}

/* Assertion helpers share the regression row's failure path and keep each
 * phase's assertion count bounded. */
static int logs_assert_internal(const struct zcl_command_reply *reply)
{
    int failures = 0;
    ASSERT_EQ(g_logs_rpc_calls, 0);
    ASSERT_EQ(reply->exit_code, ZCL_COMMAND_EXIT_INTERNAL);
    ASSERT(reply->status == ZCL_COMMAND_STATUS_FAILED);
    ASSERT(!reply->error.retryable);
    ASSERT_STR_EQ(reply->error.code, "TOOL_ERROR");
    ASSERT(strstr(reply->error.message, "serialize local getnodelog parameters"));
    ASSERT(strstr(reply->error.message, "returned null") == NULL);
_test_next:
    return failures;
}

static int logs_assert_unavailable(const struct zcl_command_reply *reply)
{
    int failures = 0;
    ASSERT_EQ(g_logs_rpc_calls, 1);
    ASSERT(g_logs_rpc_params_match);
    ASSERT_EQ(reply->exit_code, ZCL_COMMAND_EXIT_TRANSIENT);
    ASSERT(reply->status == ZCL_COMMAND_STATUS_BLOCKED);
    ASSERT(reply->error.retryable);
    ASSERT_STR_EQ(reply->error.message, "RPC getnodelog returned null");
_test_next:
    return failures;
}

static int logs_assert_success(const struct zcl_command_reply *reply)
{
    int failures = 0;
    ASSERT_EQ(g_logs_rpc_calls, 1);
    ASSERT(g_logs_rpc_params_match);
    ASSERT_EQ(reply->exit_code, ZCL_COMMAND_EXIT_OK);
    ASSERT(reply->status == ZCL_COMMAND_STATUS_PASSED);
_test_next:
    return failures;
}

static int test_logs_local_serialization_failure(void)
{
    int failures = 0;
    struct json_value input;
    json_init(&input);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.ops_logs.v1");
    TEST("ops.logs: local encoding failure is internal before RPC") {
        const struct zcl_command_spec *spec =
            find_spec(zcl_command_catalog(), "ops.logs");
        ASSERT(spec != NULL);
        ASSERT(json_read(&input, "{\"pattern\":\"blocker\"}",
                         strlen("{\"pattern\":\"blocker\"}")));
        struct zcl_command_request req = {
            .spec = spec, .input = &input, .view = "normal"
        };
        g_logs_rpc_calls = 0;
        g_logs_rpc_null = false;
        g_logs_rpc_params_match = false;
        node_rpc_client_set_test_hook(logs_serialization_mock_rpc);
        zcl_alloc_fault_fail_next("rpc argument json");
        zcl_native_bridge_command(&req, &reply);
        zcl_alloc_fault_clear();
        ASSERT_EQ(logs_assert_internal(&reply), 0);
        zcl_command_reply_free(&reply);
        zcl_command_reply_init(&reply, "zcl.ops_logs.v1");

        g_logs_rpc_null = true;
        zcl_native_bridge_command(&req, &reply);
        ASSERT_EQ(logs_assert_unavailable(&reply), 0);
        zcl_command_reply_free(&reply);
        zcl_command_reply_init(&reply, "zcl.ops_logs.v1");

        g_logs_rpc_calls = 0;
        g_logs_rpc_null = false;
        zcl_native_bridge_command(&req, &reply);
        ASSERT_EQ(logs_assert_success(&reply), 0);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    node_rpc_client_set_test_hook(NULL);
    g_logs_rpc_calls = 0;
    g_logs_rpc_null = false;
    g_logs_rpc_params_match = false;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return failures;
}

static bool api_schema_projection(const char *path, const char *field,
                                    const char *expected)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.command_schema.v1");
    struct zcl_command_request request = { .input = &input };
    bool ok = json_push_kv_str(&input, "path", path);
    if (ok)
        zcl_native_handle_discover_schema(&request, &reply);
    const struct json_value *transport = json_get(&reply.data, "input_transport");
    const struct json_value *fields = json_get(transport, "fields");
    const struct json_value *shape = json_get(fields, field);
    const char *type = json_get_str(json_get(shape, "type"));
    ok = ok && reply.exit_code == ZCL_COMMAND_EXIT_OK && type &&
         strcmp(type, expected) == 0 &&
         !json_get(shape, "required") &&
         json_get(transport, "complete") &&
         !json_get(transport, "complete")->val.b &&
         json_get(transport, "handler_constraints_included") &&
         !json_get(transport, "handler_constraints_included")->val.b;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static bool api_schema_int_is(const struct json_value *v, const char *key,
                               int64_t expected)
{
    const struct json_value *field = json_get(v, key);
    return field && field->type == JSON_INT && json_get_int(field) == expected;
}

static bool api_schema_array_bounds(const struct json_value *shape, bool dual)
{
    const struct json_value *item = json_get(shape, "items");
    bool ok = api_schema_int_is(shape, "min_items", 0) &&
        api_schema_int_is(shape, "max_items", 256) &&
        api_schema_int_is(item, "min_bytes", 1) &&
        api_schema_int_is(item, "max_bytes", 1024);
    const struct json_value *also = json_get(shape, "also_accepts");
    if (!dual)
        return ok && !also;
    const char *type = json_get_str(json_get(also, "type"));
    return ok && type && strcmp(type, "string") == 0 &&
        api_schema_int_is(also, "min_bytes", 1) &&
        api_schema_int_is(also, "max_bytes", 4096);
}

static bool api_schema_claim_fields(const struct json_value *fields)
{
    const struct json_value *story = json_get(fields, "story");
    const struct json_value *represented = json_get(story, "represented");
    return fields->num_children == 6 && json_get(fields, "exclusive_owner") && represented &&
        represented->type == JSON_BOOL && !represented->val.b &&
        story->num_children == 1 && !json_get(fields, "seq");
}

static bool api_schema_array_details(bool dual)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.command_schema.v1");
    struct zcl_command_request request = { .input = &input };
    bool ok = json_push_kv_str(&input, "path", dual ? "code.guide" : "dev.agent.claim");
    if (ok)
        zcl_native_handle_discover_schema(&request, &reply);
    const struct json_value *transport = json_get(&reply.data, "input_transport");
    const char *scope = json_get_str(json_get(transport, "scope"));
    const struct json_value *fields = json_get(transport, "fields");
    ok = ok && reply.exit_code == ZCL_COMMAND_EXIT_OK && scope &&
        strcmp(scope, "transport") == 0 &&
        api_schema_array_bounds(json_get(fields, dual ? "paths" : "files"), dual);
    if (ok && !dual)
        ok = api_schema_claim_fields(fields);
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static bool api_schema_failure(const char *label, unsigned nth)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.command_schema.v1");
    struct zcl_command_request request = { .input = &input };
    bool built = json_push_kv_str(&input, "path", "dev.agent.claim");
    zcl_alloc_fault_fail_nth(label, nth);
    if (built)
        zcl_native_handle_discover_schema(&request, &reply);
    bool reached = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    bool ok = built && reached && reply.exit_code == ZCL_COMMAND_EXIT_INTERNAL &&
        strcmp(reply.error.code, "SCHEMA_RENDER_FAILED") == 0 &&
        reply.data.num_children == 0;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static bool api_schema_legacy_output(void)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.command_schema.v1");
    struct zcl_command_request request = { .input = &input };
    bool ok = json_push_kv_str(&input, "path", "dev.agent.claim") &&
              json_push_kv_str(&input, "side", "output");
    if (ok)
        zcl_native_handle_discover_schema(&request, &reply);
    const char *id = json_get_str(json_get(&reply.data, "id"));
    const char *keys = json_get_str(json_get(&reply.data, "allowed_keys"));
    ok = ok && reply.exit_code == ZCL_COMMAND_EXIT_OK && id && keys &&
        strcmp(id, "zcl.agent_claim.v1") == 0 &&
        strcmp(keys, "cwd,story,files,release,retire_worktree,exclusive_owner") == 0 &&
        reply.data.num_children == 4 && !json_get(&reply.data, "input_transport");
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

#ifdef ZCL_TESTING
bool zcl_native_test_schema_object(struct json_value *shape);
static bool api_schema_object_fixture(void)
{
    struct json_value shape;
    json_init(&shape);
    json_set_object(&shape);
    bool ok = zcl_native_test_schema_object(&shape) &&
        json_get_str(json_get(&shape, "type")) &&
        strcmp(json_get_str(json_get(&shape, "type")), "object") == 0 &&
        shape.num_children == 1;
    json_free(&shape);
    return ok;
}
#endif

static bool api_schema_board_kind_values(const struct json_value *handler)
{
    const struct json_value *kind = json_get(json_get(handler, "fields"), "kind");
    char accepted[128], recognized[128];
    if (!json_write(json_get(kind, "accepted_values"), accepted, sizeof(accepted)) ||
        !json_write(json_get(kind, "recognized_values"), recognized, sizeof(recognized))) return false;
    const char *wiki = json_get_str(json_get(json_get(kind, "specialized_routes"), "wiki"));
    return !strcmp(accepted, "[\"problem\",\"need\",\"offer\",\"claim\",\"result\",\"note\",\"agents\",\"bundle\"]") &&
        !strcmp(recognized, "[\"problem\",\"need\",\"offer\",\"claim\",\"result\",\"note\",\"wiki\",\"agents\",\"bundle\"]") &&
        wiki && !strcmp(wiki, "fleet.wiki.write");
}

static bool api_schema_board_kinds(void)
{
    struct json_value input = {0}; json_set_object(&input);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.command_schema.v1");
    struct zcl_command_request request = {.input = &input};
    bool ok = json_push_kv_str(&input, "path", "fleet.board.post");
    if (ok) zcl_native_handle_discover_schema(&request, &reply);
    const struct json_value *transport = json_get(&reply.data, "input_transport");
    const struct json_value *shape = json_get(json_get(transport, "fields"), "kind");
    const struct json_value *handler = json_get(&reply.data, "handler_input");
    const char *scope = json_get_str(json_get(handler, "scope"));
    ok = ok && reply.exit_code == ZCL_COMMAND_EXIT_OK && scope &&
        !strcmp(scope, "partial_handler_constraints") && !json_get_bool(json_get(handler, "complete")) &&
        !json_get_bool(json_get(shape, "represented")) &&
        !json_get_bool(json_get(transport, "complete")) &&
        !json_get_bool(json_get(transport, "handler_constraints_included")) &&
        api_schema_board_kind_values(handler);
    zcl_command_reply_free(&reply); json_free(&input); return ok;
}

static int test_discover_transport_projection(void)
{
    int failures = 0;
    TEST("schema: claim files exposes validator array without handler acceptance") {
        ASSERT(api_schema_board_kinds());
#ifdef ZCL_TESTING
        ASSERT(api_schema_object_fixture());
#endif
        const struct zcl_command_spec *evidence = zcl_command_registry_find(
            zcl_command_catalog(), "fleet.steer.evidence", NULL);
        if (evidence && evidence->input_keys && strstr(evidence->input_keys, "owner_receipt"))
            ASSERT(api_schema_projection("fleet.steer.evidence", "owner_receipt", "object"));
        ASSERT(api_schema_projection("dev.agent.claim", "files", "array"));
        ASSERT(api_schema_projection("dev.agent.claim", "release", "boolean"));
        ASSERT(api_schema_projection("dev.land.drive", "seq", "integer"));
        ASSERT(api_schema_projection("dev.land.drive", "max_rows", "integer"));
        ASSERT(api_schema_projection("dev.land.drive", "prove", "boolean"));
        ASSERT(api_schema_array_details(false));
        ASSERT(api_schema_array_details(true));
        ASSERT(api_schema_legacy_output());
        ASSERT(api_schema_failure("json_push_kv_key", 1));
        ASSERT(api_schema_failure("json_push_kv_key", 20));
        ASSERT(api_schema_failure("json_copy_children", 1));
        ASSERT(api_schema_failure("json_copy_children", 2));
        PASS();
    } _test_next:;
    return failures;
}

static const char *mine_test_chain;
static int mine_test_calls;
static bool mine_test_bad_result;

static char *mine_test_rpc(const char *method, const char *params)
{
    (void)params;
    if (strcmp(method, "getblockchaininfo") == 0)
        return strdup(mine_test_chain);
    if (strcmp(method, "generatetoaddress") == 0) {
        mine_test_calls++;
        return strdup(mine_test_bad_result ? "{}" :
            "[\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]");
    }
    return NULL;
}

static int test_regtest_mine_invalid(void)
{
    int failures = 0;
    TEST("regtest mine rejects invalid bounds and confirmation") {
        const struct zcl_command_spec *spec =
            find_spec(zcl_command_catalog(), "core.mining.regtest-mine");
        ASSERT(spec != NULL);
        mine_test_calls = 0;
        node_rpc_client_set_test_hook(mine_test_rpc);
        const char *inputs[] = {
            "{\"address\":\"x\",\"blocks\":0,\"confirm\":true}",
            "{\"address\":\"x\",\"blocks\":102,\"confirm\":true}",
            "{\"address\":\"x\",\"blocks\":1.5,\"confirm\":true}",
            "{\"address\":\"x\",\"blocks\":1,\"confirm\":1}",
            "{\"address\":\"\",\"blocks\":1,\"confirm\":true}"
        };
        bool rejected = true;
        for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
            struct json_value input; json_init(&input);
            bool parsed = json_read(&input, inputs[i], strlen(inputs[i]));
            struct zcl_command_request req = {.spec = spec, .input = &input};
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, spec->output_schema);
            if (parsed) spec->handler(&req, &reply);
            rejected = rejected && parsed && reply.exit_code != ZCL_COMMAND_EXIT_OK &&
                       !reply.error.mutated;
            zcl_command_reply_free(&reply); json_free(&input);
        }
        node_rpc_client_set_test_hook(NULL);
        ASSERT(rejected && mine_test_calls == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_regtest_mine_native(void)
{
    int failures = 0;
    TEST("regtest mine plans and fails closed before bounded commit") {
        const struct zcl_command_spec *spec =
            find_spec(zcl_command_catalog(), "core.mining.regtest-mine");
        ASSERT(spec && spec->handler == zcl_native_handle_regtest_mine);
        struct json_value input; json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "address", "regtest-address");
        (void)json_push_kv_int(&input, "blocks", 1);
        struct zcl_command_request req = {.spec = spec, .input = &input};
        struct zcl_command_reply reply;
        mine_test_calls = 0; mine_test_bad_result = false;
        node_rpc_client_set_test_hook(mine_test_rpc);
        zcl_command_reply_init(&reply, spec->output_schema);
        spec->handler(&req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")), "plan");
        ASSERT_EQ(mine_test_calls, 0);
        zcl_command_reply_free(&reply);
        (void)json_push_kv_bool(&input, "confirm", true);
        mine_test_chain = "{\"chain\":\"main\"}";
        zcl_command_reply_init(&reply, spec->output_schema);
        spec->handler(&req, &reply);
        ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(mine_test_calls, 0);
        zcl_command_reply_free(&reply);
        mine_test_chain = "{\"chain\":\"regtest\"}";
        zcl_command_reply_init(&reply, spec->output_schema);
        spec->handler(&req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(mine_test_calls, 1);
        ASSERT(reply.error.mutated);
        zcl_command_reply_free(&reply);
        mine_test_bad_result = true;
        zcl_command_reply_init(&reply, spec->output_schema);
        spec->handler(&req, &reply);
        ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.error.mutated);
        ASSERT_EQ(mine_test_calls, 2);
        zcl_command_reply_free(&reply);
        node_rpc_client_set_test_hook(NULL);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_tasks_offer_revision_input(void)
{
    int failures = 0;
    TEST("app.tasks: offer revision accepts nonnegative integers only") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.tasks", NULL);
        static const struct { const char *body; bool valid; } cases[] = {
            {"{\"expected_offer_revision\":0}", true},
            {"{\"expected_offer_revision\":7}", true},
            {"{\"expected_offer_revision\":9223372036854775807}", true},
            {"{\"expected_offer_revision\":-1}", false},
            {"{\"expected_offer_revision\":\"0\"}", false},
            {"{\"expected_offer_revision\":true}", false},
        };
        ASSERT(spec != NULL);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            struct json_value input = {0}; char why[256];
            ASSERT(json_read(&input, cases[i].body, strlen(cases[i].body)));
            bool valid = zcl_command_registry_input_validate(spec, &input, why, sizeof(why));
            if (valid != cases[i].valid)
                printf("  [offer revision case %s: %s]\n", cases[i].body, why);
            json_free(&input);
            ASSERT(valid == cases[i].valid);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_selected_app_execution_input(void)
{
    int failures = 0;
    TEST("app.open: execution acceptance is a boolean, never coerced") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.open", NULL);
        static const struct { const char *value; bool valid; } cases[] = {
            {"true", true}, {"false", true}, {"\"true\"", false},
            {"1", false}, {"null", false},
        };
        ASSERT(spec != NULL);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            char body[128], why[256]; struct json_value input = {0};
            (void)snprintf(body, sizeof(body), "{\"name\":\"skycombat\",\"accept_execution\":%s}", cases[i].value);
            ASSERT(json_read(&input, body, strlen(body)));
            bool valid = zcl_command_registry_input_validate(spec, &input, why, sizeof(why));
            json_free(&input);
            ASSERT(valid == cases[i].valid);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_app_keep_revision_input(void)
{
    int failures = 0;
    TEST("app.keep: expected revision is a nonnegative, non-exhausted integer") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.keep", NULL);
        static const struct { const char *value; bool valid; } cases[] = {
            {"0", true}, {"1", true}, {"9223372036854775806", true},
            {"9223372036854775807", false}, {"-1", false},
            {"\"0\"", false}, {"true", false}, {"null", false},
        };
        ASSERT(spec != NULL);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            struct json_value input = {0}; char why[256], body[1024];
            (void)snprintf(body, sizeof(body),
                "{\"name\":\"skycombat\",\"copy\":\"/missing-copy\",\"version\":\"%064d\","
                "\"env_root\":\"%064d\",\"dependency_root\":\"%064d\","
                "\"image_sha3\":\"%064d\",\"record_id\":\"%064d\","
                "\"accept_execution\":true,\"expected_revision\":%s}", 1, 1, 1, 1, 1, cases[i].value);
            ASSERT(json_read(&input, body, strlen(body)));
            bool valid = zcl_command_registry_input_validate(spec, &input, why, sizeof(why));
            if (valid != cases[i].valid) printf("  [keep revision %s: %s]\n", cases[i].value, why);
            json_free(&input);
            ASSERT(valid == cases[i].valid);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_app_adopt_release_input(void)
{
    int failures = 0;
    TEST("app.adopt: release root is exactly 64 lowercase hexadecimal characters") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.adopt", NULL);
        static const struct { const char *value; bool valid; } cases[] = {
            {"\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"", true},
            {"\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"", false},
            {"\"abc\"", false}, {"1", false}, {"true", false}, {"null", false},
        };
        ASSERT(spec && spec->authority == ZCL_COMMAND_AUTH_OWNER && spec->scope == ZCL_COMMAND_SCOPE_LOCAL);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            char body[256], why[256]; struct json_value input = {0};
            (void)snprintf(body, sizeof(body), "{\"release_root\":%s}", cases[i].value);
            ASSERT(json_read(&input, body, strlen(body)));
            bool valid = zcl_command_registry_input_validate(spec, &input, why, sizeof(why));
            json_free(&input);
            ASSERT(valid == cases[i].valid);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Capture what print_usage writes to stdout. */
static bool front_door_usage_text(char *wire, size_t cap)
{
    FILE *output = tmpfile();
    int saved = dup(fileno(stdout));
    bool ok = false;
    if (!output || saved < 0 || fflush(stdout) != 0 ||
        dup2(fileno(output), fileno(stdout)) < 0)
        goto cleanup;
    print_usage("z23");
    ok = fflush(stdout) == 0 && fseek(output, 0, SEEK_SET) == 0;
    if (ok) {
        size_t n = fread(wire, 1, cap - 1, output);
        wire[n] = '\0';
        ok = !ferror(output) && n < cap - 1;
    }
cleanup:
    ok &= security_restore_fd(saved, stdout);
    if (output)
        fclose(output);
    return ok;
}

/* The front door a stranger meets: --yes is a no-op on app open, app list
 * leads with the launchable app and a pasteable -datadir next, and --help
 * says apps exist. */
static int test_app_open_accepts_yes(void)
{
    int failures = 0, rc = 0;
    char wire[16384];
    TEST("app open accepts --yes and -y as a no-op") {
        const char *yes[] = {"open", "nosuchapp", "--yes"};
        const char *shortyes[] = {"open", "-y", "nosuchapp"};
        ASSERT(uniform_cli("app", yes, 3, wire, sizeof(wire), &rc));
        ASSERT(strstr(wire, "unknown input key") == NULL);
        ASSERT(strstr(wire, "UNKNOWN_APP") != NULL);
        ASSERT(uniform_cli("app", shortyes, 3, wire, sizeof(wire), &rc));
        ASSERT(strstr(wire, "unknown input key") == NULL);
        ASSERT(strstr(wire, "UNKNOWN_APP") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* app.protocols was a COMPAT leaf with no handler, so `z23 app protocols`
 * failed COMMAND_COMPAT_ONLY.  It must run natively and return the same
 * index body the REST /api/protocols route serves. */
static int test_app_protocols_runs_native(void)
{
    int failures = 0;
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.application_protocols.index.v2");
    TEST("app.protocols runs natively and returns the protocols index") {
        const struct zcl_command_spec *spec =
            find_spec(zcl_command_catalog(), "app.protocols");
        ASSERT(spec != NULL);
        ASSERT(spec->handler != NULL);
        ASSERT_EQ(spec->availability, ZCL_COMMAND_READY);
        ASSERT_STR_EQ(spec->output_schema,
                      "zcl.application_protocols.index.v2");
        struct zcl_command_request req = {
            .spec = spec, .input = &input, .view = "normal"
        };
        spec->handler(&req, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "schema")),
                      "zcl.application_protocols.index.v2");
        const struct json_value *protocols = json_get(&reply.data, "protocols");
        ASSERT(protocols != NULL && protocols->type == JSON_ARR);
        ASSERT(protocols->num_children >= 1);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "protocol_count")),
                  (int64_t)protocols->num_children);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return failures;
}

static int test_app_list_pasteable_next(void)
{
    int failures = 0, rc = 0;
    char wire[16384];
    TEST("headless app list keeps private Tasks guidance and profile-specific catalog commands") {
        const char *list[] = {"list"};
        struct json_value reply;
        json_init(&reply);
        app_launch_test_set_desktop(0);
        bool ran = uniform_cli_in("app", "/front-door-datadir", list, 1, wire,
                                  sizeof(wire), &rc);
        app_launch_test_set_desktop(-1);
        ASSERT(ran);
        ASSERT_EQ(rc, 0);
        ASSERT(json_read(&reply, wire, strlen(wire)));
        const struct json_value *data = json_get(&reply, "data");
        const char *next = json_get_str(json_get(data, "next"));
        ASSERT(next != NULL);
        ASSERT_STR_EQ(next, "z23 app tasks list");
        const struct json_value *action = json_at(json_get(&reply, "next"), 0);
        ASSERT_STR_EQ(json_get_str(json_get(action, "command")), "app.tasks");
        const struct json_value *input = json_get(action, "input");
        ASSERT_STR_EQ(json_get_str(json_get(input, "action")), "list");
        ASSERT(json_get(input, "datadir") == NULL);
        const struct json_value *first =
            json_at(json_get(data, "launchable"), 0);
        ASSERT_STR_EQ(json_get_str(json_get(first, "open")),
                      "z23 -datadir=/front-door-datadir app open skycombat");
        json_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_help_points_to_app_list(void)
{
    int failures = 0;
    char wire[16384];
    TEST("z23 --help says apps exist and points to app list") {
        ASSERT(front_door_usage_text(wire, sizeof(wire)));
        ASSERT(strstr(wire, "z23 app list") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

int test_native_api_contract(void)
{
    int failures = 0;
    failures += test_tasks_offer_revision_input();
    failures += test_selected_app_execution_input();
    failures += test_app_keep_revision_input();
    failures += test_app_adopt_release_input();
    failures += test_discover_transport_projection();
    failures += test_cli_error_recovery_next();
    failures += test_logs_local_serialization_failure();
    failures += test_board_unavailable_guides_instance_selection();
    failures += test_board_method_not_found_bare();
    failures += test_board_method_not_found_enveloped();
    failures += test_every_branch_menu_lists_only_own_children();
    failures += test_every_leaf_dot_path_resolves_from_cli_words();
    failures += test_root_and_discover_aliases_resolve();
    failures += test_missing_required_input_fails_closed_structured();
    failures += test_dev_failure_native_api();
    failures += test_native_app_catalog_uses_strict_builtin_source();
    failures += test_native_app_inspect_launch_registry();
    failures += test_app_protocols_runs_native();
    failures += test_app_open_accepts_yes();
    failures += test_app_list_pasteable_next();
    failures += test_help_points_to_app_list();
    failures += test_regtest_mine_invalid();
    failures += test_regtest_mine_native();
    failures += test_wallet_send_amount_admission();
    failures += test_wallet_mutating_native_e2e();
    failures += test_wallet_spend_rule_refusal_code();
    failures += test_wallet_security_refusal_flags();
    failures += test_uniform_help();
#if defined(__linux__)
    failures += test_host_build_child_help();
#endif
    failures += test_guide_positional_paths();
    failures += test_packet_advertised_example();
    failures += test_packet_input_recovery();
    failures += test_leaf_json_contract();
    failures += test_agent_cursor_input_refused();
    failures += test_projection_cursor_decimal_bounds();
    failures += test_uniform_input_file();
    failures += test_uniform_input_file_refusals();
    failures += test_format_flag_binds_leaf_input();
    failures += test_flag_key_folds_dash_and_underscore();
    failures += test_double_dash_target_flags_bind_client();
    failures += test_library_profile_and_node_arguments();
    failures += test_space_separated_value_flags();
    failures += test_enrol_flag_order();
    failures += test_raw_native_pipeline_mines_exact_signed_bytes();
    failures += test_app_write_native_e2e();
    failures += test_oprindex_rebuild_requires_witness();
    failures += test_zslp_intent_refusal_surfaces_node_message();
    failures += test_zslp_plan_requires_named_inputs();
    failures += test_native_bridge_resident_binding();
    failures += test_status_frontdoor_preserves_rpc_error();
    failures += test_status_full_advertised_height();
    failures += test_status_brief_body_schema_skew_tolerance();
    failures += test_status_brief_body_explorer_url_member();
    failures += test_status_brief_body_front_door_deadline();
    failures += test_vault_proof_commit_uses_long_rpc_deadline();
    failures += test_partial_rpc_reply_names_the_timeout();
    failures += test_supervisor_key_wire_refusal();
    printf("=== native_api_contract: %d failures ===\n", failures);
    return failures;
}
