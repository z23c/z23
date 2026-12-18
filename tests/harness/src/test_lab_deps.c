/* Copyright 2026 Rhett Creighton.
 * Purpose: The `deps` input of lab.run and lab.test. Package names resolve
 * to the active installed roots through the real zcode lifecycle, the
 * compile uses each install tree, the lab root binds each package root
 * and build receipt ID, and the typed refusals (LAB_DEP_MISSING,
 * LAB_DEP_INVALID, LAB_BAD_INPUT) never compile. The fixture library is
 * installed into an isolated datadir by test/test_package_fixture.h through
 * the confined build worker. A host that cannot confine a child is asserted
 * to refuse with LAB_UNCONFINED; the program is never run unconfined. */

#include "test/test_core.h"
#include "test/test_package_fixture.h"

#include "base/hex.h"
#include "command/lab.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "services/package_lifecycle.h"
#include "util/file_tree_ops.h"
#include "vcs/package_deps.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_ld_lab[512];
static char g_ld_datadir[1024];
static char g_ld_old_datadir[512];

/* The program under test: it includes the installed public header and
 * links the installed archive. */
#define LD_SOURCE                                                    \
    "#include <stdio.h>\n"                                           \
    "#include <labcount/labcount.h>\n"                               \
    "int main(void){ struct labcount c; labcount_init(&c);\n"        \
    "  labcount_next(&c);\n"                                         \
    "  printf(\"count %zu\\n\", labcount_next(&c)); return 0; }\n"
/* Needs nothing from any package, so it links with or without deps. */
#define LD_PLAIN_SOURCE "int main(void){ return 0; }\n"
#define LD_DEPS "[\"" TPF_COUNT_NAME "\"]"
#define LD_CASES "[{\"name\":\"count\",\"expect_stdout\":\"count 2\\n\"}]"

/* UCRT has no setenv/unsetenv. _putenv_s copies, and an empty value drops it. */
static int ld_setenv(const char *k, const char *v)
{
#if defined(_WIN32)
    return _putenv_s(k, v) == 0 ? 0 : -1;
#else
    return setenv(k, v, 1);
#endif
}

static int ld_unsetenv(const char *k)
{
#if defined(_WIN32)
    return _putenv_s(k, "") == 0 ? 0 : -1;
#else
    return unsetenv(k);
#endif
}

static bool ld_host_is_linux(void)
{
#if defined(__linux__)
    return true;
#else
    return false;
#endif
}

static bool ld_open(void)
{
    test_fmt_tmpdir(g_ld_lab, sizeof(g_ld_lab), "lab_deps", "state");
    if (!test_ensure_tmproot() ||
        (mkdir(g_ld_lab, 0700) != 0 && errno != EEXIST))
        return false;
    if (!test_mkdtemp(g_ld_datadir, sizeof(g_ld_datadir), "lab_deps"))
        return false;
    snprintf(g_ld_old_datadir, sizeof(g_ld_old_datadir), "%s",
             zcl_native_command_datadir());
    if (ld_setenv("Z23_LAB_DIR", g_ld_lab) != 0)
        return false;
    zcl_native_bridge_bind_rpc(g_ld_datadir, zcl_native_command_rpc_port());
    return true;
}

static void ld_close(void)
{
    zcl_native_bridge_bind_rpc(g_ld_old_datadir,
                               zcl_native_command_rpc_port());
    (void)zcl_tree_remove(g_ld_lab);
    tpf_rm_rf(g_ld_datadir);
    (void)ld_unsetenv("Z23_LAB_DIR");
}

typedef void (*ld_handler)(const struct zcl_command_request *,
                           struct zcl_command_reply *);

static void ld_call(ld_handler handler, struct json_value *input,
                    const char *schema, struct zcl_command_reply *reply)
{
    struct zcl_command_request request = { .input = input };
    zcl_command_reply_init(reply, schema);
    handler(&request, reply);
}

/* A lab input over inline `source`: compile_only when asked, plus optional
 * members given as the text of their value (NULL omits one), so malformed
 * shapes reach the handler. */
static bool ld_input(struct json_value *input, const char *source,
                     bool compile_only, const char *deps_json,
                     const char *cases_json)
{
    json_init(input);
    json_set_object(input);
    bool ok = json_push_kv_str(input, "source", source) &&
              (!compile_only || json_push_kv_bool(input, "compile_only", true));
    struct json_value member;
    const struct {
        const char *key;
        const char *text;
    } members[] = { { "deps", deps_json }, { "cases", cases_json } };
    for (size_t i = 0; ok && i < 2; i++) {
        if (!members[i].text)
            continue;
        json_init(&member);
        ok = json_read(&member, members[i].text, strlen(members[i].text)) &&
             json_push_kv(input, members[i].key, &member);
        json_free(&member);
    }
    if (!ok)
        json_free(input);
    return ok;
}

static const struct json_value *ld_at(const struct json_value *root,
                                      const char *a, const char *b)
{
    const struct json_value *x = json_get(root, a);
    return x && b ? json_get(x, b) : x;
}

static bool ld_streq(const struct json_value *v, const char *want)
{
    return v && v->type == JSON_STR && strcmp(json_get_str(v), want) == 0;
}

static bool ld_flag(const struct json_value *root, const char *a,
                    const char *b)
{
    const struct json_value *v = ld_at(root, a, b);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static int64_t ld_int(const struct json_value *root, const char *a,
                      const char *b)
{
    const struct json_value *v = ld_at(root, a, b);
    return v && v->type == JSON_INT ? json_get_int(v) : -9999;
}

static bool ld_failed_with(const struct zcl_command_reply *r, const char *code)
{
    return r->status == ZCL_COMMAND_STATUS_FAILED &&
           strcmp(r->error.code, code) == 0;
}

static bool ld_inspect(const struct tpf_installed *fx,
                       struct package_lifecycle_step *step)
{
    uint8_t root[32];
    bool installed = false;
    return zcl_hex_decode_lower(fx->root_hex, root, sizeof(root)) &&
           package_lifecycle_installed_inspect(g_ld_datadir, root, step,
                                                &installed).ok &&
           installed && step->has_receipt;
}

static bool ld_dep_row(const struct json_value *row, const struct tpf_installed *fx)
{
    struct package_lifecycle_step step;
    if (!ld_inspect(fx, &step) || !step.receipt_reused)
        return false;
    char id[65];
    tpf_hex(step.receipt_id, 32, id);
    return ld_streq(json_get(row, "name"), fx->name) &&
           ld_streq(json_get(row, "root"), fx->root_hex) &&
           ld_streq(json_get(row, "receipt_id"), id);
}

static bool ld_receipt_names(const struct json_value *data,
                             const struct tpf_installed *fx)
{
    const struct json_value *deps = json_get(data, "deps");
    return deps && deps->type == JSON_ARR && deps->num_children == 1 &&
           ld_dep_row(&deps->children[0], fx);
}

static bool ld_root_is(const struct json_value *data, const char *root)
{
    const char *got = json_get_str(json_get(data, "root"));
    return got && strlen(got) == LAB_ROOT_HEX && strcmp(got, root) == 0;
}

static int test_lab_deps_bad_input(void)
{
    int failures = 0;
    static const char *const malformed[] = {
        "[1]", "{\"a\":1}", "[\"\"]", "[\"no-publisher-slash\"]",
        "[\"a/1\",\"a/2\",\"a/3\",\"a/4\",\"a/5\",\"a/6\",\"a/7\",\"a/8\",\"a/9\"]",
    };
    TEST("lab deps: a malformed deps member is LAB_BAD_INPUT and compiles nothing") {
        size_t before = lab_compile_count();
        for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); i++) {
            struct json_value input;
            struct zcl_command_reply r;
            ASSERT(ld_input(&input, LD_PLAIN_SOURCE, true, malformed[i], NULL));
            ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &r);
            bool refused = ld_failed_with(&r, "LAB_BAD_INPUT");
            if (!refused)
                printf("  deps=%s -> status=%d code=%s\n", malformed[i],
                       (int)r.status, r.error.code);
            json_free(&input);
            zcl_command_reply_free(&r);
            ASSERT(refused);
        }
        ASSERT_EQ(lab_compile_count(), before);
        PASS();
    } _test_next:;
    return failures;
}

/* The handler's own shape check, below the registry's type rule: a member of
 * the wrong JSON type, a name outside the publisher/package charset, or a
 * name one byte past LAB_DEP_NAME_MAX. */
static int test_lab_deps_shape(void)
{
    int failures = 0;
    char name[LAB_DEP_NAME_MAX + 2u], long_deps[LAB_DEP_NAME_MAX + 8u];
    TEST("lab deps: a wrongly typed or mis-shaped deps member is LAB_BAD_INPUT and compiles nothing") {
        memset(name, 'a', sizeof(name) - 1u);
        memcpy(name, "publisher/", 9u);
        name[sizeof(name) - 1u] = '\0';
        snprintf(long_deps, sizeof(long_deps), "[\"%s\"]", name);
        const char *const shaped[] = { "\"x\"", "5", "[\"A/b\"]", "[\"../x\"]",
                                       long_deps };
        size_t before = lab_compile_count();
        for (size_t i = 0; i < sizeof(shaped) / sizeof(shaped[0]); i++) {
            struct json_value input;
            struct zcl_command_reply r;
            ASSERT(ld_input(&input, LD_PLAIN_SOURCE, true, shaped[i], NULL));
            ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &r);
            bool refused = ld_failed_with(&r, "LAB_BAD_INPUT");
            if (!refused)
                printf("  deps=%.40s -> status=%d code=%s\n", shaped[i],
                       (int)r.status, r.error.code);
            json_free(&input);
            zcl_command_reply_free(&r);
            ASSERT(refused);
        }
        ASSERT_EQ(lab_compile_count(), before);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_deps_bad_input_test(void)
{
    int failures = 0;
    size_t before = lab_compile_count();
    struct json_value input;
    struct zcl_command_reply r;
    TEST("lab deps: lab test refuses a malformed deps member the same way") {
        ASSERT(ld_input(&input, LD_PLAIN_SOURCE, false, "[1]", LD_CASES));
        ld_call(zcl_native_handle_lab_test, &input, "zcl.lab_test.v1", &r);
        bool refused = ld_failed_with(&r, "LAB_BAD_INPUT");
        json_free(&input);
        zcl_command_reply_free(&r);
        ASSERT(refused);
        ASSERT_EQ(lab_compile_count(), before);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_deps_missing(void)
{
    int failures = 0;
    struct json_value input;
    struct zcl_command_reply r;
    size_t before = lab_compile_count();
    TEST("lab deps: an uninstalled name is LAB_DEP_MISSING before any compile, naming the plan command") {
        ASSERT(ld_input(&input, LD_PLAIN_SOURCE, true, "[\"publisher/nope\"]", NULL));
        ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &r);
        bool refused = ld_failed_with(&r, "LAB_DEP_MISSING");
        bool named = strstr(r.error.message, "publisher/nope") != NULL &&
                     strstr(r.error.next_action,
                            "zcode package add plan --input='{\"name_or_root\":"
                            "\"publisher/nope\"}'") != NULL &&
                     strstr(r.error.next_action, "zcode package add commit") != NULL;
        json_free(&input);
        zcl_command_reply_free(&r);
        ASSERT(refused);
        ASSERT(named);
        ASSERT_EQ(lab_compile_count(), before);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_deps_install(struct tpf_installed *fx)
{
    int failures = 0;
    TEST("lab deps: the fixture library installs through the real lifecycle") {
        ASSERT(tpf_install_labcount(g_ld_datadir, 1700000000, fx));
        ASSERT_EQ(strlen(fx->root_hex), 64);
        char lib[TPF_INSTALL_DIR_MAX + 16], header[TPF_INSTALL_DIR_MAX + 32];
        snprintf(lib, sizeof(lib), "%s/lib", fx->install_dir);
        snprintf(header, sizeof(header), "%s/include/labcount/labcount.h",
                 fx->install_dir);
        ASSERT(tpf_exists(lib) && tpf_exists(header));
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_deps_run(const struct tpf_installed *fx)
{
    int failures = 0;
    struct json_value input;
    struct zcl_command_reply r, q;
    char root[LAB_ROOT_HEX + 1] = "";
    TEST("lab deps: lab run compiles against the installed tree, the receipt names the root, and a repeat is a cache hit") {
        size_t before = lab_compile_count();
        ASSERT(ld_input(&input, LD_SOURCE, true, LD_DEPS, NULL));
        ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &r);
        bool ok = r.status == ZCL_COMMAND_STATUS_PASSED &&
                  ld_flag(&r.data, "compile", "ok") &&
                  ld_receipt_names(&r.data, fx) && !ld_flag(&r.data, "cache", "hit");
        if (ok)
            snprintf(root, sizeof(root), "%s", json_get_str(json_get(&r.data, "root")));
        json_free(&input);
        zcl_command_reply_free(&r);
        ASSERT(ok);
        ASSERT_EQ(strlen(root), LAB_ROOT_HEX);
        ASSERT(lab_compile_count() > before);
        /* The identical request is answered from the stored receipt. */
        before = lab_compile_count();
        ASSERT(ld_input(&input, LD_SOURCE, true, LD_DEPS, NULL));
        ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &q);
        bool hit = q.status == ZCL_COMMAND_STATUS_PASSED &&
                   ld_flag(&q.data, "cache", "hit") && ld_root_is(&q.data, root) &&
                   ld_receipt_names(&q.data, fx);
        json_free(&input);
        zcl_command_reply_free(&q);
        ASSERT(hit);
        ASSERT_EQ(lab_compile_count(), before);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_deps_root_binds(const struct tpf_installed *fx)
{
    int failures = 0;
    struct json_value input, plain;
    struct zcl_command_reply r, q;
    char plain_root[LAB_ROOT_HEX + 1] = "";
    TEST("lab deps: the root binds the resolved dependency roots") {
        ASSERT(ld_input(&plain, LD_PLAIN_SOURCE, true, NULL, NULL));
        ld_call(zcl_native_handle_lab_run, &plain, "zcl.lab_run.v1", &q);
        bool plain_ok = q.status == ZCL_COMMAND_STATUS_PASSED &&
                        json_get_str(json_get(&q.data, "root")) &&
                        json_get(&q.data, "deps") == NULL;
        if (plain_ok)
            snprintf(plain_root, sizeof(plain_root), "%s",
                     json_get_str(json_get(&q.data, "root")));
        json_free(&plain);
        zcl_command_reply_free(&q);
        ASSERT(plain_ok);
        ASSERT(ld_input(&plain, LD_PLAIN_SOURCE, true, "[]", NULL));
        ld_call(zcl_native_handle_lab_run, &plain, "zcl.lab_run.v1", &q);
        bool empty_hit = q.status == ZCL_COMMAND_STATUS_PASSED &&
                         ld_flag(&q.data, "cache", "hit") &&
                         ld_root_is(&q.data, plain_root) && !json_get(&q.data, "deps");
        json_free(&plain);
        zcl_command_reply_free(&q);
        ASSERT(empty_hit);
        ASSERT(ld_input(&input, LD_PLAIN_SOURCE, true, LD_DEPS, NULL));
        ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &r);
        /* An unused dependency still compiles and links. */
        bool bound = r.status == ZCL_COMMAND_STATUS_PASSED &&
                     ld_flag(&r.data, "compile", "ok") &&
                     ld_receipt_names(&r.data, fx) &&
                     strcmp(json_get_str(json_get(&r.data, "root")), plain_root) != 0;
        json_free(&input);
        zcl_command_reply_free(&r);
        ASSERT(bound);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_deps_run_confined(const struct tpf_installed *fx)
{
    int failures = 0;
    struct json_value input;
    struct zcl_command_reply r;
    TEST("lab deps: lab run links the installed archive and the program runs confined") {
        ASSERT(ld_input(&input, LD_SOURCE, false, LD_DEPS, NULL));
        ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &r);
        bool ok;
        if (lab_confinement_available())
            ok = r.status == ZCL_COMMAND_STATUS_PASSED &&
                 ld_flag(&r.data, "compile", "ok") &&
                 ld_flag(&r.data, "run", "ran") &&
                 ld_int(&r.data, "run", "exit_code") == 0 &&
                 ld_streq(ld_at(&r.data, "run", "stdout"), "count 2\n") &&
                 ld_receipt_names(&r.data, fx);
        else
            ok = ld_failed_with(&r, "LAB_UNCONFINED");
        json_free(&input);
        zcl_command_reply_free(&r);
        ASSERT(ok);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_deps_test(const struct tpf_installed *fx)
{
    int failures = 0;
    struct json_value input;
    struct zcl_command_reply r;
    TEST("lab deps: lab test compiles against the installed tree and carries the roots") {
        ASSERT(ld_input(&input, LD_SOURCE, false, LD_DEPS, LD_CASES));
        ld_call(zcl_native_handle_lab_test, &input, "zcl.lab_test.v1", &r);
        bool ok;
        if (lab_confinement_available())
            ok = r.status == ZCL_COMMAND_STATUS_PASSED &&
                 ld_int(&r.data, "passed", NULL) == 1 &&
                 ld_int(&r.data, "failed", NULL) == 0 &&
                 ld_receipt_names(&r.data, fx);
        else
            ok = ld_failed_with(&r, "LAB_UNCONFINED");
        json_free(&input);
        zcl_command_reply_free(&r);
        ASSERT(ok);
        PASS();
    } _test_next:;
    return failures;
}

#define LD_PAIR_NAME "fixture/labpair"
#define LD_PAIR_DEPS "[\"" LD_PAIR_NAME "\"]"
#define LD_PAIR_MAIN "#include <labpair.h>\nint main(void){ return labpair() != 2; }\n"

/* Install a real consumer of labcount. Only this consumer is named in deps. */
static bool ld_install_pair(const struct tpf_installed *count,
                            struct tpf_installed *pair)
{
    char deps[256];
    int n = snprintf(deps, sizeof(deps),
        "{\"schema\":1,\"dependencies\":[{\"root\":\"%s\","
        "\"name\":\"" TPF_COUNT_NAME "\",\"semver\":\"1.0.0\"}]}", count->root_hex);
    const struct tpf_file files[] = {
        { "LICENSE", TPF_LICENSE },
        { "include/labpair.h", "#pragma once\nint labpair(void);\n" },
        { "src/labpair.c",
          "#include <labpair.h>\n#include <labcount/labcount.h>\n"
          "int labpair(void){ struct labcount c; labcount_init(&c);\n"
          "  labcount_next(&c); return (int)labcount_next(&c); }\n" },
        { "tests/test_labpair.c", LD_PAIR_MAIN },
        { VCS_PACKAGE_DEPS_META_PATH, deps },
    };
    return n > 0 && (size_t)n < sizeof(deps) &&
           tpf_install(g_ld_datadir, LD_PAIR_NAME, "1.0.0", 1700000010,
                       files, 5, "include/labpair.h", "src/labpair.c",
                       "tests/test_labpair.c", "include", pair);
}

/* File the synthetic receipt in both fixture locations, as the lifecycle
 * requires. The package root and every declared output stay unchanged. */
static bool ld_file_receipt(const struct tpf_installed *fx,
                            const struct vcs_package_build_receipt *receipt)
{
    uint8_t id[32], *wire = NULL;
    size_t len = 0;
    if (vcs_package_build_id(receipt, id) != VCS_PACKAGE_BUILD_OK ||
        vcs_package_build_serialize(receipt, &wire, &len) != VCS_PACKAGE_BUILD_OK)
        return false;
    char hex[65], path[TPF_INSTALL_DIR_MAX + 128];
    tpf_hex(id, 32, hex);
    int n = snprintf(path, sizeof(path), "%s/zcode/receipts/%s", g_ld_datadir, hex);
    bool ok = n > 0 && (size_t)n < sizeof(path) && tpf_write_file(path, wire, len, 0600);
    n = snprintf(path, sizeof(path), "%s/build-report", fx->install_dir);
    ok = ok && n > 0 && (size_t)n < sizeof(path) && tpf_write_file(path, wire, len, 0600);
    free(wire);
    return ok;
}

static bool ld_pair_compile(const struct tpf_installed *count,
                            const struct tpf_installed *pair, bool hit,
                            char root[LAB_ROOT_HEX + 1])
{
    struct json_value input;
    struct zcl_command_reply r;
    if (!ld_input(&input, LD_PAIR_MAIN, true, LD_PAIR_DEPS, NULL))
        return false;
    size_t before = lab_compile_count();
    ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &r);
    const struct json_value *deps = json_get(&r.data, "deps");
    const char *got = json_get_str(json_get(&r.data, "root"));
    bool ok = r.status == ZCL_COMMAND_STATUS_PASSED &&
              ld_flag(&r.data, "compile", "ok") &&
              ld_flag(&r.data, "cache", "hit") == hit &&
              (hit ? lab_compile_count() == before : lab_compile_count() > before) &&
              got && strlen(got) == LAB_ROOT_HEX &&
              deps && deps->type == JSON_ARR && deps->num_children == 2 &&
              ld_dep_row(&deps->children[0], count) &&
              ld_dep_row(&deps->children[1], pair);
    if (ok)
        memcpy(root, got, LAB_ROOT_HEX + 1);
    json_free(&input);
    zcl_command_reply_free(&r);
    return ok;
}

static int test_lab_deps_build_identity(const struct tpf_installed *count)
{
    int failures = 0;
    TEST("lab deps: a changed transitive build receipt misses, repeats hit, and a stale lock refuses before replay") {
        struct tpf_installed pair;
        struct package_lifecycle_step step;
        struct vcs_package_build_receipt original;
        char first[LAB_ROOT_HEX + 1], next[LAB_ROOT_HEX + 1], repeat[LAB_ROOT_HEX + 1];
        ASSERT(ld_install_pair(count, &pair));
        ASSERT(ld_inspect(count, &step) && step.receipt_reused);
        ASSERT(package_lifecycle_receipt_read(g_ld_datadir, step.receipt_id, &original).ok);
        ASSERT(ld_pair_compile(count, &pair, false, first));
        struct vcs_package_build_receipt other = original;
        snprintf(other.compiler_version, sizeof(other.compiler_version), "fixture-alternate");
        ASSERT(ld_file_receipt(count, &other));
        ASSERT(ld_pair_compile(count, &pair, false, next));
        ASSERT(strcmp(first, next) != 0);
        ASSERT(ld_pair_compile(count, &pair, true, repeat));
        ASSERT_STR_EQ(next, repeat);

        other.lock_root[0] ^= 1u;
        ASSERT(ld_file_receipt(count, &other));
        ASSERT(ld_inspect(count, &step) && !step.receipt_reused);
        struct json_value input;
        struct zcl_command_reply r;
        ASSERT(ld_input(&input, LD_PAIR_MAIN, true, LD_PAIR_DEPS, NULL));
        size_t before = lab_compile_count();
        ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &r);
        bool refused = ld_failed_with(&r, "LAB_DEP_INVALID");
        json_free(&input);
        zcl_command_reply_free(&r);
        ASSERT(ld_file_receipt(count, &original));
        ASSERT(refused);
        ASSERT_EQ(lab_compile_count(), before);
        ASSERT(ld_pair_compile(count, &pair, true, repeat));
        ASSERT_STR_EQ(first, repeat);
        PASS();
    } _test_next:;
    return failures;
}

/* Flip the first byte of the installed archive: the install tree no longer
 * matches its build receipt. */
static bool ld_tamper_archive(const struct tpf_installed *fx)
{
    char libdir[TPF_INSTALL_DIR_MAX + 16];
    snprintf(libdir, sizeof(libdir), "%s/lib", fx->install_dir);
    DIR *dir = opendir(libdir);
    if (!dir)
        return false;
    char archive[TPF_INSTALL_DIR_MAX + 320];
    bool found = false;
    for (struct dirent *ent; !found && (ent = readdir(dir)) != NULL;) {
        size_t len = strlen(ent->d_name);
        if (len < 3 || strcmp(ent->d_name + len - 2, ".a") != 0)
            continue;
        snprintf(archive, sizeof(archive), "%s/%s", libdir, ent->d_name);
        found = true;
    }
    closedir(dir);
    if (!found)
        return false;
    FILE *f = fopen(archive, "r+b");
    if (!f)
        return false;
    int c = fgetc(f);
    bool ok = c != EOF && fseek(f, 0, SEEK_SET) == 0 &&
              fputc(c ^ 0x5a, f) != EOF;
    if (fclose(f) != 0)
        ok = false;
    return ok;
}

static int test_lab_deps_single_open(const struct tpf_installed *fx)
{
    int failures = 0;
    struct json_value input;
    struct zcl_command_reply r;
    json_init(&input);
    memset(&r, 0, sizeof(r));
    TEST("lab deps: resolution opens the lifecycle context once with zero path-only reopens") {
        const char *dup_deps = "[\"" TPF_COUNT_NAME "\",\"" TPF_COUNT_NAME "\"]";
        ASSERT(ld_input(&input, LD_SOURCE, true, dup_deps, NULL));
        size_t opens_before = package_lifecycle_test_ctx_open_count();
        size_t paths_before = package_lifecycle_test_ctx_open_paths_count();
        ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &r);
        size_t opens_delta = package_lifecycle_test_ctx_open_count() - opens_before;
        size_t paths_delta = package_lifecycle_test_ctx_open_paths_count() - paths_before;
        bool ok = r.status == ZCL_COMMAND_STATUS_PASSED &&
                  ld_flag(&r.data, "compile", "ok") &&
                  ld_receipt_names(&r.data, fx);
        ASSERT(ok);
        ASSERT_EQ(opens_delta, 1u);
        ASSERT_EQ(paths_delta, 0u);
        PASS();
    } _test_next:;
    json_free(&input);
    zcl_command_reply_free(&r);
    return failures;
}

static int test_lab_deps_invalid(const struct tpf_installed *fx)
{
    int failures = 0;
    struct json_value input;
    struct zcl_command_reply r;
    size_t before = lab_compile_count();
    TEST("lab deps: a tampered install tree is LAB_DEP_INVALID and compiles nothing") {
        ASSERT(ld_tamper_archive(fx));
        ASSERT(ld_input(&input, LD_SOURCE, true, LD_DEPS, NULL));
        ld_call(zcl_native_handle_lab_run, &input, "zcl.lab_run.v1", &r);
        bool refused = ld_failed_with(&r, "LAB_DEP_INVALID");
        json_free(&input);
        zcl_command_reply_free(&r);
        ASSERT(refused);
        ASSERT_EQ(lab_compile_count(), before);
        PASS();
    } _test_next:;
    return failures;
}

int test_lab_deps(void)
{
    int failures = 0;
    if (!ld_open()) {
        printf("lab_deps: fixture directories could not be prepared... FAIL\n");
        return 1;
    }
    failures += test_lab_deps_bad_input();
    failures += test_lab_deps_shape();
    failures += test_lab_deps_bad_input_test();
    if (ld_host_is_linux()) {
        failures += test_lab_deps_missing();
        struct tpf_installed fx;
        failures += test_lab_deps_install(&fx);
        if (failures == 0) {
            failures += test_lab_deps_run(&fx);
            failures += test_lab_deps_root_binds(&fx);
            failures += test_lab_deps_run_confined(&fx);
            failures += test_lab_deps_test(&fx);
            failures += test_lab_deps_build_identity(&fx);
            failures += test_lab_deps_single_open(&fx);
            failures += test_lab_deps_invalid(&fx);
        }
    }
    ld_close();
    return failures;
}
