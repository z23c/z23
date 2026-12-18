/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: prove plugin.dev: a fresh directory becomes generation 1 and
 *          current, a changed executable becomes generation 2 and current,
 *          and a failed pack leaves generation 2 current with an error that
 *          names the failed step. Runs under a temporary HOME; the real
 *          ~/.z23 is never read. */

#include "test/windows_compat.h"
#include "test/plugin_dev_cases.h"
#include "test/fixture_environment.h"
#include "test/test_core.h"

#include "command/native_command.h"
#include "json/json.h"
#include "plugin/plugin_store.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <io.h>
#define chmod(path, mode) _chmod((path), (mode))
#define unlink(path) _unlink((path))
#else
#include <unistd.h>
#endif

struct pdc_env {
    char base[PATH_MAX], home[PATH_MAX], dir[PATH_MAX], exe[PATH_MAX], root[PATH_MAX];
    char input[PATH_MAX + 32];
};

static bool pdc_write(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    bool ok = f && fwrite(text, 1, strlen(text), f) == strlen(text);
    if (f)
        ok = fclose(f) == 0 && ok;
    return ok;
}

static bool pdc_open(struct pdc_env *e)
{
    memset(e, 0, sizeof(*e));
    if (!test_mkdtemp(e->base, sizeof(e->base), "plugin_dev"))
        return false;
    int n = snprintf(e->home, sizeof(e->home), "%s/home", e->base);
    n += snprintf(e->dir, sizeof(e->dir), "%s/hello", e->base);
    n += snprintf(e->exe, sizeof(e->exe), "%s/hello/hello", e->base);
    n += snprintf(e->root, sizeof(e->root), "%s/home/.z23/plugins", e->base);
    n += snprintf(e->input, sizeof(e->input), "{\"dir\":\"%s\"}", e->dir);
    return n > 0 && mkdir(e->home, 0700) == 0 && mkdir(e->dir, 0700) == 0 &&
           setenv("HOME", e->home, 1) == 0;
}

static bool pdc_dev(const struct pdc_env *e, struct zcl_command_reply *reply)
{
    struct json_value input;
    json_init(&input);
    bool ok = json_read(&input, e->input, strlen(e->input));
    struct zcl_command_request request = { .input = &input, .view = "normal" };
    zcl_command_reply_init(reply, "zcl.plugin_test.v1");
    if (ok)
        zcl_native_handle_plugin_dev(&request, reply);
    json_free(&input);
    return ok;
}

/* The stored state of hello: its generation count, and its current id. */
static bool pdc_state(const struct pdc_env *e, size_t *count, char *current)
{
    struct plugin_info *infos = NULL;
    size_t n = 0;
    if (plugin_store_list(e->root, &infos, &n) != PLUGIN_OK || n != 1)
        return false;
    *count = infos[0].generation_count;
    snprintf(current, PLUGIN_HEX_SHA3_512 + 1, "%s", infos[0].current);
    plugin_store_list_free(infos, n);
    return true;
}

static int pdc_case_fresh(struct pdc_env *e, char *first)
{
    int failures = 0;
    struct zcl_command_reply r;
    char current[PLUGIN_HEX_SHA3_512 + 1];
    size_t count = 0;
    TEST_CASE("plugin dev makes a fresh directory generation 1 and current") {
        ASSERT(pdc_write(e->exe, "version one"));
        unsigned hashes = plugin_fs_test_hash_count();
        ASSERT(pdc_dev(e, &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(plugin_fs_test_hash_count() - hashes, 4u);
        ASSERT_EQ(json_get_int(json_get(&r.data, "sequence")), 1);
        ASSERT_EQ(json_size(json_get(&r.data, "steps")), 5u);
        snprintf(first, PLUGIN_HEX_SHA3_512 + 1, "%s", json_get_str(json_get(&r.data, "generation")));
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, current));
        ASSERT_EQ(count, 1u);
        ASSERT_STR_EQ(current, first);
    } TEST_END
    return failures;
}

static int pdc_case_second(struct pdc_env *e, char *first)
{
    int failures = 0;
    struct zcl_command_reply r;
    char current[PLUGIN_HEX_SHA3_512 + 1];
    size_t count = 0;
    TEST_CASE("plugin dev makes a changed executable generation 2 and current") {
        ASSERT(pdc_write(e->exe, "version two"));
        ASSERT(pdc_dev(e, &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(&r.data, "sequence")), 2);
        const struct json_value *step = json_at(json_get(&r.data, "steps"), 0);
        ASSERT_STR_EQ(json_get_str(json_get(step, "result")), "exists");
        ASSERT(strcmp(json_get_str(json_get(&r.data, "generation")), first) != 0);
        snprintf(first, PLUGIN_HEX_SHA3_512 + 1, "%s", json_get_str(json_get(&r.data, "generation")));
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, current));
        ASSERT_EQ(count, 2u);
        ASSERT_STR_EQ(current, first);
    } TEST_END
    return failures;
}

static int pdc_case_scoped_sequence(struct pdc_env *e, const char *generation)
{
    int failures = 0;
    struct zcl_command_reply r;
    char current[PLUGIN_HEX_SHA3_512 + 1];
    size_t count = 0;
    TEST_CASE("plugin dev sequence reads only the named plugin") {
        plugin_store_test_fail_readdir("/plugins", 0);
        bool developed = pdc_dev(e, &r);
        plugin_store_test_fail_readdir(NULL, 0);
        ASSERT(developed);
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(&r.data, "sequence")), 2);
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, current));
        ASSERT_EQ(count, 2u);
        ASSERT_STR_EQ(current, generation);
    } TEST_END
    return failures;
}

static int pdc_case_broken_pack(struct pdc_env *e)
{
    int failures = 0;
    struct zcl_command_reply r;
    char before[PLUGIN_HEX_SHA3_512 + 1], after[PLUGIN_HEX_SHA3_512 + 1];
    size_t count = 0;
    TEST_CASE("a broken pack leaves generation 2 current and names the step") {
        ASSERT(pdc_state(e, &count, before));
        ASSERT_EQ(unlink(e->exe), 0);
        ASSERT(pdc_dev(e, &r));
        ASSERT(r.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(r.error.message, "step pack") != NULL);
        ASSERT(strstr(r.error.evidence, "current generation is unchanged") != NULL);
        ASSERT(r.error.next_action[0] != '\0');
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, after));
        ASSERT_EQ(count, 2u);
        ASSERT_STR_EQ(after, before);
    } TEST_END
    return failures;
}

static bool pdc_copy_cat(const char *dst)
{
    FILE *in = fopen("/bin/cat", "rb"), *out = fopen(dst, "wb");
    char buf[4096];
    size_t n = 0;
    bool ok = in && out;
    while (ok && (n = fread(buf, 1, sizeof(buf), in)) > 0)
        ok = fwrite(buf, 1, n, out) == n;
    if (in)
        fclose(in);
    if (out)
        ok = fclose(out) == 0 && ok;
    return ok && chmod(dst, 0755) == 0;
}

/* Run plugin dev with the given cases JSON array text. */
static bool pdc_dev_cases(struct pdc_env *e, const char *cases, struct zcl_command_reply *r)
{
    int n = snprintf(e->input, sizeof(e->input), "{\"dir\":\"%s\",\"cases\":%s}", e->dir, cases);
    return n > 0 && (size_t)n < sizeof(e->input) && pdc_dev(e, r);
}

#if !defined(__linux__)
/* Off Linux the lab is unsupported (lab_build_stub.c), so cases cannot run:
 * any cases input, well formed or not, is refused PLUGIN_DEV_CASES_UNAVAILABLE
 * before a step runs and the current generation is unchanged. The malformed,
 * failing and passing outcomes are unobserved on this host. */
static int pdc_case_cases_unavailable(struct pdc_env *e)
{
    int failures = 0;
    struct zcl_command_reply r;
    char before[PLUGIN_HEX_SHA3_512 + 1], after[PLUGIN_HEX_SHA3_512 + 1];
    size_t count = 0;
    TEST_CASE("plugin dev with cases off Linux refuses UNAVAILABLE and changes nothing") {
        ASSERT(pdc_copy_cat(e->exe));
        ASSERT(pdc_state(e, &count, before));
        ASSERT_EQ(count, 2u);
        ASSERT(pdc_dev_cases(e, "\"not an array\"", &r));
        ASSERT(r.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(r.error.code, "PLUGIN_DEV_CASES_UNAVAILABLE");
        zcl_command_reply_free(&r);
        ASSERT(pdc_dev_cases(e, "[{\"name\":\"echo\",\"stdin\":\"abc\\n\",\"expect_stdout\":\"abc\\n\",\"expect_exit\":0}]", &r));
        ASSERT(r.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(r.error.code, "PLUGIN_DEV_CASES_UNAVAILABLE");
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, after));
        ASSERT_EQ(count, 2u);
        ASSERT_STR_EQ(after, before);
        printf("UNOBSERVED (plugin_dev_cases: running cases needs a Linux host)\n");
    } TEST_END
    return failures;
}
#else
static int pdc_case_cases(struct pdc_env *e)
{
    int failures = 0;
    struct zcl_command_reply r;
    char before[PLUGIN_HEX_SHA3_512 + 1], after[PLUGIN_HEX_SHA3_512 + 1];
    size_t count = 0;
    TEST_CASE("plugin dev with cases: malformed and failing cases are refused before any step") {
        ASSERT(pdc_copy_cat(e->exe));
        ASSERT(pdc_state(e, &count, before));
        ASSERT_EQ(count, 2u);
        ASSERT(pdc_dev_cases(e, "\"not an array\"", &r));
#if !defined(__linux__)
        /* Off Linux the lab is unsupported, so the cases cannot run at all
         * and plugin dev refuses before any step; the case verdicts are
         * unobserved here. The refusal and the untouched state are checked. */
        ASSERT_STR_EQ(r.error.code, "PLUGIN_DEV_CASES_UNAVAILABLE");
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, after));
        ASSERT_EQ(count, 2u);
        ASSERT_STR_EQ(after, before);
        printf("UNOBSERVED (plugin_dev_cases: running cases needs the Linux lab)... ");
#else
        ASSERT_STR_EQ(r.error.code, "PLUGIN_DEV_BAD_CASES");
        zcl_command_reply_free(&r);
        ASSERT(pdc_dev_cases(e, "[{\"name\":\"upcase\",\"stdin\":\"abc\\n\",\"expect_stdout\":\"ABC\\n\"}]", &r));
        ASSERT(r.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(r.error.code, "PLUGIN_DEV_CASES_FAILED");
        ASSERT(strstr(r.error.message, "upcase") != NULL);
        ASSERT(strstr(r.error.evidence, "upcase: line 1: expected") != NULL);
        ASSERT(strstr(r.error.evidence, "ABC") != NULL && strstr(r.error.evidence, "abc") != NULL);
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, after));
        ASSERT_EQ(count, 2u);
        ASSERT_STR_EQ(after, before);
#endif
    } TEST_END
    return failures;
}

static int pdc_case_source_receipt_failure(struct pdc_env *e)
{
    int failures = 0;
    char old_lab[PATH_MAX] = "", base[PATH_MAX], path[PATH_MAX], root[PLUGIN_HEX_SHA3_512 + 1];
    char before[PLUGIN_HEX_SHA3_512 + 1], after[PLUGIN_HEX_SHA3_512 + 1];
    const char *old = getenv("Z23_LAB_DIR");
    bool had_old = old != NULL;
    size_t count = 0;
    if (old) snprintf(old_lab, sizeof(old_lab), "%s", old);
    TEST_CASE("plugin dev source leaves current unchanged if receipt storage fails") {
        const char *input = "{\"file\":\"tests/fixtures/lab/upper.c\","
                            "\"cases\":[{\"name\":\"one\",\"stdin\":\"x\\n\","
                            "\"expect_stdout\":\"X\\n\"}],\"fresh\":true}";
        struct json_value in;
        struct zcl_command_reply r;
        ASSERT(snprintf(base, sizeof(base), "%s/source-lab", e->base) > 0);
        ASSERT_EQ(mkdir(base, 0700), 0);
        ASSERT_EQ(setenv("Z23_LAB_DIR", base, 1), 0);
        json_init(&in);
        ASSERT(json_read(&in, input, strlen(input)));
        struct zcl_command_request request = { .input = &in };
        zcl_command_reply_init(&r, "zcl.lab_test.v1");
        zcl_native_handle_lab_test(&request, &r);
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        snprintf(root, sizeof(root), "%s", json_get_str(json_get(&r.data, "root")));
        zcl_command_reply_free(&r);
        json_free(&in);
        ASSERT(snprintf(path, sizeof(path), "%s/receipts/%s.json", base, root) > 0);
        ASSERT_EQ(unlink(path), 0);
        size_t n = strlen(path);
        ASSERT(snprintf(path + n, sizeof(path) - n, ".%ld.tmp", (long)getpid()) > 0);
        ASSERT_EQ(mkdir(path, 0700), 0);
        ASSERT(pdc_state(e, &count, before));
        ASSERT_EQ(count, 3u);
        ASSERT(snprintf(e->input, sizeof(e->input),
                        "{\"dir\":\"%s\",\"file\":\"tests/fixtures/lab/upper.c\","
                        "\"interface\":2,\"cases\":[{\"name\":\"one\","
                        "\"stdin\":\"x\\n\",\"expect_stdout\":\"X\\n\"}]}", e->dir) > 0);
        ASSERT(pdc_dev(e, &r));
        ASSERT_STR_EQ(r.error.code, "LAB_RECEIPT_STORE");
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, after));
        ASSERT_EQ(count, 3u);
        ASSERT_STR_EQ(after, before);
    } TEST_END
    if (had_old) (void)setenv("Z23_LAB_DIR", old_lab, 1);
    else (void)unsetenv("Z23_LAB_DIR");
    return failures;
}


static int pdc_case_cases_pass(struct pdc_env *e)
{
    int failures = 0;
    struct zcl_command_reply r;
    char old_lab[PATH_MAX] = "", base[PATH_MAX], path[PATH_MAX];
    const char *old = getenv("Z23_LAB_DIR");
    bool had_old = old != NULL;
    if (old) snprintf(old_lab, sizeof(old_lab), "%s", old);
    char before[PLUGIN_HEX_SHA3_512 + 1], after[PLUGIN_HEX_SHA3_512 + 1];
    size_t count = 0;
    TEST_CASE("plugin dev with passing cases makes a new current generation") {
        ASSERT(snprintf(base, sizeof(base), "%s/lab-only-run", e->base) > 0);
        ASSERT_EQ(mkdir(base, 0700), 0);
        ASSERT(snprintf(path, sizeof(path), "%s/run", base) > 0);
        ASSERT(pdc_write(path, ""));
        ASSERT_EQ(setenv("Z23_LAB_DIR", base, 1), 0);
        ASSERT(pdc_dev_cases(e, "[{\"name\":\"echo\"}]", &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_DEV_CASES_UNAVAILABLE");
        ASSERT(!r.error.mutated);
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, before));
        ASSERT_EQ(count, 2u);
        ASSERT_EQ(unlink(path), 0);
        ASSERT_EQ(mkdir(path, 0700), 0);
        ASSERT(pdc_dev_cases(e, "[{\"name\":\"echo\",\"stdin\":\"abc\\n\",\"expect_stdout\":\"abc\\n\",\"expect_exit\":0}]", &r));
#if !defined(__linux__)
        /* Off Linux the cases cannot run (the lab is unsupported), so no
         * generation is made: the refusal is the assertion, the pass is
         * unobserved. */
        ASSERT(r.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(r.error.code, "PLUGIN_DEV_CASES_UNAVAILABLE");
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, after));
        ASSERT_EQ(count, 2u);
        (void)before;
        printf("UNOBSERVED (plugin_dev_cases: running cases needs the Linux lab)... ");
#else
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(&r.data, "sequence")), 3);
        snprintf(before, sizeof(before), "%s", json_get_str(json_get(&r.data, "generation")));
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, after));
        ASSERT_EQ(count, 3u);
        ASSERT_STR_EQ(after, before);
#endif
        ASSERT(snprintf(path, sizeof(path), "%s/cc", base) > 0);
        ASSERT(access(path, F_OK) != 0);
        ASSERT(snprintf(path, sizeof(path), "%s/receipts", base) > 0);
        ASSERT(access(path, F_OK) != 0);
        ASSERT(snprintf(path, sizeof(path), "%s/zcc", base) > 0);
        ASSERT(access(path, F_OK) != 0);
    } TEST_END
    if (had_old) (void)setenv("Z23_LAB_DIR", old_lab, 1);
    else (void)unsetenv("Z23_LAB_DIR");
    return failures;
}

#endif /* __linux__ */

/* An argument refusal runs no step, so its message must not name one. */
static int pdc_case_refusals(struct pdc_env *e)
{
    int failures = 0;
    struct zcl_command_reply r;
    TEST_CASE("plugin dev refuses a missing dir without naming a step") {
        snprintf(e->input, sizeof(e->input), "{\"name\":\"hello\"}");
        ASSERT(pdc_dev(e, &r));
        ASSERT(r.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(r.error.message, "plugin dev refused: ") != NULL);
        ASSERT(strstr(r.error.message, "step") == NULL);
        ASSERT(strstr(r.error.evidence, "step key") == NULL);
        ASSERT(strstr(r.error.evidence, "0 of 5") == NULL);
        zcl_command_reply_free(&r);
    } TEST_END
    return failures;
}

/* A file path where a directory belongs, and a non-semver version, are
 * refused before any step: nothing is written and nothing is marked mutated. */
static int pdc_case_early_refusals(struct pdc_env *e)
{
    int failures = 0;
    struct zcl_command_reply r;
    char before[PLUGIN_HEX_SHA3_512 + 1], after[PLUGIN_HEX_SHA3_512 + 1];
    size_t count = 0;
    TEST_CASE("plugin dev refuses a file path as dir with the dir plus --name form, before any write") {
        ASSERT(pdc_state(e, &count, before));
        ASSERT(pdc_write(e->exe, "not a directory"));
        int n = snprintf(e->input, sizeof(e->input), "{\"dir\":\"%s\"}", e->exe);
        ASSERT(n > 0 && (size_t)n < sizeof(e->input));
        ASSERT(pdc_dev(e, &r));
        ASSERT(r.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(r.error.code, "PLUGIN_DEV_DIR");
        ASSERT(!r.error.mutated);
        ASSERT(strstr(r.error.next_action, "--name") != NULL);
        ASSERT(strstr(r.error.next_action, "permissions") == NULL);
        zcl_command_reply_free(&r);
        ASSERT(pdc_state(e, &count, after));
        ASSERT_STR_EQ(after, before);
    } TEST_END
    return failures;
}

static int pdc_case_version(struct pdc_env *e)
{
    int failures = 0;
    struct zcl_command_reply r;
    char before[PLUGIN_HEX_SHA3_512 + 1], after[PLUGIN_HEX_SHA3_512 + 1];
    size_t count = 0;
    TEST_CASE("plugin dev refuses a non-semver version at dev time and names the version") {
        ASSERT(pdc_state(e, &count, before));
        int n = snprintf(e->input, sizeof(e->input), "{\"dir\":\"%s\",\"version\":\"orig\"}", e->dir);
        ASSERT(n > 0 && (size_t)n < sizeof(e->input));
        ASSERT(pdc_dev(e, &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_VERSION");
        ASSERT(!r.error.mutated);
        ASSERT(strstr(r.error.next_action, "semver") != NULL);
        ASSERT(strstr(r.error.next_action, "release key") == NULL);
        zcl_command_reply_free(&r);
        ASSERT(plugin_version_semver("1.0.0-rc.1+b5"));
        ASSERT(!plugin_version_semver("1.0") && !plugin_version_semver("01.0.0") &&
               !plugin_version_semver("1.0.0-") && !plugin_version_semver("orig"));
        ASSERT(pdc_state(e, &count, after));
        ASSERT_STR_EQ(after, before);
    } TEST_END
    return failures;
}

static int pdc_case_key_step(struct pdc_env *e)
{
    int failures = 0;
    struct zcl_command_reply r;
    TEST_CASE("plugin dev still names the key step when the key cannot be written") {
        int n = snprintf(e->input, sizeof(e->input),
                         "{\"dir\":\"%s\",\"key\":\"%s/no-such-dir/plugin_dev.key\"}",
                         e->dir, e->base);
        ASSERT(n > 0 && (size_t)n < sizeof(e->input));
        ASSERT(pdc_dev(e, &r));
        ASSERT(r.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(r.error.message, "failed at step key") != NULL);
        ASSERT(strstr(r.error.evidence, "step key failed after 0 of 5 steps") != NULL);
        zcl_command_reply_free(&r);
    } TEST_END
    return failures;
}

static bool pdc_root_matches(const char *home, const char *expected)
{
    char root[256];
    if ((home ? setenv("HOME", home, 1) : unsetenv("HOME")) != 0) return false;
    bool resolved = zcl_native_plugin_root(root, sizeof root);
    if (!expected) return !resolved;
    return resolved && strcmp(root, expected) == 0 && !zcl_native_plugin_root(root, 3);
}

static int pdc_store_home_cases(void)
{
    struct fixture_env home = {0}, profile = {0};
    bool ok = fixture_env_save(&home, "HOME") && fixture_env_save(&profile, "USERPROFILE");
    if (ok) {
        ok = setenv("USERPROFILE", "D:/fallback", 1) == 0 &&
            pdc_root_matches("relative", NULL);
#ifdef _WIN32
        ok = ok && pdc_root_matches("C:/chosen", "C:/chosen/.z23/plugins") &&
            pdc_root_matches("//server/share", "//server/share/.z23/plugins") &&
            pdc_root_matches("C:relative", NULL) && pdc_root_matches("/rooted", NULL) &&
            pdc_root_matches("//?/C:/device", NULL) && pdc_root_matches(NULL, "D:/fallback/.z23/plugins");
#else
        ok = ok && pdc_root_matches("/chosen", "/chosen/.z23/plugins") && pdc_root_matches(NULL, NULL);
#endif
    }
    bool profile_restored = fixture_env_restore(&profile);
    bool home_restored = fixture_env_restore(&home);
    if (ok && profile_restored && home_restored) return 0;
    fputs("plugin store home selection or path bounds failed\n", stderr);
    return 1;
}

int plugin_dev_cases(void)
{
    int failures = pdc_store_home_cases();
    struct pdc_env e;
    const char *old_home = getenv("HOME");
    char saved[PATH_MAX] = "";
    if (old_home)
        snprintf(saved, sizeof(saved), "%s", old_home);
    TEST_CASE("plugin dev fixture opens") {
        ASSERT(pdc_open(&e));
    } TEST_END
    if (failures == 0) {
        char first[PLUGIN_HEX_SHA3_512 + 1] = "";
        failures += pdc_case_fresh(&e, first);
        failures += pdc_case_second(&e, first);
        failures += pdc_case_scoped_sequence(&e, first);
        failures += pdc_case_broken_pack(&e);
#if defined(__linux__)
        failures += pdc_case_cases(&e);
        failures += pdc_case_cases_pass(&e);
        failures += pdc_case_source_receipt_failure(&e);
#else
        failures += pdc_case_cases_unavailable(&e);
#endif
        failures += pdc_case_refusals(&e);
        failures += pdc_case_early_refusals(&e);
        failures += pdc_case_version(&e);
        failures += pdc_case_key_step(&e);
    }
    if (old_home)
        (void)setenv("HOME", saved, 1);
    else
        (void)unsetenv("HOME");
    if (e.base[0])
        (void)test_rm_rf_recursive(e.base);
    return failures;
}
