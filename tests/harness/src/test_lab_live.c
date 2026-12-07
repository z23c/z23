/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: lab.live, one call from inline C23 to a current plugin. The cases
 * must pass a sanitized build and the release image, the pack is signed with
 * the caller's key, installed and switched, and one plugin.call runs the
 * result; the first refusal names its stage and installs nothing. Every key
 * and store lives under a temporary HOME; the real ~/.z23 is never read. */

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "command/lab.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "mcp/mcp_policy.h"
#include "plugin/plugin_store.h"

#include <dirent.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LV_UPPER "tests/fixtures/lab/upper.c"
/* The fixture program as the text an assistant sends. */
#define LV_SOURCE \
    "#include <ctype.h>\n" \
    "#include <stdio.h>\n" \
    "\n" \
    "int main(void)\n" \
    "{\n" \
    "    int c;\n" \
    "    while ((c = getchar()) != EOF)\n" \
    "        putchar(toupper(c));\n" \
    "    return 0;\n" \
    "}\n"
#define LV_CASES_OK \
    "[{\"name\":\"lower\",\"stdin\":\"abc\\n\",\"expect_stdout\":\"ABC\\n\"}," \
    "{\"name\":\"mixed\",\"stdin\":\"Hello, z23\\n\",\"expect_stdout\":\"HELLO, Z23\\n\"}]"
#define LV_CASES_BAD \
    "[{\"name\":\"lower\",\"stdin\":\"abc\\n\",\"expect_stdout\":\"ABC\\n\"}," \
    "{\"name\":\"wrong\",\"stdin\":\"b\\n\",\"expect_stdout\":\"b\\n\"}]"

typedef void (*lv_handler)(const struct zcl_command_request *, struct zcl_command_reply *);

#if !defined(__linux__)
int test_lab_live(void)
{
    int failures = 0;
    printf("\n=== Lab live tests ===\n");
    TEST_CASE("lab.live refuses by name off Linux") {
        struct zcl_command_reply r;
        struct json_value in;
        const char *text = "{\"source\":\"int main(void){return 0;}\",\"cases\":" LV_CASES_OK
                           ",\"name\":\"upper\",\"version\":\"1.0.0\",\"key\":\"k\"}";
        json_init(&in);
        ASSERT(json_read(&in, text, strlen(text)));
        struct zcl_command_request request = { .input = &in };
        zcl_command_reply_init(&r, "zcl.lab_live.v1");
        zcl_native_handle_lab_live(&request, &r);
        ASSERT_STR_EQ(r.error.code, "LAB_UNSUPPORTED");
        ASSERT_STR_EQ(r.error.phase, "promote");
        zcl_command_reply_free(&r);
        json_free(&in);
    } TEST_END
    return failures;
}
#else

/* UCRT has no setenv/unsetenv. _putenv_s copies, and an empty value drops it. */
static int ll_setenv(const char *k, const char *v)
{
#if defined(_WIN32)
    return _putenv_s(k, v) == 0 ? 0 : -1;
#else
    return setenv(k, v, 1);
#endif
}

static int ll_unsetenv(const char *k)
{
#if defined(_WIN32)
    return _putenv_s(k, "") == 0 ? 0 : -1;
#else
    return unsetenv(k);
#endif
}

struct lv_env {
    char base[PATH_MAX], home[PATH_MAX], root[PATH_MAX], dist[PATH_MAX], key[PATH_MAX];
    char old_home[PATH_MAX];
};

static bool lv_call(lv_handler handler, const char *input_json,
                    struct zcl_command_reply *reply)
{
    struct json_value input;
    json_init(&input);
    bool ok = json_read(&input, input_json, strlen(input_json));
    struct zcl_command_request request = { .input = &input, .view = "normal" };
    zcl_command_reply_init(reply, "zcl.lab_live_test.v1");
    if (ok)
        handler(&request, reply);
    json_free(&input);
    return ok;
}

static bool lv_join(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    return n > 0 && (size_t)n < cap;
}

static bool lv_keys(const struct lv_env *e, const char *public_key)
{
    char path[PATH_MAX];
    FILE *f = lv_join(path, sizeof(path), e->root, "publisher_keys") ? fopen(path, "wb") : NULL;
    bool ok = f && fprintf(f, "%s\n", public_key) > 0;
    if (f)
        ok = fclose(f) == 0 && ok;
    return ok && chmod(path, 0600) == 0;
}

/* Directories of one environment; dist is named but not created. */
static bool lv_env_dirs(struct lv_env *e, char lab[PATH_MAX])
{
    char dot[PATH_MAX];
    return test_mkdtemp(e->base, sizeof(e->base), "lab_live") &&
           lv_join(e->home, sizeof(e->home), e->base, "home") && mkdir(e->home, 0700) == 0 &&
           lv_join(dot, sizeof(dot), e->home, ".z23") && mkdir(dot, 0700) == 0 &&
           lv_join(e->root, sizeof(e->root), dot, "plugins") && mkdir(e->root, 0700) == 0 &&
           lv_join(lab, PATH_MAX, e->base, "lab") && mkdir(lab, 0700) == 0 &&
           lv_join(e->dist, sizeof(e->dist), e->base, "dist") &&
           lv_join(e->key, sizeof(e->key), e->base, "publisher.key");
}

/* Temporary HOME and lab state, a generated key and, when list_key, the key
 * listed as a publisher. */
static bool lv_env_open_ex(struct lv_env *e, bool list_key)
{
    char lab[PATH_MAX], in[2 * PATH_MAX], pub[65];
    struct zcl_command_reply r;
    const char *home = getenv("HOME");
    memset(e, 0, sizeof(*e));
    snprintf(e->old_home, sizeof(e->old_home), "%s", home ? home : "");
    if (!lv_env_dirs(e, lab) || ll_setenv("HOME", e->home) != 0 ||
        ll_setenv("Z23_LAB_DIR", lab) != 0)
        return false;
    snprintf(in, sizeof(in), "{\"key\":\"%s\"}", e->key);
    if (!lv_call(zcl_native_handle_plugin_keygen, in, &r))
        return false;
    snprintf(pub, sizeof(pub), "%s", r.exit_code == ZCL_COMMAND_EXIT_OK
                                          ? json_get_str(json_get(&r.data, "public_key")) : "");
    zcl_command_reply_free(&r);
    return pub[0] && (!list_key || lv_keys(e, pub));
}

static bool lv_env_open(struct lv_env *e)
{
    return lv_env_open_ex(e, true);
}

static void lv_env_close(struct lv_env *e)
{
    if (e->old_home[0])
        (void)ll_setenv("HOME", e->old_home);
    (void)ll_unsetenv("Z23_LAB_DIR");
    if (e->base[0])
        (void)test_rm_rf_recursive(e->base);
}

static const char *lv_str(const struct json_value *d, const char *key)
{
    const struct json_value *v = json_get(d, key);
    return v && v->type == JSON_STR ? json_get_str(v) : "";
}

/* Entries in dir, or -1 when it cannot be opened. */
static int lv_entries(const char *dir)
{
    DIR *d = opendir(dir);
    int n = 0;
    if (!d)
        return -1;
    for (struct dirent *de = readdir(d); de; de = readdir(d))
        n += strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0;
    closedir(d);
    return n;
}

static bool lv_text_is(const char *path, const char *expected)
{
    char bytes[512];
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t n = fread(bytes, 1, sizeof(bytes), f);
    bool ok = !ferror(f) && n == strlen(expected) && memcmp(bytes, expected, n) == 0;
    return fclose(f) == 0 && ok;
}

/* Append formatted text at *n; false when it does not fit in cap. */
static bool lv_put(char *out, size_t cap, size_t *n, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(out + *n, cap - *n, fmt, ap);
    va_end(ap);
    if (w < 0 || (size_t)w >= cap - *n)
        return false;
    *n += (size_t)w;
    return true;
}

/* s as a JSON string literal, quotes included: backslash, quote and newline
 * escaped, which is all a C program needs. */
static bool lv_json_str(char *out, size_t cap, const char *s)
{
    size_t n = 0;
    if (cap < 3)
        return false;
    out[n++] = '"';
    for (; *s; s++) {
        if (n + 4 > cap)
            return false;
        if (*s == '\\' || *s == '"' || *s == '\n')
            out[n++] = '\\';
        out[n++] = *s == '\n' ? 'n' : *s;
    }
    out[n++] = '"';
    out[n] = '\0';
    return true;
}

/* The inline program as the "source" member ("\"source\":\"...\""), or "" for
 * none; the caller adds the separators. */
static bool lv_inline_member(char *out, size_t cap, const char *source)
{
    size_t at;
    if (!source || !source[0]) {
        if (cap < 1)
            return false;
        out[0] = '\0';
        return true;
    }
    at = (size_t)snprintf(out, cap, "\"source\":");
    return at < cap && lv_json_str(out + at, cap - at, source);
}

/* One lab.live input from every promote member but `without` (NULL keeps
 * all): program is a member list naming the program ("" for none), extra a
 * member list or "". */
static bool lv_live_input(char *out, size_t cap, const struct lv_env *e,
                          const char *program, const char *cases,
                          const char *without, const char *extra)
{
    size_t n = 0;
    return lv_put(out, cap, &n, "{%s%s", program, program[0] ? "," : "") &&
           lv_put(out, cap, &n, "\"cases\":%s,", cases) &&
           ((without && strcmp(without, "name") == 0) ||
            lv_put(out, cap, &n, "\"name\":\"upper\",")) &&
           ((without && strcmp(without, "version") == 0) ||
            lv_put(out, cap, &n, "\"version\":\"1.0.0\",")) &&
           ((without && strcmp(without, "key") == 0) ||
            lv_put(out, cap, &n, "\"key\":\"%s\",", e->key)) &&
           lv_put(out, cap, &n, "\"dir\":\"%s\"%s}", e->dist, extra ? extra : "");
}

/* Key membership over the spec's CSV, so `source` never matches
 * `include-source`. */
static bool lv_key_allowed(const struct zcl_command_spec *spec, const char *key)
{
    char csv[512], want[64];
    if (!spec || !spec->input_keys)
        return false;
    snprintf(csv, sizeof(csv), ",%s,", spec->input_keys);
    snprintf(want, sizeof(want), ",%s,", key);
    return strstr(csv, want) != NULL;
}

/* One lab.live call through the registry, the gate every transport passes. */
static size_t lv_registry_live(const char *doc, char *out, size_t cap,
                               enum zcl_command_exit *code)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(reg, "lab.live", NULL);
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

static int test_lab_live_roundtrip(void)
{
    int failures = 0;
    struct lv_env e;
    bool ready = lv_env_open(&e);
    TEST("lab.live: inline source, cases and stdin become a current plugin whose call returns the cases' output") {
        struct zcl_command_reply r, s, t;
        struct plugin_info *infos = NULL;
        size_t n = 0, compiles;
        char in[4096], member[1024], test_in[4096], path[PATH_MAX];
        const struct json_value *promote, *install, *sw, *call;
        const char *generation;
        int w;
        ASSERT(ready);
        ASSERT(lv_inline_member(member, sizeof(member), LV_SOURCE));
        ASSERT(lv_live_input(in, sizeof(in), &e, member, LV_CASES_OK, NULL, ",\"stdin\":\"abc\\n\""));
        compiles = lab_compile_count();
        ASSERT(lv_call(zcl_native_handle_lab_live, in, &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(lv_str(&r.data, "schema"), "zcl.lab_live.v1");
        ASSERT_STR_EQ(lv_str(&r.data, "name"), "upper");
        ASSERT_STR_EQ(lv_str(&r.data, "version"), "1.0.0");
        ASSERT(r.error.mutated);
        /* Promote's own receipt, with the source and cases exported beside
         * the pack for plugin.reproduce. */
        promote = json_get(&r.data, "promote");
        ASSERT(promote && promote->type == JSON_OBJ);
        ASSERT_STR_EQ(lv_str(promote, "schema"), "zcl.lab_promote.v1");
        ASSERT_STR_EQ(lv_str(promote, "name"), "upper");
        ASSERT_STR_EQ(lv_str(promote, "version"), "1.0.0");
        ASSERT_EQ(json_get_int(json_get(promote, "cases_passed")), 2);
        ASSERT(strlen(lv_str(promote, "root")) == LAB_ROOT_HEX);
        ASSERT(strlen(lv_str(promote, "release_sha3_512")) == PLUGIN_HEX_SHA3_512);
        ASSERT(lv_join(path, sizeof(path), e.dist, "upper.c"));
        ASSERT_STR_EQ(lv_str(promote, "source"), path);
        ASSERT(lv_text_is(path, LV_SOURCE));
        ASSERT(lv_join(path, sizeof(path), e.dist, "cases.json"));
        ASSERT_STR_EQ(lv_str(promote, "cases"), path);
        ASSERT(access(lv_str(promote, "manifest"), R_OK) == 0);
        ASSERT(access(lv_str(promote, "signature"), R_OK) == 0);
        /* The inline bytes hash into the root exactly as lab.test's do. */
        w = snprintf(test_in, sizeof(test_in), "{%s,\"fresh\":true,\"cases\":%s}",
                     member, LV_CASES_OK);
        ASSERT(w > 0 && (size_t)w < sizeof(test_in));
        ASSERT(lv_call(zcl_native_handle_lab_test, test_in, &t));
        ASSERT_EQ(t.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(lv_str(&t.data, "root"), lv_str(promote, "root"));
        ASSERT_EQ(json_get_int(json_get(&t.data, "passed")), 2);
        zcl_command_reply_free(&t);
        /* Install, switch and call agree on one generation and one image. */
        install = json_get(&r.data, "install");
        ASSERT(install && install->type == JSON_OBJ);
        generation = lv_str(install, "generation");
        ASSERT(strlen(generation) == PLUGIN_HEX_SHA3_512);
        ASSERT_STR_EQ(generation, lv_str(promote, "generation"));
        sw = json_get(&r.data, "switch");
        ASSERT(sw && sw->type == JSON_OBJ);
        ASSERT_STR_EQ(lv_str(sw, "current"), generation);
        call = json_get(&r.data, "call");
        ASSERT(call && call->type == JSON_OBJ);
        ASSERT(json_get(call, "exit_code") != NULL);
        ASSERT_EQ(json_get_int(json_get(call, "exit_code")), 0);
        ASSERT_STR_EQ(lv_str(call, "stdout"), "ABC\n");
        ASSERT_STR_EQ(lv_str(call, "sha3_512"), lv_str(promote, "release_sha3_512"));
        /* The store and plugin.status see that generation as current. */
        ASSERT(plugin_store_list(e.root, &infos, &n) == PLUGIN_OK);
        ASSERT_EQ(n, 1);
        ASSERT_STR_EQ(infos[0].name, "upper");
        ASSERT_EQ(infos[0].generation_count, 1);
        ASSERT_STR_EQ(infos[0].current, generation);
        plugin_store_list_free(infos, n);
        ASSERT(lv_call(zcl_native_handle_plugin_status, "{\"name\":\"upper\"}", &s));
        ASSERT_EQ(s.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(lv_str(&s.data, "current"), generation);
        ASSERT_EQ(json_get_int(json_get(&s.data, "generations")), 1);
        zcl_command_reply_free(&s);
        /* Two builds for the call (sanitized and release) and the one lab.test
         * probe's; nothing more. */
        ASSERT_EQ(lab_compile_count() - compiles, 3);
        /* What the owner may do next. */
        ASSERT_EQ(r.next_count, 2);
        ASSERT_STR_EQ(r.next[0].command, "plugin.call");
        ASSERT(strstr(r.next[0].input_json, "\"upper\"") != NULL);
        ASSERT_STR_EQ(r.next[1].command, "plugin.status");
        ASSERT(strstr(r.next[1].input_json, "\"upper\"") != NULL);
        zcl_command_reply_free(&r);
        PASS();
    } _test_next:;
    lv_env_close(&e);
    return failures;
}

static int test_lab_live_failed_case(void)
{
    int failures = 0;
    struct lv_env e;
    bool ready = lv_env_open(&e);
    TEST("lab.live: a failing case is promote's refusal under the promote stage and installs nothing") {
        struct zcl_command_reply r;
        struct plugin_info *infos = NULL;
        size_t n = 0;
        char in[4096], member[1024];
        ASSERT(ready);
        ASSERT_EQ(mkdir(e.dist, 0700), 0);
        ASSERT(lv_inline_member(member, sizeof(member), LV_SOURCE));
        ASSERT(lv_live_input(in, sizeof(in), &e, member, LV_CASES_BAD, NULL, ",\"stdin\":\"abc\\n\""));
        ASSERT(lv_call(zcl_native_handle_lab_live, in, &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(r.error.code, "LAB_PROMOTE_CASES_FAILED");
        ASSERT_STR_EQ(r.error.phase, "promote");
        ASSERT(strstr(r.error.message, "1 of 2 cases failed") != NULL);
        ASSERT(strstr(r.error.next_action, "z23 lab show ") == r.error.next_action);
        ASSERT(strlen(r.error.evidence) == LAB_ROOT_HEX);
        ASSERT(!r.error.mutated);
        ASSERT_EQ(json_size(&r.data), 0);
        ASSERT_EQ(r.next_count, 0);
        zcl_command_reply_free(&r);
        ASSERT_EQ(lv_entries(e.dist), 0);
        ASSERT(plugin_store_list(e.root, &infos, &n) == PLUGIN_OK);
        ASSERT_EQ(n, 0);
        plugin_store_list_free(infos, n);
        PASS();
    } _test_next:;
    lv_env_close(&e);
    return failures;
}

static int test_lab_live_program(void)
{
    int failures = 0;
    struct lv_env e;
    bool ready = lv_env_open(&e);
    TEST("lab.live: neither, both or an empty program is LAB_BAD_INPUT before any compile") {
        struct zcl_command_reply r;
        char in[4096], member[1024], both[1200];
        size_t compiles;
        int w;
        ASSERT(ready);
        compiles = lab_compile_count();
        /* neither */
        ASSERT(lv_live_input(in, sizeof(in), &e, "", LV_CASES_OK, NULL, ""));
        ASSERT(lv_call(zcl_native_handle_lab_live, in, &r));
        ASSERT_STR_EQ(r.error.code, "LAB_BAD_INPUT");
        ASSERT_STR_EQ(r.error.phase, "promote");
        ASSERT(!r.error.mutated);
        zcl_command_reply_free(&r);
        /* both */
        ASSERT(lv_inline_member(member, sizeof(member), LV_SOURCE));
        w = snprintf(both, sizeof(both), "%s,\"file\":\"" LV_UPPER "\"", member);
        ASSERT(w > 0 && (size_t)w < sizeof(both));
        ASSERT(lv_live_input(in, sizeof(in), &e, both, LV_CASES_OK, NULL, ""));
        ASSERT(lv_call(zcl_native_handle_lab_live, in, &r));
        ASSERT_STR_EQ(r.error.code, "LAB_BAD_INPUT");
        ASSERT_STR_EQ(r.error.phase, "promote");
        ASSERT(strstr(r.error.message, "exactly one") != NULL);
        ASSERT(!r.error.mutated);
        zcl_command_reply_free(&r);
        /* empty */
        ASSERT(lv_live_input(in, sizeof(in), &e, "\"source\":\"\"", LV_CASES_OK, NULL, ""));
        ASSERT(lv_call(zcl_native_handle_lab_live, in, &r));
        ASSERT_STR_EQ(r.error.code, "LAB_BAD_INPUT");
        ASSERT_STR_EQ(r.error.phase, "promote");
        ASSERT(!r.error.mutated);
        zcl_command_reply_free(&r);
        ASSERT_EQ(lab_compile_count(), compiles);
        PASS();
    } _test_next:;
    lv_env_close(&e);
    return failures;
}

static int test_lab_live_registry(void)
{
    int failures = 0;
    TEST("lab.live: the registry admits source to exactly LAB_SRC_MAX; lab.promote stays file-only") {
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *live = zcl_command_registry_find(reg, "lab.live", NULL);
        const struct zcl_command_spec *promote = zcl_command_registry_find(reg, "lab.promote", NULL);
        static const char *const admitted[] = {
            "file", "source", "cases", "name", "version", "key", "dir",
            "stdin", "args", "timeout_ms"
        };
        /* A valid program whose comment pads the source to exactly
         * LAB_SRC_MAX bytes; one more x is one byte over. */
        static const char prefix[] = "{\"source\":\"int main(void){return 0;}/*";
        static const char tail[] = "*/\",\"name\":\"upper\"}";
        char out[16384];
        char *doc = zcl_malloc(LAB_SRC_MAX + 128, "lab.live.gate");
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
        const size_t prog_len = strlen("int main(void){return 0;}/*") + strlen("*/");
        const size_t pad = LAB_SRC_MAX - prog_len;
        const size_t cap = LAB_SRC_MAX + 128;
        size_t at, n, compiles = lab_compile_count();
        ASSERT(live && promote);
        ASSERT_STR_EQ(live->path, "lab.live");
        ASSERT_STR_EQ(live->parent, "lab");
        ASSERT_STR_EQ(live->input_schema, "zcl.lab_live_input.v1");
        ASSERT_STR_EQ(live->output_schema, "zcl.lab_live.v1");
        ASSERT(live->authority == ZCL_COMMAND_AUTH_OWNER);
        ASSERT(live->effect == ZCL_COMMAND_EFFECT_MUTATE);
        ASSERT(live->risk == ZCL_COMMAND_RISK_APP_WRITE);
        ASSERT(live->handler == zcl_native_handle_lab_live);
        for (size_t i = 0; i < sizeof(admitted) / sizeof(admitted[0]); i++)
            ASSERT(lv_key_allowed(live, admitted[i]));
        /* The handler forces the export; a caller never names it. */
        ASSERT(!lv_key_allowed(live, "include-source"));
        ASSERT(!lv_key_allowed(promote, "source"));
        ASSERT(lv_key_allowed(promote, "file"));
        ASSERT(doc != NULL);
        if (doc) {
            at = (size_t)snprintf(doc, cap, "%s", prefix);
            memset(doc + at, 'x', pad);
            snprintf(doc + at + pad, cap - at - pad, "%s", tail);
            /* At the limit the document reaches the handler, which refuses
             * the missing members (a refusal that also exits INVALID): the
             * registry's own INVALID_INPUT never appears, and no compile. */
            n = lv_registry_live(doc, out, sizeof(out), &code);
            ASSERT(n > 0 && n < sizeof(out));
            ASSERT(strstr(out, "INVALID_INPUT") == NULL);
            ASSERT(strstr(out, "over its") == NULL);
            ASSERT(strstr(out, "LAB_BAD_INPUT") != NULL);
            memset(doc + at, 'x', pad + 1);
            snprintf(doc + at + pad + 1, cap - at - pad - 1, "%s", tail);
            n = lv_registry_live(doc, out, sizeof(out), &code);
            ASSERT(n > 0 && n < sizeof(out));
            ASSERT(code == ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "INVALID_INPUT") != NULL);
            ASSERT(strstr(out, "over its") != NULL);
            /* A number or an empty string never reaches the handler. */
            n = lv_registry_live("{\"source\":42,\"name\":\"upper\"}", out, sizeof(out), &code);
            ASSERT(n > 0 && n < sizeof(out));
            ASSERT(code == ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "INVALID_INPUT") != NULL);
            n = lv_registry_live("{\"source\":\"\",\"name\":\"upper\"}", out, sizeof(out), &code);
            ASSERT(n > 0 && n < sizeof(out));
            ASSERT(code == ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "INVALID_INPUT") != NULL);
            /* The export is forced, so a caller cannot name its switch. */
            n = lv_registry_live("{\"source\":\"int main(void){}\",\"include-source\":false}",
                                 out, sizeof(out), &code);
            ASSERT(n > 0 && n < sizeof(out));
            ASSERT(code == ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "unknown input key 'include-source'") != NULL);
        }
        free(doc);
        ASSERT_EQ(lab_compile_count(), compiles);
        PASS();
    } _test_next:;
    return failures;
}

static int test_lab_live_missing_key(void)
{
    int failures = 0;
    struct lv_env e;
    bool ready = lv_env_open(&e);
    TEST("lab.live: a missing key, name or version is promote's refusal and names it") {
        struct zcl_command_reply r;
        char in[4096], member[1024], named[96];
        size_t compiles;
        static const char *const missing[] = { "key", "name", "version" };
        ASSERT(ready);
        compiles = lab_compile_count();
        ASSERT(lv_inline_member(member, sizeof(member), LV_SOURCE));
        for (size_t i = 0; i < sizeof(missing) / sizeof(missing[0]); i++) {
            int w = snprintf(named, sizeof(named), "; %s is missing", missing[i]);
            ASSERT(w > 0 && (size_t)w < sizeof(named));
            ASSERT(lv_live_input(in, sizeof(in), &e, member, LV_CASES_OK, missing[i], ""));
            ASSERT(lv_call(zcl_native_handle_lab_live, in, &r));
            ASSERT_STR_EQ(r.error.code, "LAB_BAD_INPUT");
            ASSERT_STR_EQ(r.error.phase, "promote");
            ASSERT(strstr(r.error.message, "promotion requires file, cases, name, version and key with valid limits") == r.error.message);
            ASSERT(strstr(r.error.message, named) != NULL);
            ASSERT(!r.error.mutated);
            zcl_command_reply_free(&r);
        }
        /* A limit out of range is the same refusal, without a key to name. */
        ASSERT(lv_live_input(in, sizeof(in), &e, member, LV_CASES_OK, NULL, ",\"timeout_ms\":0"));
        ASSERT(lv_call(zcl_native_handle_lab_live, in, &r));
        ASSERT_STR_EQ(r.error.code, "LAB_BAD_INPUT");
        ASSERT_STR_EQ(r.error.phase, "promote");
        ASSERT_STR_EQ(r.error.message, "promotion requires file, cases, name, version and key with valid limits");
        ASSERT(!r.error.mutated);
        zcl_command_reply_free(&r);
        ASSERT_EQ(lab_compile_count(), compiles);
        PASS();
    } _test_next:;
    lv_env_close(&e);
    return failures;
}

static int test_lab_live_unlisted_key(void)
{
    int failures = 0;
    struct lv_env e;
    bool ready = lv_env_open_ex(&e, false);
    TEST("lab.live: a pack signed by an unlisted key is written, then refused at the install stage") {
        struct zcl_command_reply r;
        struct plugin_info *infos = NULL;
        size_t n = 0;
        char in[4096], member[1024], path[PATH_MAX];
        ASSERT(ready);
        /* One other publisher is listed, so the signer is unknown to the
         * store rather than merely absent from an empty list. */
        ASSERT(lv_keys(&e, "00000000" "00000000" "00000000" "00000000"
                          "00000000" "00000000" "00000000" "00000000"));
        ASSERT(lv_inline_member(member, sizeof(member), LV_SOURCE));
        ASSERT(lv_live_input(in, sizeof(in), &e, member, LV_CASES_OK, NULL, ""));
        ASSERT(lv_call(zcl_native_handle_lab_live, in, &r));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(r.error.code, "PLUGIN_KEY_UNKNOWN");
        ASSERT_STR_EQ(r.error.phase, "install");
        ASSERT_STR_EQ(r.error.message, "plugin install refused: PLUGIN_KEY_UNKNOWN");
        ASSERT(strstr(r.error.evidence, "/upper.plugin.json") != NULL);
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_INVALID);
        /* The signed pack is on disk, so the call admits a mutation. */
        ASSERT(r.error.mutated);
        ASSERT_EQ(json_size(&r.data), 0);
        ASSERT_EQ(r.next_count, 0);
        zcl_command_reply_free(&r);
        ASSERT(lv_join(path, sizeof(path), e.dist, "upper.plugin.json") && access(path, R_OK) == 0);
        ASSERT(lv_join(path, sizeof(path), e.dist, "upper.plugin.sig") && access(path, R_OK) == 0);
        ASSERT(lv_join(path, sizeof(path), e.dist, "cases.json") && access(path, R_OK) == 0);
        ASSERT(plugin_store_list(e.root, &infos, &n) == PLUGIN_OK);
        ASSERT_EQ(n, 0);
        plugin_store_list_free(infos, n);
        PASS();
    } _test_next:;
    lv_env_close(&e);
    return failures;
}

static int test_lab_live_mcp_policy(void)
{
    int failures = 0;
    TEST("lab.live: the MCP adapter refuses it as an owner mutation, as it refuses plugin.switch") {
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *live = zcl_command_registry_find(reg, "lab.live", NULL);
        const struct zcl_command_spec *install = zcl_command_registry_find(reg, "plugin.install", NULL);
        struct mcp_refusal why = {0};
        struct json_value in;
        ASSERT(live && install);
        json_init(&in);
        json_set_object(&in);
        (void)json_push_kv_str(&in, "name", "upper");
        (void)json_push_kv_str(&in, "version", "1.0.0");
        ASSERT(!mcp_policy_allows(live, reg, &in, &why));
        ASSERT(why.code != NULL);
        ASSERT_STR_EQ(why.code, "MUTATION_REFUSED_OWNER_AUTHORITY");
        /* No confirmation flow waives owner authority. */
        (void)json_push_kv_str(&in, "plan_id", "00");
        (void)json_push_kv_bool(&in, "confirm", true);
        ASSERT(!mcp_policy_allows(live, reg, &in, &why));
        ASSERT(why.code != NULL);
        ASSERT_STR_EQ(why.code, "MUTATION_REFUSED_OWNER_AUTHORITY");
        /* The same verdict as the leaf whose authority it shares. */
        ASSERT(!mcp_policy_allows(install, reg, &in, &why));
        ASSERT(why.code != NULL);
        ASSERT_STR_EQ(why.code, "MUTATION_REFUSED_OWNER_AUTHORITY");
        json_free(&in);
        PASS();
    } _test_next:;
    return failures;
}

int test_lab_live(void)
{
    int failures = 0;
    printf("\n=== Lab live tests ===\n");
    failures += test_lab_live_roundtrip();
    failures += test_lab_live_failed_case();
    failures += test_lab_live_program();
    failures += test_lab_live_registry();
    failures += test_lab_live_missing_key();
    failures += test_lab_live_unlisted_key();
    failures += test_lab_live_mcp_policy();
    return failures;
}
#endif
