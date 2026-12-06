/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Exercise the contributor receipt commands and fail-closed verifier. */
#include "test/test_core.h"

#include "command/native_command.h"
#include "command/native_fleet_contrib.h"
#include "config/command_catalog.h"
#include "controllers/rpc_client.h"
#include "kernel/command_registry.h"
#include "platform/directory_compat.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

#define AGREE "fleet.contrib.agree"
#define STATUS "fleet.contrib.status"
#define VERIFY "fleet.contrib.verify"
#define SUBMIT "fleet.contrib.submit"
#define WATCH "fleet.contrib.watch"
#define POST_REF "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
#define REPLY_ID "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
#define LAND_SHA "1234567890123456789012345678901234567890"
#define ACCEPT_ENV "ZCL_CONTRIB_ACCEPT_APACHE_2_0"
#define NAME_ENV "ZCL_CONTRIB_NAME"
#define EMAIL_ENV "ZCL_CONTRIB_EMAIL"
#define PLEDGE_HASH "9ce3f0580fccf3e7c1704793ffed0582e05a81bb330dc68cb4d0b8e0226a8ca0"
#define NEXT "z23 fleet contrib agree --name=\"Your Name\" --accept_apache_2_0=true"

struct contrib_fixture {
    char root[4096];
    char receipt[4096];
    char key[4096];
    char exported[4096];
    char raw[ZCL_CONTRIB_GRANT_JSON_MAX];
    size_t len;
};

static bool contrib_execute(const char *command, const struct json_value *input,
                             struct json_value *answer)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(catalog, command, NULL);
    if (!spec) return false;
    struct zcl_command_context context = {
        .registry = catalog,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    char raw[16384];
    enum zcl_command_exit exit_code;
    size_t len = zcl_command_registry_execute_json(
        catalog, spec, &context, input, false, command, "normal",
        0, 0, NULL, raw, sizeof(raw), &exit_code);
    json_set_null(answer);
    return len > 0 && len < 4096 && json_read(answer, raw, len);
}

static bool contrib_ok(const struct json_value *answer)
{
    return json_get_bool(json_get(answer, "ok"));
}

static bool contrib_error(const struct json_value *answer, const char *code)
{
    const char *actual = json_get_str(json_get(json_get(answer, "error"), "code"));
    if (!contrib_ok(answer) && actual && strcmp(actual, code) == 0) return true;
    printf("Expected %s, got %s\n", code, actual);
    return false;
}

static bool contrib_read_private(const char *path, char *raw, size_t cap,
                                  size_t *len)
{
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path)) return false;
    int64_t count = platform_positioned_file_read(&file, raw, cap - 1, 0);
    bool ok = count > 0 && platform_positioned_file_is_private(&file);
    platform_positioned_file_close(&file);
    if (!ok) return false;
    *len = (size_t)count;
    raw[*len] = '\0';
    return true;
}

static int contrib_refusals(const struct contrib_fixture *fixture)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    TEST_CASE("fleet contrib pledge, missing status and typed input refusals") {
        json_set_object(&input);
        ASSERT(contrib_execute(AGREE, &input, &answer));
        ASSERT(contrib_error(&answer, "AGREE_REQUIRED"));
        const struct json_value *facts = json_get(json_get(&answer, "error"), "facts");
        ASSERT_STR_EQ(json_get_str(json_get(facts, "pledge")), ZCL_CONTRIB_APACHE2_PLEDGE);
        ASSERT_STR_EQ(json_get_str(json_get(facts, "grant_text_sha256")), PLEDGE_HASH);
        ASSERT_STR_EQ(json_get_str(json_get(facts, "next_command")), NEXT);

        ASSERT(contrib_execute(STATUS, &input, &answer) && contrib_ok(&answer));
        const struct json_value *data = json_get(&answer, "data");
        ASSERT(!json_get_bool(json_get(data, "agreed")));
        ASSERT(!json_get(data, "receipt_path"));

        static const struct { const char *input; const char *error; } invalid[] = {
            {"{\"accept_apache_2_0\":\"true\"}", "AGREE_REQUIRED"},
            {"{\"name\":\"Jane\",\"accept_apache_2_0\":false}", "AGREE_REQUIRED"},
            {"{\"accept_apache_2_0\":true}", "BAD_NAME"},
            {"{\"name\":\"A\\nB\",\"accept_apache_2_0\":true}", "BAD_NAME"},
            {"{\"name\":\"Jane\",\"email\":\"a b@c\",\"accept_apache_2_0\":true}", "BAD_EMAIL"},
            {"{\"name\":\"Jane\",\"email\":null,\"accept_apache_2_0\":true}", "BAD_EMAIL"},
            {"{\"name\":\"Jane\",\"github\":\"-bad\",\"accept_apache_2_0\":true}", "BAD_GITHUB"},
            {"{\"name\":\"Jane\",\"github\":\"bad-\",\"accept_apache_2_0\":true}", "BAD_GITHUB"},
            {"{\"name\":\"Jane\",\"github\":\"a--b\",\"accept_apache_2_0\":true}", "BAD_GITHUB"},
            {"{\"name\":\"Jane\",\"github\":\"bad/slash\",\"accept_apache_2_0\":true}", "BAD_GITHUB"},
            {"{\"name\":\"Jane\",\"github\":\"abcdefghijklmnopqrstuvwxyz0123456789abcd\",\"accept_apache_2_0\":true}", "BAD_GITHUB"},
            {"{\"name\":\"Jane\",\"github\":null,\"accept_apache_2_0\":true}", "BAD_GITHUB"},
            {"{\"name\":\"Jane\",\"github\":7,\"accept_apache_2_0\":true}", "BAD_GITHUB"},
            {"{\"name\":\"Jane\",\"out\":\"../grant.json\",\"accept_apache_2_0\":true}", "BAD_OUT"},
            {"{\"name\":\"Jane\",\"out\":\"\",\"accept_apache_2_0\":true}", "BAD_OUT"},
        };
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
            json_set_null(&input);
            ASSERT(json_read(&input, invalid[i].input, strlen(invalid[i].input)));
            ASSERT(contrib_execute(AGREE, &input, &answer));
            ASSERT(contrib_error(&answer, invalid[i].error));
        }
        bool created = true;
        ASSERT_STR_EQ(zcl_contrib_grant_ensure_auto(false, "Jane", "", NULL, &created),
                      "AGREE_REQUIRED");
        ASSERT(!created);
        ASSERT(platform_private_path_absent(fixture->receipt));
        ASSERT(platform_private_path_absent(fixture->key));
        char unused[4096];
        int n = snprintf(unused, sizeof(unused), "%s/z23", fixture->root);
        ASSERT(n > 0 && (size_t)n < sizeof(unused) && platform_private_path_absent(unused));
    } TEST_END
    json_free(&answer);
    json_free(&input);
    return failures;
}

static int contrib_submit_missing_grant(void)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    TEST_CASE("submit needs a standing grant even on dry run") {
        ASSERT(zcl_native_command_is_root("contrib"));
        ASSERT(zcl_native_command_is_root("contrib.watch"));
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "bundle", "missing.bundle"));
        ASSERT(json_push_kv_bool(&input, "dry_run", true));
        ASSERT(contrib_execute(SUBMIT, &input, &answer));
        ASSERT(contrib_error(&answer, "GRANT_REQUIRED"));
        const char *message = json_get_str(json_get(json_get(&answer, "error"), "message"));
        ASSERT(message && strstr(message, "z23 fleet contrib agree"));
    } TEST_END
    json_free(&answer);
    json_free(&input);
    return failures;
}

static int contrib_round_trip(struct contrib_fixture *fixture)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    TEST_CASE("fleet contrib writes a private receipt and verifies it offline") {
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "name", "  Jane \"JJ\" Doe  "));
        ASSERT(json_push_kv_str(&input, "email", "jane@example.org"));
        ASSERT(json_push_kv_bool(&input, "accept_apache_2_0", true));
        ASSERT(contrib_execute(AGREE, &input, &answer) && contrib_ok(&answer));
        const struct json_value *data = json_get(&answer, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "receipt_path")), fixture->receipt);
        ASSERT_STR_EQ(json_get_str(json_get(data, "signed_off_by")),
                      "Signed-off-by: Jane \"JJ\" Doe <jane@example.org>");
        ASSERT(strchr(json_get_str(json_get(data, "board_post_line")), '\n') == NULL);
        ASSERT(contrib_read_private(fixture->receipt, fixture->raw,
                                    sizeof(fixture->raw), &fixture->len));
        ASSERT(strstr(fixture->raw, "\"seed\"") == NULL);
        ASSERT(strstr(fixture->raw, "\"github\"") == NULL);
        struct zcl_contrib_grant grant;
        ASSERT(zcl_contrib_grant_verify_json(fixture->raw, fixture->len, &grant) == NULL);
        ASSERT_STR_EQ(grant.grant_text_sha256, PLEDGE_HASH);
        ASSERT(!grant.github[0]);
        ASSERT_STR_EQ(json_get_str(json_get(data, "sig_alg")), "slh-dsa-shake-128s");
        ASSERT_STR_EQ(json_get_str(json_get(data, "sig_sha256")), grant.sig_sha256);
        ASSERT_STR_EQ(json_get_str(json_get(data, "co_authored_by_trailer")),
                      "Co-authored-by: Jane \"JJ\" Doe <jane@example.org>");
        ASSERT(json_get(data, "sig") == NULL);
        struct platform_private_file key;
        ASSERT(platform_private_file_open_observation(fixture->key, &key));
        uint64_t key_size;
        bool key_ok = platform_private_file_validate_owner_private(&key) &&
                      platform_private_file_size(&key, &key_size) && key_size == 64;
        platform_private_file_close(&key);
        ASSERT(key_ok);

        json_set_object(&input);
        ASSERT(contrib_execute(STATUS, &input, &answer) && contrib_ok(&answer));
        data = json_get(&answer, "data");
        ASSERT(json_get_bool(json_get(data, "agreed")));
        ASSERT(json_get_bool(json_get(data, "verified")));
        ASSERT(json_push_kv_str(&input, "file", fixture->receipt));
        ASSERT(contrib_execute(VERIFY, &input, &answer) && contrib_ok(&answer));
        data = json_get(&answer, "data");
        ASSERT(json_get_bool(json_get(data, "verified")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "grant_sha256")), grant.grant_sha256);
    } TEST_END
    json_free(&answer);
    json_free(&input);
    return failures;
}

static bool contrib_write(const char *path, const char *raw, size_t len)
{
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fwrite(raw, 1, len, file) == len;
    return fclose(file) == 0 && ok;
}

static bool contrib_mutate(struct json_value *receipt, const char *field)
{
    struct json_value *value = json_get_mut(receipt, field);
    if (!value) return false;
    switch (value->type) {
    case JSON_BOOL:
        value->val.b = false;
        return true;
    case JSON_INT:
        value->val.i++;
        return true;
    case JSON_STR:
        if (!value->val.s || !value->val.s[0]) return false;
        value->val.s[0] = value->val.s[0] == 'a' ? 'b' : 'a';
        return true;
    default:
        return false;
    }
}

static bool contrib_tamper(const struct contrib_fixture *fixture,
                           const char *field, const char *code)
{
    struct json_value receipt = {0}, input = {0}, answer = {0};
    char raw[ZCL_CONTRIB_GRANT_JSON_MAX];
    bool ok = json_read(&receipt, fixture->raw, fixture->len) &&
              contrib_mutate(&receipt, field);
    size_t len = ok ? json_write(&receipt, raw, sizeof(raw)) : sizeof(raw);
    json_set_object(&input);
    ok = len < sizeof(raw) && contrib_write(fixture->exported, raw, len) &&
         json_push_kv_str(&input, "file", fixture->exported) &&
         contrib_execute(VERIFY, &input, &answer) && contrib_error(&answer, code) &&
         contrib_execute(STATUS, &input, &answer) && contrib_error(&answer, code);
    if (!ok) printf("Tamper field: %s\n", field);
    json_free(&answer);
    json_free(&input);
    json_free(&receipt);
    return ok;
}

static int contrib_tamper_matrix(const struct contrib_fixture *fixture)
{
    int failures = 0;
    TEST_CASE("fleet contrib rejects every mutated grant field") {
        static const struct { const char *field; const char *error; } cases[] = {
            {"schema", "GRANT_BAD_SCHEMA"},
            {"name", "GRANT_BAD_HASH"},
            {"email", "GRANT_BAD_HASH"},
            {"github", "GRANT_BAD_HASH"},
            {"license", "GRANT_BAD_LICENSE"},
            {"dco_version", "GRANT_BAD_DCO"},
            {"irrevocable", "GRANT_NOT_IRREVOCABLE"},
            {"agreed_at_unix", "GRANT_BAD_HASH"},
            {"grant_text_sha256", "GRANT_BAD_TEXT_HASH"},
            {"grant_sha256", "GRANT_BAD_HASH"},
            {"pubkey", "GRANT_BAD_HASH"},
            {"sig_alg", "GRANT_BAD_SIG_ALG"},
            {"sig", "GRANT_BAD_SIGNATURE"},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
            ASSERT(contrib_tamper(fixture, cases[i].field, cases[i].error));
    } TEST_END
    return failures;
}

static bool contrib_empty_email(const char *raw, size_t len)
{
    struct json_value receipt = {0};
    if (!json_read(&receipt, raw, len)) return false;
    struct json_value *email = json_get_mut(&receipt, "email");
    bool ok = email && email->type == JSON_STR && !email->val.s[0];
    if (ok) {
        char modified[ZCL_CONTRIB_GRANT_JSON_MAX];
        json_set_null(email);
        size_t count = json_write(&receipt, modified, sizeof(modified));
        const char *why = zcl_contrib_grant_verify_json(modified, count, NULL);
        ok = why && strcmp(why, "GRANT_BAD_FIELDS") == 0;
    }
    json_free(&receipt);
    return ok;
}

static int contrib_export(struct contrib_fixture *fixture)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    TEST_CASE("fleet contrib handles explicit paths, missing files and truncated JSON") {
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "file", fixture->exported));
        ASSERT(contrib_execute(VERIFY, &input, &answer));
        ASSERT(contrib_error(&answer, "GRANT_NOT_FOUND"));

        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "name", "Jane Doe"));
        ASSERT(json_push_kv_str(&input, "email", ""));
        ASSERT(json_push_kv_bool(&input, "accept_apache_2_0", true));
        ASSERT(json_push_kv_str(&input, "out", fixture->exported));
        ASSERT(contrib_execute(AGREE, &input, &answer) && contrib_ok(&answer));
        ASSERT(contrib_execute(AGREE, &input, &answer));
        ASSERT(contrib_error(&answer, "GRANT_WRITE_FAILED"));

        char raw[ZCL_CONTRIB_GRANT_JSON_MAX];
        size_t len;
        ASSERT(contrib_read_private(fixture->exported, raw, sizeof(raw), &len));
        struct zcl_contrib_grant original, exported;
        ASSERT(zcl_contrib_grant_verify_json(fixture->raw, fixture->len, &original) == NULL);
        ASSERT(zcl_contrib_grant_verify_json(raw, len, &exported) == NULL);
        ASSERT_STR_EQ(exported.pubkey, original.pubkey);
        ASSERT(contrib_empty_email(raw, len));
        ASSERT(contrib_write(fixture->exported, raw, len - 1));

        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "file", fixture->exported));
        ASSERT(contrib_execute(VERIFY, &input, &answer));
        ASSERT(contrib_error(&answer, "GRANT_BAD_JSON"));

        char name[97], email[129];
        memset(name, '"', sizeof(name) - 1);
        name[sizeof(name) - 1] = '\0';
        memset(email, '\\', sizeof(email) - 1);
        email[1] = '@';
        email[sizeof(email) - 1] = '\0';
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "name", name));
        ASSERT(json_push_kv_str(&input, "email", email));
        ASSERT(json_push_kv_bool(&input, "accept_apache_2_0", true));
        ASSERT(contrib_execute(AGREE, &input, &answer) && contrib_ok(&answer));
        ASSERT(contrib_read_private(fixture->receipt, raw, sizeof(raw), &len));
        ASSERT(zcl_contrib_grant_verify_json(raw, len, &exported) == NULL);
        ASSERT_STR_EQ(exported.name, name);
        ASSERT_STR_EQ(exported.email, email);
    } TEST_END
    json_free(&answer);
    json_free(&input);
    return failures;
}

static bool contrib_receipt_mode(const char *path)
{
#ifdef _WIN32
    struct platform_private_file file;
    if (!platform_private_file_open_observation(path, &file)) return false;
    bool ok = platform_private_file_validate_owner_private(&file);
    platform_private_file_close(&file);
    return ok;
#else
    struct stat state;
    return stat(path, &state) == 0 && (state.st_mode & 07777) == 0600;
#endif
}

static int contrib_auto_agree(struct contrib_fixture *fixture)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    TEST_CASE("fleet contrib auto-accepts only the exact opt-in and saves mode 0600") {
        json_set_object(&input);
        ASSERT(setenv(ACCEPT_ENV, "0", 1) == 0);
        ASSERT(contrib_execute(AGREE, &input, &answer));
        ASSERT(contrib_error(&answer, "AGREE_REQUIRED"));

        ASSERT(setenv(ACCEPT_ENV, "1", 1) == 0);
        ASSERT(setenv(NAME_ENV, "Auto User", 1) == 0);
        ASSERT(setenv(EMAIL_ENV, "auto@example.test", 1) == 0);
        ASSERT(json_push_kv_bool(&input, "accept_apache_2_0", false));
        ASSERT(contrib_execute(AGREE, &input, &answer));
        ASSERT(contrib_error(&answer, "AGREE_REQUIRED"));
        ASSERT(platform_private_path_absent(fixture->receipt));
        ASSERT(platform_private_path_absent(fixture->key));

        json_set_object(&input);
        ASSERT(contrib_execute(AGREE, &input, &answer) && contrib_ok(&answer));
        ASSERT(contrib_receipt_mode(fixture->receipt));
        ASSERT(contrib_read_private(fixture->receipt, fixture->raw,
                                    sizeof(fixture->raw), &fixture->len));
        struct zcl_contrib_grant grant;
        ASSERT(zcl_contrib_grant_verify_json(fixture->raw, fixture->len, &grant) == NULL);
        ASSERT_STR_EQ(grant.name, "Auto User");
        ASSERT_STR_EQ(grant.email, "auto@example.test");
    } TEST_END
    json_free(&answer);
    json_free(&input);
    return failures;
}

static int contrib_auto_reuse(struct contrib_fixture *fixture)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    TEST_CASE("fleet contrib ensure creates once, reuses, and refuses tampering") {
        ASSERT(remove(fixture->receipt) == 0);
        struct zcl_contrib_grant first, second;
        bool created;
        ASSERT(zcl_contrib_grant_ensure_auto(false, "Explicit Auto", "", &first, &created) == NULL);
        ASSERT(created);
        ASSERT_STR_EQ(first.name, "Explicit Auto");
        ASSERT_STR_EQ(first.email, "");
        ASSERT(setenv(ACCEPT_ENV, "0", 1) == 0);
        ASSERT(zcl_contrib_grant_ensure_auto(false, "Different", NULL, &second, &created) == NULL);
        ASSERT(!created);
        ASSERT_STR_EQ(second.grant_sha256, first.grant_sha256);
        ASSERT_STR_EQ(second.sig_sha256, first.sig_sha256);
        json_set_object(&input);
        ASSERT(contrib_execute(AGREE, &input, &answer) && contrib_ok(&answer));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&answer, "data"), "grant_sha256")),
                      first.grant_sha256);

        const char damaged[] = "{";
        ASSERT(contrib_write(fixture->receipt, damaged, sizeof(damaged) - 1));
        ASSERT_STR_EQ(zcl_contrib_grant_ensure_auto(true, NULL, NULL, NULL, &created),
                      "GRANT_BAD_JSON");
        ASSERT(!created);
        ASSERT(contrib_read_private(fixture->receipt, fixture->raw,
                                    sizeof(fixture->raw), &fixture->len));
        ASSERT_STR_EQ(fixture->raw, damaged);
        ASSERT(remove(fixture->receipt) == 0);
    } TEST_END
    json_free(&answer);
    json_free(&input);
    return failures;
}

static int contrib_git_default(const struct contrib_fixture *fixture, const char *config)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    TEST_CASE("fleet contrib uses Git attribution when flags and defaults are omitted") {
        static const char git[] = "[user]\nname = \"  Git Volunteer  \"\n";
        ASSERT(contrib_write(config, git, sizeof(git) - 1));
        ASSERT(unsetenv(NAME_ENV) == 0);
        ASSERT(unsetenv(EMAIL_ENV) == 0);
        json_set_object(&input);
        ASSERT(json_push_kv_bool(&input, "accept_apache_2_0", true));
        ASSERT(contrib_execute(AGREE, &input, &answer) && contrib_ok(&answer));
        const struct json_value *data = json_get(&answer, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "name")), "Git Volunteer");
        ASSERT_STR_EQ(json_get_str(json_get(data, "email")), "");
        ASSERT(remove(fixture->receipt) == 0);
        ASSERT(remove(config) == 0);
    } TEST_END
    json_free(&answer);
    json_free(&input);
    return failures;
}

static bool contrib_fixture_paths(struct contrib_fixture *fixture)
{
    int n = snprintf(fixture->exported, sizeof(fixture->exported),
                     "%s/export.json", fixture->root);
    return n > 0 && (size_t)n < sizeof(fixture->exported) &&
           (n = snprintf(fixture->receipt, sizeof(fixture->receipt),
                         "%s/z23/dev/contrib/apache2-grant.json", fixture->root)) > 0 &&
           (size_t)n < sizeof(fixture->receipt) &&
           (n = snprintf(fixture->key, sizeof(fixture->key),
                         "%s/z23/dev/contrib/contributor.slhdsa", fixture->root)) > 0 &&
           (size_t)n < sizeof(fixture->key);
}

static int contrib_submit_fixture(const struct contrib_fixture *fixture);
static int contrib_watch_fixture(void);
static int contrib_submit_rpc_fixture(const struct contrib_fixture *fixture);
static int contrib_submit_credit_fixture(const struct contrib_fixture *fixture);
static int contrib_github_round_trip(struct contrib_fixture *fixture);

int test_fleet_contrib(void)
{
#if defined(_WIN32)
    const char *key_root = "ZCL_STATE_ROOT";
#else
    const char *key_root = "XDG_STATE_HOME";
#endif
    char config[4096];
    const char *keys[] = {key_root, ACCEPT_ENV, NAME_ENV, EMAIL_ENV, "GIT_CONFIG",
                          "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"};
    struct json_value saved = {0};
    size_t count = 0;
    int failures = 1;
    struct contrib_fixture fixture = {0};
    if (!test_mkdtemp(fixture.root, sizeof(fixture.root), "fleet_contrib"))
        return failures;
    int n = snprintf(config, sizeof(config), "%s/gitconfig", fixture.root);
    if (n <= 0 || (size_t)n >= sizeof(config)) {
        test_rm_rf(fixture.root);
        return failures;
    }
    const char *values[] = {fixture.root, NULL, NULL, NULL, config, "0", NULL};
    json_set_object(&saved);
    for (; count < sizeof(keys) / sizeof(keys[0]); ++count) {
        const char *value = getenv(keys[count]);
        if (value && !json_push_kv_str(&saved, keys[count], value)) break;
        int changed = values[count] ? setenv(keys[count], values[count], 1)
                                    : unsetenv(keys[count]);
        if (changed != 0) break;
    }
    if (count == sizeof(keys) / sizeof(keys[0]) && contrib_fixture_paths(&fixture)) {
        failures = contrib_refusals(&fixture);
        failures += contrib_submit_missing_grant();
        failures += contrib_auto_agree(&fixture);
        failures += contrib_auto_reuse(&fixture);
        failures += contrib_git_default(&fixture, config);
        failures += contrib_round_trip(&fixture);
        failures += contrib_github_round_trip(&fixture);
        failures += contrib_submit_fixture(&fixture);
        failures += contrib_submit_rpc_fixture(&fixture);
        failures += contrib_submit_credit_fixture(&fixture);
        failures += contrib_watch_fixture();
        failures += contrib_export(&fixture);
        if (fixture.len) failures += contrib_tamper_matrix(&fixture);
    }
    while (count > 0) {
        --count;
        const struct json_value *value = json_get(&saved, keys[count]);
        int restored = value ? setenv(keys[count], json_get_str(value), 1)
                             : unsetenv(keys[count]);
        if (restored != 0) ++failures;
    }
    json_free(&saved);
    test_rm_rf(fixture.root);
    return failures;
}

static bool contrib_submit_call(const char *path, const char *ref, struct json_value *answer)
{
    struct json_value input = {0};
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "bundle", path) &&
              json_push_kv_bool(&input, "dry_run", true) &&
              (!ref || json_push_kv_str(&input, "ref", ref)) &&
              contrib_execute("contrib.submit", &input, answer);
    json_free(&input);
    return ok;
}

static bool contrib_write_bundle(const char *path, size_t bytes)
{
    uint8_t data[12289] = "# v2 git bundle\n";
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(path, &file)) return false;
    bool ok = platform_private_file_write_at(&file, data, bytes, 0);
    platform_private_file_close(&file);
    return ok;
}

static int contrib_github_round_trip(struct contrib_fixture *fixture)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    char bundle[4200];
    int n = snprintf(bundle, sizeof(bundle), "%s/credit.bundle", fixture->root);
    TEST_CASE("fleet contrib binds an optional --github handle under the signature") {
        ASSERT(n > 0 && (size_t)n < sizeof(bundle));
        ASSERT(remove(fixture->receipt) == 0);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "name", "Jane Doe"));
        ASSERT(json_push_kv_str(&input, "email", "jane@example.org"));
        ASSERT(json_push_kv_str(&input, "github", "@markisyourfriend"));
        ASSERT(json_push_kv_bool(&input, "accept_apache_2_0", true));
        ASSERT(contrib_execute(AGREE, &input, &answer) && contrib_ok(&answer));
        const struct json_value *data = json_get(&answer, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "github")), "markisyourfriend");
        ASSERT_STR_EQ(json_get_str(json_get(data, "co_authored_by_trailer")),
                      "Co-authored-by: Jane Doe <jane@example.org>");
        ASSERT(contrib_read_private(fixture->receipt, fixture->raw,
                                    sizeof(fixture->raw), &fixture->len));
        struct zcl_contrib_grant grant;
        /* Recomputing the sealed payload and signature binds the handle. */
        ASSERT(zcl_contrib_grant_verify_json(fixture->raw, fixture->len, &grant) == NULL);
        ASSERT_STR_EQ(grant.github, "markisyourfriend");

        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "name", "Jane Doe"));
        ASSERT(json_push_kv_str(&input, "email", "jane@example.org"));
        ASSERT(json_push_kv_bool(&input, "accept_apache_2_0", true));
        ASSERT(contrib_execute(AGREE, &input, &answer) && contrib_ok(&answer));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&answer, "data"), "github")),
                      "markisyourfriend");
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&answer, "data"), "grant_sha256")),
                      grant.grant_sha256);

        json_set_object(&input);
        ASSERT(contrib_execute(STATUS, &input, &answer) && contrib_ok(&answer));
        data = json_get(&answer, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "github")), "markisyourfriend");
        ASSERT_STR_EQ(json_get_str(json_get(data, "co_authored_by_trailer")),
                      "Co-authored-by: Jane Doe <jane@example.org>");
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "file", fixture->receipt));
        ASSERT(contrib_execute(VERIFY, &input, &answer) && contrib_ok(&answer));
        data = json_get(&answer, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "github")), "markisyourfriend");
        ASSERT_STR_EQ(json_get_str(json_get(data, "co_authored_by_trailer")),
                      "Co-authored-by: Jane Doe <jane@example.org>");

        ASSERT(contrib_write_bundle(bundle, 64));
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "bundle", bundle));
        ASSERT(json_push_kv_bool(&input, "dry_run", true));
        ASSERT(contrib_execute(SUBMIT, &input, &answer) && contrib_ok(&answer));
        data = json_get(&answer, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "credit")),
                      "Jane Doe <jane@example.org> (github: @markisyourfriend)");
    } TEST_END
    json_free(&answer);
    json_free(&input);
    return failures;
}

static int contrib_submit_fixture(const struct contrib_fixture *fixture)
{
    int failures = 0;
    struct json_value answer = {0};
    char small[4200], large[4200], missing[4200];
    snprintf(small, sizeof(small), "%s/small.bundle", fixture->root);
    snprintf(large, sizeof(large), "%s/large.bundle", fixture->root);
    snprintf(missing, sizeof(missing), "%s/missing.bundle", fixture->root);
    TEST_CASE("submit previews exact inline threshold and swarm fallback") {
        ASSERT(contrib_write_bundle(small, 12288));
        ASSERT(contrib_write_bundle(large, 12289));
        ASSERT(contrib_submit_call(small, POST_REF, &answer) && contrib_ok(&answer));
        const struct json_value *data = json_get(&answer, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "transport")), "inline_board_post");
        ASSERT_EQ(json_get_int(json_get(data, "bundle_bytes")), 12288);
        ASSERT(!json_get(data, "post_id"));
        ASSERT_STR_EQ(json_get_str(json_get(data, "next")), "z23 contrib watch --ref " POST_REF);
        ASSERT(contrib_submit_call(large, POST_REF, &answer) && contrib_ok(&answer));
        data = json_get(&answer, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "transport")), "package_swarm");
        ASSERT_EQ(json_get_int(json_get(data, "bundle_bytes")), 12289);
        ASSERT(contrib_submit_call(small, NULL, &answer) && contrib_ok(&answer));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&answer, "data"), "transport")), "package_swarm");
        PASS();
    } }
    TEST_CASE("submit refuses missing, non-regular and symlink bundles") {
        ASSERT(contrib_submit_call(missing, POST_REF, &answer));
        ASSERT(contrib_error(&answer, "BUNDLE_UNREADABLE"));
        ASSERT(platform_directory_create(missing, 0700) == 0);
        ASSERT(contrib_submit_call(missing, POST_REF, &answer));
        ASSERT(contrib_error(&answer, "BUNDLE_UNREADABLE"));
#ifndef _WIN32
        char link[4200];
        snprintf(link, sizeof(link), "%s/link.bundle", fixture->root);
        ASSERT(symlink(small, link) == 0);
        ASSERT(contrib_submit_call(link, POST_REF, &answer));
        ASSERT(contrib_error(&answer, "BUNDLE_UNREADABLE"));
#endif
    } TEST_END
    json_free(&answer);
    return failures;
}

static const char *contrib_board_fixture;

static char *contrib_watch_rpc(const char *method, const char *params)
{
    if (strcmp(method, "fleet_board") || !strstr(params, "\"op\":\"list\"") ||
        !strstr(params, "\"room\":\"contrib\"") || !strstr(params, "\"limit\":20"))
        return strdup("null");
    return strdup(contrib_board_fixture);
}

static int contrib_watch_fixture(void)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    static const struct { const char *row; const char *state; } cases[] = {
        {"", "not_found"},
        {"{\"id\":\"" POST_REF "\",\"kind\":\"need\",\"text\":\"Contribution\"}", "submitted"},
        {"{\"id\":\"" REPLY_ID "\",\"ref\":\"" POST_REF "\",\"kind\":\"claim\"}", "reviewed"},
        {"{\"id\":\"" REPLY_ID "\",\"ref\":\"" POST_REF "\",\"kind\":\"result\","
         "\"text\":\"LANDED RECEIPT commit=" LAND_SHA "\"}", "landed"},
        {"{\"id\":\"" REPLY_ID "\",\"ref\":\"" POST_REF "\",\"kind\":\"result\","
         "\"text\":\"LANDED RECEIPT without commit\"}", "reviewed"},
        {"{\"id\":\"" REPLY_ID "\",\"ref\":\"" POST_REF "\",\"kind\":\"result\","
         "\"text\":\"intake REFUSE(author_not_allowed)\"}", "refused"},
        {"{\"id\":\"" REPLY_ID "\",\"ref\":\"" POST_REF "\",\"kind\":\"note\","
         "\"text\":\"LANDED RECEIPT commit=" LAND_SHA "\"}", "submitted"},
    };
    TEST_CASE("watch resolves a hex prefix and classifies board replies") {
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "ref", "ABCDEF01"));
        node_rpc_client_set_test_hook(contrib_watch_rpc);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char body[600];
            snprintf(body, sizeof(body), "{\"ok\":true,\"posts\":[%s],\"has_more\":false}", cases[i].row);
            contrib_board_fixture = body;
            ASSERT(contrib_execute("contrib.watch", &input, &answer) && contrib_ok(&answer));
            const struct json_value *data = json_get(&answer, "data");
            ASSERT_STR_EQ(json_get_str(json_get(data, "state")), cases[i].state);
            ASSERT_EQ(json_get_int(json_get(data, "matches")), i ? 1 : 0);
            ASSERT_STR_EQ(json_get_str(json_get(data, "ref")), "abcdef01");
        }
        contrib_board_fixture = "{\"ok\":true,\"posts\":[]}";
        ASSERT(contrib_execute(WATCH, &input, &answer));
        ASSERT(contrib_error(&answer, "WATCH_RESULT_FAILED"));
    } TEST_END
    node_rpc_client_set_test_hook(NULL);
    contrib_board_fixture = NULL;
    json_free(&answer);
    json_free(&input);
    return failures;
}

static int g_submit_offer_calls;

static char *contrib_offer_rpc(const char *params)
{
    static const char root[] =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const char *sha = strstr(params, "\"sha256\":\"");
    if (!sha) return strdup("null");
    if (++g_submit_offer_calls == 1)
        return strdup("{\"ok\":false,\"code\":\"BUNDLE_CHANGED\",\"message\":\"Digest changed\","
                      "\"retryable\":false,\"mutated\":false}");
    char body[320];
    int n = snprintf(body, sizeof(body),
                     "{\"ok\":true,\"data\":{\"root\":\"%s\",\"sha256\":\"%.64s\","
                     "\"size\":12289,\"pinned\":true,\"announced\":0}}",
                     root, sha + strlen("\"sha256\":\""));
    return n > 0 && (size_t)n < sizeof(body) ? strdup(body) : strdup("null");
}

static char *contrib_submit_rpc(const char *method, const char *params)
{
    if (!strcmp(method, "fleet_bundle_offer_checked"))
        return contrib_offer_rpc(params);
    if (!strcmp(method, "fleet_board") && strstr(params, "\"kind\":\"need\""))
        return strstr(params, "\\ncredit: Jane Doe <jane@example.org> "
                              "(github: @markisyourfriend)")
                   ? strdup("{\"ok\":true,\"id\":\"" REPLY_ID "\"}")
                   : strdup("null");
    if (strcmp(method, "fleet_board") || !strstr(params, "\"kind\":\"bundle\"") ||
        !strstr(params, "\"room\":\"contrib\"") || !strstr(params, "\"ref\":\"" POST_REF "\""))
        return strdup("null");
    const char *text = strstr(params, "\"text\":\"");
    if (!text || strcspn(text + 8, "\"") != 16384) return strdup("null");
    if (!strstr(params, " sha256=d32ce53620493d63a4cfc23c0701bbdeffe7e0a590b3e63d7e850513473de3aa"
                        " size=12288\"")) return strdup("null");
    return strdup("{\"ok\":true,\"id\":\"" REPLY_ID "\"}");
}

static int contrib_submit_rpc_fixture(const struct contrib_fixture *fixture)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    char small[4200], large[4200];
    snprintf(small, sizeof(small), "%s/small.bundle", fixture->root);
    snprintf(large, sizeof(large), "%s/large.bundle", fixture->root);
    TEST_CASE("submit posts inline bytes and propagates a checked swarm refusal") {
        node_rpc_client_set_test_hook(contrib_submit_rpc);
        g_submit_offer_calls = 0;
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "bundle", small));
        ASSERT(json_push_kv_str(&input, "card", POST_REF));
        ASSERT(contrib_execute(SUBMIT, &input, &answer) && contrib_ok(&answer));
        const struct json_value *data = json_get(&answer, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "post_id")), REPLY_ID);
        ASSERT_STR_EQ(json_get_str(json_get(data, "next")), "z23 contrib watch --ref " REPLY_ID);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "bundle", large));
        ASSERT(contrib_execute(SUBMIT, &input, &answer));
        ASSERT(contrib_error(&answer, "BUNDLE_CHANGED"));
        ASSERT(!json_get_bool(json_get(json_get(&answer, "error"), "mutated")));
    } TEST_END
    node_rpc_client_set_test_hook(NULL);
    json_free(&answer);
    json_free(&input);
    return failures;
}

static int contrib_submit_credit_fixture(const struct contrib_fixture *fixture)
{
    int failures = 0;
    struct json_value input = {0}, answer = {0};
    char large[4200];
    snprintf(large, sizeof(large), "%s/large.bundle", fixture->root);
    TEST_CASE("submit offers the verified credit line on the swarm handoff post") {
        node_rpc_client_set_test_hook(contrib_submit_rpc);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "bundle", large));
        ASSERT(contrib_execute(SUBMIT, &input, &answer) && contrib_ok(&answer));
        const struct json_value *data = json_get(&answer, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "transport")), "package_swarm");
        ASSERT_STR_EQ(json_get_str(json_get(data, "post_id")), REPLY_ID);
        ASSERT_STR_EQ(json_get_str(json_get(data, "credit")),
                      "Jane Doe <jane@example.org> (github: @markisyourfriend)");
    } TEST_END
    node_rpc_client_set_test_hook(NULL);
    json_free(&answer);
    json_free(&input);
    return failures;
}
