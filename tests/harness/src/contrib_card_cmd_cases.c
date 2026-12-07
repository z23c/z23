/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.card reads verdicts, writes nothing, and
 * fail-closes on a bad format, key, or path. */
#include "test/test_core.h"
#include "command/cli_render.h"
#include "command/cli_render_contrib_ux.h"
#include "command/native_contrib_card.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void zcl_native_handle_fleet_contrib_card(const struct zcl_command_request *,
                                          struct zcl_command_reply *);

static const char k_ada[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char k_bea[] =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

static void call(const struct json_value *in, struct zcl_command_reply *reply)
{
    struct zcl_command_request req;
    memset(&req, 0, sizeof req);
    req.input = in;
    zcl_command_reply_init(reply, NULL);
    zcl_native_handle_fleet_contrib_card(&req, reply);
}

static int passed(const struct zcl_command_reply *reply)
{
    return reply->status == ZCL_COMMAND_STATUS_PASSED;
}

static int absent(const char *path)
{
    return access(path, F_OK) != 0;
}

static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n;
    if (!fp) return 0;
    n = strlen(text);
    if (n && fwrite(text, 1, n, fp) != n) {
        fclose(fp);
        return 0;
    }
    return fclose(fp) == 0;
}

static int tmpdir(char *dst, size_t cap)
{
    if (mkdir("test-tmp", 0700) != 0 && errno != EEXIST) return 0;
    if (cap < 32) return 0;
    snprintf(dst, cap, "test-tmp/ccardXXXXXX");
    return mkdtemp(dst) != NULL;
}

static int add_line(char *dst, size_t cap, const char *key, const char *handle,
                    const char *area, const char *driver, int n, int attempt,
                    int assertions, int turn)
{
    char sha[41], line[700];
    int wrote;
    size_t used = strlen(dst);
    memset(sha, 'a', 40);
    sha[38] = (char)('a' + (n % 6));
    sha[39] = (char)('0' + (n % 10));
    sha[40] = '\0';
    wrote = snprintf(line, sizeof line,
                     "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"landed\","
                     "\"contributor_key\":\"%s\",\"handle\":\"%s\","
                     "\"card_id\":\"card-%d\",\"area\":\"%s\",\"driver\":\"%s\","
                     "\"landed_commit\":\"%s\",\"landed_at\":1700000000,"
                     "\"attempt\":%d,\"turnaround_s\":%d,\"assertions_added\":%d,"
                     "\"defects_resolved\":1,\"commons_repros\":0}\n",
                     key, handle, n, area, driver, sha, attempt, turn,
                     assertions);
    if (wrote < 0 || (size_t)wrote >= sizeof line || used + (size_t)wrote >= cap)
        return 0;
    memcpy(dst + used, line, (size_t)wrote + 1);
    return 1;
}

static int proof_ok(const char *card, const char *key, int markdown)
{
    char url[160];
    const char *base = "https://z23.sh/explorer/contrib";
    snprintf(url, sizeof url, "%s?key=%s", base, key);
    if (markdown) return strstr(card, url) != NULL;
    return strstr(card, base) != NULL && strstr(card, url + strlen(base)) != NULL;
}

static int case_zero(void)
{
    int failures = 0;
    struct json_value in;
    struct zcl_command_reply reply;
    const struct json_value *known;
    char ghost[64], absent_dir[96];
    TEST_CASE("zero flags and an absent state_dir write nothing") {
        snprintf(ghost, sizeof ghost, "test-tmp/card-zero-ghost");
        snprintf(absent_dir, sizeof absent_dir, "test-tmp/card-absent-dir");
        ASSERT(mkdir("test-tmp", 0700) == 0 || errno == EEXIST);
        unlink(ghost);
        rmdir(absent_dir);
        ASSERT(absent(ghost) && absent(absent_dir));
        call(NULL, &reply);
        ASSERT(passed(&reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "schema")),
                      "zcl.contrib_card.v1");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "format")), "ascii");
        known = json_get(&reply.data, "known");
        ASSERT(known && known->type == JSON_BOOL && !json_get_bool(known));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "landed_slices")), 0);
        ASSERT(strstr(json_get_str(json_get(&reply.data, "card")),
                      "Z23 VOLUNTEER IMPACT CARD"));
        ASSERT(strstr(json_get_str(json_get(&reply.data, "card")), "volunteer"));
        ASSERT(absent(ghost));
        zcl_command_reply_free(&reply);
        json_init(&in);
        json_set_object(&in);
        ASSERT(json_push_kv_str(&in, "state_dir", absent_dir));
        call(&in, &reply);
        ASSERT(passed(&reply));
        known = json_get(&reply.data, "known");
        ASSERT(known && known->type == JSON_BOOL && !json_get_bool(known));
        ASSERT(absent(absent_dir) && absent(ghost));
        zcl_command_reply_free(&reply);
        json_free(&in);
    } TEST_END
    return failures;
}

static int case_ranked(void)
{
    int failures = 0;
    char dir[64], path[96], body[4096], url[160];
    struct json_value in;
    struct zcl_command_reply reply;
    const char *card;
    int i;
    TEST_CASE("matching key renders ascii and markdown proof urls") {
        memset(body, 0, sizeof body);
        ASSERT(tmpdir(dir, sizeof dir));
        snprintf(path, sizeof path, "%s/verdicts.jsonl", dir);
        for (i = 1; i <= 3; i++)
            ASSERT(add_line(body, sizeof body, k_ada, "ada", "cli-ux", "grok",
                            i, 1, 10, 30));
        ASSERT(add_line(body, sizeof body, k_ada, "ada", "rest-api", "claude",
                        4, 2, 5, 90));
        for (i = 1; i <= 5; i++)
            ASSERT(add_line(body, sizeof body, k_bea, "bea", "docs-claims",
                            "gpt", i, 1, 1, 10));
        ASSERT(write_text(path, body));
        snprintf(url, sizeof url,
                 "https://z23.sh/explorer/contrib?key=%s", k_ada);
        json_init(&in);
        json_set_object(&in);
        ASSERT(json_push_kv_str(&in, "verdicts_file", path));
        ASSERT(json_push_kv_str(&in, "key", k_ada));
        ASSERT(json_push_kv_str(&in, "handle", "ada"));
        ASSERT(json_push_kv_str(&in, "format", "ascii"));
        call(&in, &reply);
        card = json_get_str(json_get(&reply.data, "card"));
        ASSERT(passed(&reply));
        ASSERT(json_get_bool(json_get(&reply.data, "known")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "format")), "ascii");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "pubkey")), k_ada);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "handle")), "ada");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "landed_slices")), 4);
        ASSERT(proof_ok(card, k_ada, 0));
        ASSERT(strstr(card, "Landed: 4"));
        ASSERT(strstr(card, "cli-ux"));
        zcl_command_reply_free(&reply);
        json_free(&in);
        json_init(&in);
        json_set_object(&in);
        ASSERT(json_push_kv_str(&in, "verdicts_file", path));
        ASSERT(json_push_kv_str(&in, "key", k_ada));
        ASSERT(json_push_kv_str(&in, "format", "markdown"));
        call(&in, &reply);
        card = json_get_str(json_get(&reply.data, "card"));
        ASSERT(passed(&reply));
        ASSERT(json_get_bool(json_get(&reply.data, "known")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "format")), "markdown");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "landed_slices")), 4);
        ASSERT(proof_ok(card, k_ada, 1));
        ASSERT(strstr(card, url));
        ASSERT(strstr(card, "Join Z23:"));
        zcl_command_reply_free(&reply);
        json_free(&in);
        unlink(path);
        rmdir(dir);
    } TEST_END
    return failures;
}

static int refuse(struct json_value *in, const char *code)
{
    struct zcl_command_reply reply;
    int ok;
    call(in, &reply);
    ok = !passed(&reply) && strcmp(reply.error.code, code) == 0;
    zcl_command_reply_free(&reply);
    json_free(in);
    return ok;
}

static int case_refuse(void)
{
    int failures = 0;
    struct json_value in;
    char dir[64], link[96], escape[] = "../card-cmd-escape";
    TEST_CASE("bad format, key, traversal, and symlink fail closed") {
        ASSERT(tmpdir(dir, sizeof dir));
        snprintf(link, sizeof link, "%s/verdicts.link", dir);
        ASSERT(symlink("missing", link) == 0);
        json_init(&in);
        json_set_object(&in);
        ASSERT(json_push_kv_str(&in, "format", "html"));
        ASSERT(refuse(&in, "INVALID_INPUT"));
        json_init(&in);
        json_set_object(&in);
        ASSERT(json_push_kv_str(&in, "key", "abcd"));
        ASSERT(refuse(&in, "INVALID_INPUT"));
        json_init(&in);
        json_set_object(&in);
        ASSERT(json_push_kv_str(&in, "state_dir", escape));
        ASSERT(refuse(&in, "INVALID_INPUT"));
        ASSERT(absent(escape));
        json_init(&in);
        json_set_object(&in);
        ASSERT(json_push_kv_str(&in, "verdicts_file", "bad\npath"));
        ASSERT(refuse(&in, "INVALID_INPUT"));
        json_init(&in);
        json_set_object(&in);
        ASSERT(json_push_kv_str(&in, "verdicts_file", link));
        ASSERT(refuse(&in, "CONTRIB_CARD_UNREADABLE"));
        unlink(link);
        rmdir(dir);
        ASSERT(absent(escape));
    } TEST_END
    return failures;
}

static int case_wire(void)
{
    int failures = 0;
    const struct zcl_command_registry *cat = zcl_command_catalog();
    const struct zcl_command_spec *spec, *alias;
    bool was = false;
    TEST_CASE("fleet.contrib.card is a read-only idempotent leaf") {
        spec = zcl_command_registry_find(cat, "fleet.contrib.card", NULL);
        alias = zcl_command_registry_find(cat, "contrib.card", &was);
        ASSERT(spec && alias == spec && was);
        ASSERT(spec->effect == ZCL_COMMAND_EFFECT_READ);
        ASSERT(spec->traits & ZCL_COMMAND_TRAIT_IDEMPOTENT);
        ASSERT(spec->required_capabilities & ZCL_COMMAND_CAP_DEV_STATE_READ);
        ASSERT_STR_EQ(spec->input_keys,
                      "format,state_dir,verdicts_file,key,handle,config");
        ASSERT(spec->positional_keys && spec->positional_keys[0] == '\0');
        ASSERT_STR_EQ(spec->output_schema, "zcl.contrib_card.v1");
    } TEST_END
    return failures;
}

static int case_tty(void)
{
    int failures = 0;
    struct json_value root;
    struct zcl_cli_render_env env;
    char out[512];
    size_t n;
    const char *doc =
        "{\"schema\":\"zcl.contrib_card.v1\",\"card\":"
        "\"Z23 VOLUNTEER IMPACT CARD\\n"
        "Proof: https://z23.sh/explorer/contrib\\n\"}";
    TEST_CASE("tty mode prints the card string with newlines") {
        memset(&env, 0, sizeof env);
        env.human = true;
        env.width = 80;
        json_init(&root);
        ASSERT(json_read(&root, doc, strlen(doc)));
        n = zcl_cli_render_contrib_ux(&root, "fleet.contrib.card", &env,
                                      out, sizeof out);
        json_free(&root);
        ASSERT(n > 0);
        ASSERT(strstr(out, "Z23 VOLUNTEER IMPACT CARD\nProof: https://z23.sh/explorer/contrib\n"));
    } TEST_END
    return failures;
}

int contrib_card_cmd_cases(void)
{
    int failures = 0;
    failures += case_zero();
    failures += case_ranked();
    failures += case_refuse();
    failures += case_wire();
    failures += case_tty();
    return failures;
}
