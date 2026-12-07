/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.propose returns a valid zcl.contrib_proposal.v1
 *          card or INVALID_INPUT, and writes nothing. */
#include "test/test_core.h"
#include "command/native_contrib_propose.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "base/hex.h"
#include "sha3/sha3.h"

#include <string.h>

void zcl_native_handle_fleet_contrib_propose(const struct zcl_command_request *,
                                             struct zcl_command_reply *);

#define CPC_PUB "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

static void call(const struct json_value *in, struct zcl_command_reply *reply)
{
    struct zcl_command_request req;
    memset(&req, 0, sizeof req);
    req.input = in;
    zcl_command_reply_init(reply, NULL);
    zcl_native_handle_fleet_contrib_propose(&req, reply);
}

static int passed(const struct zcl_command_reply *reply)
{
    return reply->status == ZCL_COMMAND_STATUS_PASSED;
}

static void put_req(struct json_value *in, const char *area, const char *paths,
                    const char *title)
{
    json_init(in);
    json_set_object(in);
    json_push_kv_str(in, "area", area);
    json_push_kv_str(in, "paths", paths);
    json_push_kv_str(in, "verify_group", "docs_render");
    json_push_kv_str(in, "proposer_pubkey", CPC_PUB);
    json_push_kv_str(in, "title", title);
    json_push_kv_int(in, "created_at", 1767000000);
}

static int cat3(char *dst, size_t cap, const char *a, const char *b,
                const char *c)
{
    size_t na = strlen(a), nb = strlen(b), nc = strlen(c);
    if (na + nb < na || na + nb + nc < nb || na + nb + nc >= cap) return 1;
    memcpy(dst, a, na);
    memcpy(dst + na, b, nb);
    memcpy(dst + na + nb, c, nc + 1);
    return 0;
}

static void derived(const char *area, const char *title, const char *paths,
                    char *out, size_t cap)
{
    char cat[1024];
    uint8_t dig[32];
    char hex[13];
    int n;
    memset(cat, 0, sizeof cat);
    memset(dig, 0, sizeof dig);
    out[0] = '\0';
    if (cat3(cat, sizeof cat, area, title, paths)) return;
    zcl_sha3_256((const unsigned char *)cat, strlen(cat), dig);
    zcl_hex_encode(dig, 6, hex);
    n = snprintf(out, cap, "prop-%s", hex);
    if (n < 0 || (size_t)n >= cap) out[0] = '\0';
}

static int envelope_ok(const struct zcl_command_reply *reply, const char *kind,
                       const char *area, const char *id)
{
    const char *raw;
    const struct json_value *valid;
    if (!passed(reply)) return 1;
    raw = json_get_str(json_get(&reply->data, "proposal_json"));
    valid = json_get(&reply->data, "valid");
    if (!raw || !valid) return 2;
    if (valid->type != JSON_BOOL || !json_get_bool(valid)) return 3;
    if (strcmp(json_get_str(json_get(&reply->data, "schema")),
               "zcl.contrib_propose_cmd.v1") != 0)
        return 4;
    if (strcmp(json_get_str(json_get(&reply->data, "kind")), kind) != 0)
        return 5;
    if (strcmp(json_get_str(json_get(&reply->data, "area")), area) != 0)
        return 6;
    if (strcmp(json_get_str(json_get(&reply->data, "proposal_id")), id) != 0)
        return 7;
    return 0;
}

static int kind_ok(const struct zcl_contrib_proposal *p, const char *kind)
{
    if (strcmp(kind, "offer") == 0) return p->kind == ZCL_CPROP_OFFER;
    if (strcmp(kind, "problem") == 0) return p->kind == ZCL_CPROP_PROBLEM;
    return 0;
}

static int body_ok(const struct zcl_command_reply *reply, const char *kind,
                   const char *area, const char *id, const char *diff,
                   const char *title, const char *path0, const char *path1)
{
    struct zcl_contrib_proposal p;
    char err[64];
    const char *raw = json_get_str(json_get(&reply->data, "proposal_json"));
    memset(&p, 0, sizeof p);
    err[0] = '\0';
    if (!raw || !zcl_contrib_proposal_parse(raw, &p, err, sizeof err)) return 1;
    if (strcmp(p.proposal_id, id) != 0 || strcmp(p.area, area) != 0) return 2;
    if (strcmp(p.difficulty, diff) != 0 || strcmp(p.title, title) != 0)
        return 3;
    if (strcmp(p.owned_paths[0], path0) != 0 || p.created_at != 1767000000)
        return 4;
    if (path1 && p.owned_path_count != 2) return 5;
    if (path1 && strcmp(p.owned_paths[1], path1) != 0) return 5;
    if (!kind_ok(&p, kind)) return 6;
    return 0;
}

static int case_offer(void)
{
    int failures = 0;
    struct json_value in;
    struct zcl_command_reply reply;
    TEST_CASE("fleet.contrib.propose offer formats a proposal") {
        put_req(&in, "cli-ux", "docs/guide.md", "Explain contrib propose");
        json_push_kv_str(&in, "kind", "offer");
        json_push_kv_str(&in, "difficulty", "M");
        json_push_kv_str(&in, "proposal_id", "fix.help.01");
        json_push_kv_str(&in, "summary", "Help text for propose");
        json_push_kv_int(&in, "est_tokens", 1200);
        call(&in, &reply);
        ASSERT_EQ(envelope_ok(&reply, "offer", "cli-ux", "fix.help.01"), 0);
        ASSERT_EQ(body_ok(&reply, "offer", "cli-ux", "fix.help.01", "M",
                          "Explain contrib propose", "docs/guide.md", NULL), 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "est_tokens")),
                  (int64_t)1200);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "summary")),
                      "Help text for propose");
        zcl_command_reply_free(&reply);
        json_free(&in);
    } TEST_END
    return failures;
}

static int case_problem(void)
{
    int failures = 0;
    struct json_value in;
    struct zcl_command_reply reply;
    char id[32];
    const char *area = "docs-claims";
    const char *title = "Document the propose command";
    const char *paths = "docs/a.md,docs/b.md";
    TEST_CASE("fleet.contrib.propose derives an id and problem defaults") {
        derived(area, title, paths, id, sizeof id);
        put_req(&in, area, paths, title);
        call(&in, &reply);
        ASSERT(id[0] != '\0');
        ASSERT_EQ(envelope_ok(&reply, "problem", area, id), 0);
        ASSERT_EQ(body_ok(&reply, "problem", area, id, "S", title, "docs/a.md",
                          "docs/b.md"), 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "est_tokens")),
                  (int64_t)2500);
        ASSERT(json_get(&reply.data, "summary") == NULL);
        zcl_command_reply_free(&reply);
        json_free(&in);
    } TEST_END
    return failures;
}

static void set_str(struct json_value *in, const char *key, const char *val)
{
    struct json_value *cur = json_get_mut(in, key);
    if (cur) json_set_str(cur, val);
    else json_push_kv_str(in, key, val);
}

static int refused(struct json_value *in, const char *needle)
{
    struct zcl_command_reply reply;
    int ok;
    call(in, &reply);
    ok = !passed(&reply) && strcmp(reply.error.code, "INVALID_INPUT") == 0 &&
         strstr(reply.error.message, needle) != NULL;
    zcl_command_reply_free(&reply);
    json_free(in);
    return ok;
}

static int case_refuse(void)
{
    int failures = 0;
    struct json_value in;
    char upper[65];
    TEST_CASE("fleet.contrib.propose refuses bad cards") {
        json_init(&in);
        json_set_object(&in);
        ASSERT(refused(&in, "title"));
        json_init(&in);
        json_set_object(&in);
        json_push_kv_str(&in, "area", "cli-ux");
        json_push_kv_str(&in, "paths", "docs/guide.md");
        json_push_kv_str(&in, "verify_group", "docs_render");
        json_push_kv_str(&in, "proposer_pubkey", CPC_PUB);
        ASSERT(refused(&in, "title"));
        json_init(&in);
        json_set_object(&in);
        json_push_kv_str(&in, "area", "cli-ux");
        json_push_kv_str(&in, "title", "Explain contrib propose");
        json_push_kv_str(&in, "verify_group", "docs_render");
        json_push_kv_str(&in, "proposer_pubkey", CPC_PUB);
        ASSERT(refused(&in, "paths"));
        json_init(&in);
        json_set_object(&in);
        json_push_kv_str(&in, "area", "cli-ux");
        json_push_kv_str(&in, "paths", "docs/guide.md");
        json_push_kv_str(&in, "title", "Explain contrib propose");
        json_push_kv_str(&in, "verify_group", "docs_render");
        json_push_kv_str(&in, "proposer_pubkey", CPC_PUB);
        ASSERT(refused(&in, "created_at"));
        put_req(&in, "cli-ux", "core/x.c", "Explain contrib propose");
        ASSERT(refused(&in, "core/"));
        put_req(&in, "cli-ux", "contexts/wallet/y.c", "Explain contrib propose");
        ASSERT(refused(&in, "contexts/wallet/"));
        put_req(&in, "cli-ux", "docs/guide.md", "Explain contrib propose");
        set_str(&in, "kind", "question");
        ASSERT(refused(&in, "kind"));
        put_req(&in, "not-an-area", "docs/guide.md", "Explain contrib propose");
        ASSERT(refused(&in, "area"));
        put_req(&in, "cli-ux", "docs/guide.md", "Explain contrib propose");
        set_str(&in, "proposer_pubkey", "abcd");
        ASSERT(refused(&in, "proposer_pubkey"));
        memset(upper, 'A', 64);
        upper[64] = '\0';
        put_req(&in, "cli-ux", "docs/guide.md", "Explain contrib propose");
        set_str(&in, "proposer_pubkey", upper);
        ASSERT(refused(&in, "proposer_pubkey"));
    } TEST_END
    return failures;
}

static int case_wire(void)
{
    int failures = 0;
    const struct zcl_command_registry *cat = zcl_command_catalog();
    const struct zcl_command_spec *spec;
    const struct zcl_command_spec *alias;
    bool was = false;
    TEST_CASE("fleet.contrib.propose is a read-only idempotent leaf") {
        spec = zcl_command_registry_find(cat, "fleet.contrib.propose", NULL);
        alias = zcl_command_registry_find(cat, "contrib.propose", &was);
        ASSERT(spec && alias == spec && was);
        ASSERT(spec->effect == ZCL_COMMAND_EFFECT_READ);
        ASSERT(spec->traits & ZCL_COMMAND_TRAIT_IDEMPOTENT);
        ASSERT(spec->required_capabilities & ZCL_COMMAND_CAP_DEV_STATE_READ);
        ASSERT(spec->positional_keys && spec->positional_keys[0] == '\0');
        ASSERT_STR_EQ(spec->output_schema, "zcl.contrib_propose_cmd.v1");
        ASSERT(strstr(spec->input_keys, "title") != NULL);
        ASSERT(strstr(spec->input_keys, "paths") != NULL);
        ASSERT(strstr(spec->input_keys, "est_tokens") != NULL);
    } TEST_END
    return failures;
}

int contrib_propose_cmd_cases(void)
{
    return case_offer() + case_problem() + case_refuse() + case_wire();
}
