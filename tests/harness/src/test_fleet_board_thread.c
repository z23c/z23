/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Thread chronology, summaries, integrity and registered dispatch. */

#include "test/test_core.h"
#include "test/fleet_board_two_node_fixture.h"
#include "models/fleet_board_thread.h"
#include "config/command_catalog.h"
#include "command/native_command.h"
#include "command/native_fleet.h"
#include "controllers/rpc_client.h"
#include "kernel/command_registry.h"
#include "base/safe_alloc.h"
#include "json/json.h"
#include "util/fleet_role_check.h"
#include "../../../engine/composition/src/boot_fleet_board_rpc_internal.h"

#include <sqlite3.h>
#include <string.h>

struct thread_fixture {
    struct node_db db;
    struct fleet_board_post root;
    struct fleet_board_post a;
    struct fleet_board_post b;
    struct fleet_board_post c;
    struct fleet_board_post d;
    struct fleet_board_post descendant;
};

static struct thread_fixture fixture;
static unsigned thread_rpc_calls;
static int64_t thread_last_rpc_offset;
static const char *thread_wire_override;
static char thread_bad_wire[FLEET_BOARD_THREAD_RPC_BODY_BUDGET + 1];

void fb_test_thread_visit_refusal(bool duplicate_root, struct json_value *result);

static int thread_visitor_refusal(bool duplicate_root)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST("thread visitor: capacity and duplicate-root integrity are distinct") {
        fb_test_thread_visit_refusal(duplicate_root, &out);
        ASSERT(!json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "code")),
                      duplicate_root ? "BOARD_READ_FAILED" : "THREAD_TOO_LARGE");
        ASSERT(!json_get(&out, "root"));
        ASSERT(!json_get(&out, "posts"));
        ASSERT(!json_get(&out, "total_replies"));
        ASSERT(!json_get(&out, "next_offset"));
        PASS();
    }
_test_next:;
    json_free(&out);
    return failures;
}

static bool thread_seed_post(
    struct fleet_board_post *post, uint8_t kind, const char *agent,
    const uint8_t *ref, uint64_t created, uint32_t ttl)
{
    uint8_t seed[32], key[32];
    fb_test_identity(1, seed, key);
    fb_test_compose(post, kind, agent, agent, created, ttl);
    fb_test_scope(post, FLEET_BOARD_SCOPE_PUBLIC, "general");
    if (ref)
        memcpy(post->ref, ref, 32);
    return fleet_board_post_sign(post, seed, key) == FLEET_BOARD_OK &&
           db_fleet_board_post_ingest(&fixture.db, post, created, NULL) ==
               FLEET_BOARD_OK;
}

static bool thread_open(void)
{
    memset(&fixture, 0, sizeof(fixture));
    thread_rpc_calls = 0;
    thread_last_rpc_offset = -1;
    thread_wire_override = NULL;
    zcl_fleet_role_checker_install_permissive_for_testing();
    return node_db_open(&fixture.db, ":memory:") &&
           thread_seed_post(&fixture.root, FLEET_BOARD_KIND_NEED,
                            "requester", NULL, 1000, 10000);
}

static void thread_close(void)
{
    node_rpc_client_set_test_hook(NULL);
    thread_wire_override = NULL;
    node_db_close(&fixture.db);
    zcl_fleet_role_checker_install(NULL);
}

static bool thread_input(struct json_value *in, unsigned limit, unsigned offset)
{
    char id[65];
    fleet_board_id_to_hex(fixture.root.id, id);
    json_init(in);
    json_set_object(in);
    return json_push_kv_str(in, "id", id) &&
           json_push_kv_int(in, "limit", limit) &&
           json_push_kv_int(in, "offset", offset);
}

static void thread_read(
    unsigned limit, unsigned offset, int64_t now, struct json_value *out)
{
    struct json_value in, params;
    json_init(out);
    json_init(&params);
    json_set_array(&params);
    if (!thread_input(&in, limit, offset) ||
        !json_push_kv_str(&in, "op", "thread") ||
        !json_push_back(&params, &in))
        fb_error(out, "TEST_INPUT", "fixture input allocation failed");
    else
        fb_test_board_dispatch_at(&fixture.db, &params, out, now);
    json_free(&params);
    json_free(&in);
}

static int thread_chronology(void)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST("thread: chronological pages despite reverse arrival") {
        ASSERT(thread_open());
        ASSERT(thread_seed_post(&fixture.b, FLEET_BOARD_KIND_CLAIM,
                                "later", fixture.root.id, 1030, 3600));
        ASSERT(thread_seed_post(&fixture.a, FLEET_BOARD_KIND_CLAIM,
                                "earlier", fixture.root.id, 1020, 3600));
        thread_read(1, 0, 1100, &out);
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(
            json_at(json_get(&out, "posts"), 0), "agent")), "earlier");
        ASSERT_EQ(json_get_int(json_get(&out, "claims")), 2);
        ASSERT_EQ(json_get_int(json_get(&out, "total_replies")), 2);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "latest_claim_agent")),
                      "later");
        ASSERT_STR_EQ(json_get_str(json_get(&out, "thread_state")), "claimed");
        ASSERT(json_get_bool(json_get(&out, "has_more")));
        ASSERT_EQ(json_get_int(json_get(&out, "next_offset")), 1);

        json_free(&out);
        thread_read(1, 1, 1100, &out);
        ASSERT_STR_EQ(json_get_str(json_get(
            json_at(json_get(&out, "posts"), 0), "agent")), "later");
        ASSERT_EQ(json_get_int(json_get(&out, "claims")), 2);
        ASSERT_EQ(json_get_int(json_get(&out, "returned")), 1);
        ASSERT(!json_get_bool(json_get(&out, "has_more")));

        json_free(&out);
        thread_read(1, 10000, 1100, &out);
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT_EQ(json_size(json_get(&out, "posts")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "next_offset")), 10000);
        ASSERT_EQ(json_get_int(json_get(&out, "claims")), 2);
        ASSERT(!json_get_bool(json_get(&out, "has_more")));
        PASS();
    }
_test_next:;
    json_free(&out);
    thread_close();
    return failures;
}

static int thread_ties(uint8_t kind)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST("thread: tied claims and offers select the greatest actual id") {
        ASSERT(thread_open());
        ASSERT(thread_seed_post(&fixture.a, kind, "alpha",
                                fixture.root.id, 1010, 3600));
        ASSERT(thread_seed_post(&fixture.b, kind, "beta",
                                fixture.root.id, 1010, 3600));
        const struct fleet_board_post *lo = &fixture.a;
        const struct fleet_board_post *hi = &fixture.b;
        if (memcmp(lo->id, hi->id, 32) > 0) {
            lo = &fixture.b;
            hi = &fixture.a;
        }
        char low_id[65], high_id[65];
        fleet_board_id_to_hex(lo->id, low_id);
        fleet_board_id_to_hex(hi->id, high_id);
        thread_read(1, 0, 1100, &out);
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(
            json_at(json_get(&out, "posts"), 0), "id")), low_id);
        ASSERT_EQ(json_get_int(json_get(&out, "total_replies")), 2);
        if (kind == FLEET_BOARD_KIND_CLAIM) {
            ASSERT_EQ(json_get_int(json_get(&out, "claims")), 2);
            ASSERT_STR_EQ(json_get_str(json_get(&out, "latest_claim_agent")),
                          hi->agent);
        } else {
            ASSERT_EQ(json_get_int(json_get(&out, "offers")), 2);
            ASSERT_STR_EQ(json_get_str(json_get(&out, "latest_offer_id")),
                          high_id);
        }
        json_free(&out);
        thread_read(1, 1, 1100, &out);
        ASSERT_STR_EQ(json_get_str(json_get(
            json_at(json_get(&out, "posts"), 0), "id")), high_id);
        PASS();
    }
_test_next:;
    json_free(&out);
    thread_close();
    return failures;
}

static int thread_states(void)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST("thread: root and descendants excluded; summary spans pages") {
        ASSERT(thread_open());
        thread_read(1, 0, 1100, &out);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "thread_state")), "open");
        ASSERT_EQ(json_get_int(json_get(&out, "total_replies")), 0);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "latest_claim_agent")), "");
        ASSERT_STR_EQ(json_get_str(json_get(&out, "latest_offer_id")), "");

        ASSERT(thread_seed_post(&fixture.a, FLEET_BOARD_KIND_CLAIM,
                                "worker", fixture.root.id, 1010, 3600));
        ASSERT(thread_seed_post(&fixture.descendant, FLEET_BOARD_KIND_RESULT,
                                "indirect", fixture.a.id, 1011, 3600));
        json_free(&out);
        thread_read(1, 0, 1100, &out);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "thread_state")), "claimed");
        ASSERT_EQ(json_get_int(json_get(&out, "results")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "total_replies")), 1);

        ASSERT(thread_seed_post(&fixture.b, FLEET_BOARD_KIND_OFFER,
                                "helper", fixture.root.id, 1020, 3600));
        json_free(&out);
        thread_read(1, 0, 1100, &out);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "thread_state")), "offered");
        ASSERT_EQ(json_get_int(json_get(&out, "offers")), 1);

        ASSERT(thread_seed_post(&fixture.c, FLEET_BOARD_KIND_RESULT,
                                "result", fixture.root.id, 1030, 3600));
        ASSERT(thread_seed_post(&fixture.d, FLEET_BOARD_KIND_NOTE,
                                "note", fixture.root.id, 1040, 3600));
        json_free(&out);
        thread_read(1, 0, 1100, &out);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "thread_state")), "resolved");
        ASSERT_EQ(json_get_int(json_get(&out, "claims")), 1);
        ASSERT_EQ(json_get_int(json_get(&out, "offers")), 1);
        ASSERT_EQ(json_get_int(json_get(&out, "results")), 1);
        ASSERT_EQ(json_get_int(json_get(&out, "notes")), 1);
        ASSERT_EQ(json_get_int(json_get(&out, "total_replies")), 4);
        ASSERT_EQ(json_get_int(json_get(&out, "returned")), 1);
        PASS();
    }
_test_next:;
    json_free(&out);
    thread_close();
    return failures;
}

static bool thread_expiring_replies(void)
{
    return thread_seed_post(&fixture.a, FLEET_BOARD_KIND_CLAIM,
                            "claim", fixture.root.id, 1010, 3600) &&
           thread_seed_post(&fixture.b, FLEET_BOARD_KIND_OFFER,
                            "offer", fixture.root.id, 1020, 3590) &&
           thread_seed_post(&fixture.c, FLEET_BOARD_KIND_RESULT,
                            "result", fixture.root.id, 1030, 3580) &&
           thread_seed_post(&fixture.d, FLEET_BOARD_KIND_NOTE,
                            "note", fixture.root.id, 1040, 3570);
}

static int thread_expiry(void)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST("thread: exact expiry removes counts, latest values and state") {
        ASSERT(thread_open());
        ASSERT(thread_expiring_replies());
        thread_read(1, 0, 4609, &out);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "thread_state")), "resolved");
        ASSERT_EQ(json_get_int(json_get(&out, "total_replies")), 4);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "latest_claim_agent")),
                      "claim");
        char offer_id[65];
        fleet_board_id_to_hex(fixture.b.id, offer_id);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "latest_offer_id")),
                      offer_id);

        json_free(&out);
        thread_read(1, 0, 4610, &out);
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT(json_get(&out, "root"));
        ASSERT_EQ(json_size(json_get(&out, "posts")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "claims")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "offers")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "results")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "notes")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "total_replies")), 0);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "latest_claim_agent")), "");
        ASSERT_STR_EQ(json_get_str(json_get(&out, "latest_offer_id")), "");
        ASSERT_STR_EQ(json_get_str(json_get(&out, "thread_state")), "open");
        PASS();
    }
_test_next:;
    json_free(&out);
    thread_close();
    return failures;
}

static int thread_absent(unsigned mode)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST("thread: orphan replies cannot supply missing or expired roots") {
        ASSERT(thread_open());
        if (mode == 0)
            memset(fixture.root.id, 0x42, 32);
        if (mode == 2)
            memset(fixture.root.id, 0, 32);
        ASSERT(thread_seed_post(&fixture.a, FLEET_BOARD_KIND_CLAIM,
                                "live-reply", fixture.root.id, 1050, 20000));
        int64_t now = mode == 1 ? 11000 : 1100;
        thread_read(32, 0, now, &out);
        ASSERT(!json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "code")), "NOT_FOUND");
        ASSERT(!json_get(&out, "root"));
        ASSERT(!json_get(&out, "posts"));
        ASSERT(!json_get(&out, "claims"));
        ASSERT(!json_get(&out, "thread_state"));
        PASS();
    }
_test_next:;
    json_free(&out);
    thread_close();
    return failures;
}

static int thread_corruption(const char *sql, int64_t now)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST("thread: off-page corruption and forged expiry fail closed") {
        ASSERT(thread_open());
        ASSERT(thread_seed_post(&fixture.a, FLEET_BOARD_KIND_CLAIM,
                                "claim", fixture.root.id, 1010, 3600));
        ASSERT(thread_seed_post(&fixture.b, FLEET_BOARD_KIND_RESULT,
                                "result", fixture.root.id, 1020, 3600));
        ASSERT_EQ(TEST_DB_EXEC(fixture.db.db, sql), SQLITE_OK);
        thread_read(1, 0, now, &out);
        ASSERT(!json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "code")),
                      "BOARD_READ_FAILED");
        ASSERT(!json_get(&out, "posts"));
        ASSERT(!json_get(&out, "thread_state"));
        ASSERT(!json_get(&out, "total_replies"));
        PASS();
    }
_test_next:;
    json_free(&out);
    thread_close();
    return failures;
}

/* The existing RPC transport owns and releases this allocation. */
static char *thread_rpc_hook(const char *method, const char *params)
{
    struct json_value input, out;
    json_init(&input);
    json_init(&out);
    char *wire = NULL;
    thread_rpc_calls++;
    if (strcmp(method, "fleet_board") != 0)
        goto done;
    if (thread_wire_override) {
        size_t n = strlen(thread_wire_override);
        wire = zcl_calloc(n + 1, 1, "test.thread.override");
        if (wire)
            memcpy(wire, thread_wire_override, n + 1);
        goto done;
    }
    if (!json_read(&input, params, strlen(params)))
        goto done;
    thread_last_rpc_offset =
        json_get_int(json_get(json_at(&input, 0), "offset"));
    fb_test_board_dispatch_at(&fixture.db, &input, &out, 1100);
    size_t n = json_write(&out, NULL, 0);
    if (n && n <= FLEET_BOARD_THREAD_RPC_BODY_BUDGET) {
        wire = zcl_calloc(n + 1, 1, "test.thread.rpc");
        if (wire)
            (void)json_write(&out, wire, n + 1);
    }
done:
    json_free(&out);
    json_free(&input);
    return wire;
}

static void thread_native_reset(struct zcl_command_reply *reply)
{
    zcl_command_reply_free(reply);
    zcl_command_reply_init(reply, "zcl.fleet_board_thread.v1");
}

static int thread_native_budget(void)
{
    int failures = 0;
    struct json_value in;
    struct zcl_command_reply reply;
    json_init(&in);
    zcl_command_reply_init(&reply, "zcl.fleet_board_thread.v1");
    TEST("thread native: exact measured allowance, minus one and zero") {
        ASSERT(thread_open());
        ASSERT(thread_input(&in, 32, 0));
        node_rpc_client_set_test_hook(thread_rpc_hook);
        struct zcl_command_request request = {.input = &in};
        zcl_native_handle_fleet_board_thread(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(thread_rpc_calls, 1);
        ASSERT(json_get(&reply.data, "root"));
        ASSERT(!json_get(&reply.data, "ok"));
        size_t needed = json_write(&reply.data, NULL, 0);
        ASSERT(needed > 0);

        thread_native_reset(&reply);
        request.success_data_budget_provided = true;
        request.success_data_budget = needed;
        zcl_native_handle_fleet_board_thread(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_write(&reply.data, NULL, 0), needed);
        ASSERT_EQ(thread_rpc_calls, 2);

        thread_native_reset(&reply);
        request.success_data_budget = needed - 1;
        zcl_native_handle_fleet_board_thread(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "THREAD_BUDGET");
        ASSERT(!json_get(&reply.data, "root"));
        ASSERT(!json_get(&reply.data, "next_offset"));
        ASSERT_EQ(thread_rpc_calls, 3);

        thread_native_reset(&reply);
        request.success_data_budget = 0;
        zcl_native_handle_fleet_board_thread(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "THREAD_BUDGET");
        ASSERT(!json_get(&reply.data, "root"));
        ASSERT(!json_get(&reply.data, "next_offset"));
        ASSERT_EQ(thread_rpc_calls, 4);
        PASS();
    }
_test_next:;
    zcl_command_reply_free(&reply);
    json_free(&in);
    thread_close();
    return failures;
}

/* NULL replacement omits the field rather than changing its value. */
static bool thread_invalid_wire(const char *key, const char *replacement)
{
    struct json_value valid, changed, value;
    json_init(&changed);
    json_init(&value);
    json_set_object(&changed);
    thread_read(32, 0, 1100, &valid);
    bool ok = json_get_bool(json_get(&valid, "ok"));
    for (size_t i = 0; ok && i < valid.num_children; i++) {
        const char *name = valid.keys[i];
        if (strcmp(name, key) != 0)
            ok = json_push_kv(&changed, name, &valid.children[i]);
    }
    if (ok && replacement)
        ok = json_read(&value, replacement, strlen(replacement)) &&
             json_push_kv(&changed, key, &value);
    if (ok)
        ok = json_write(&changed, thread_bad_wire, sizeof(thread_bad_wire)) <
             sizeof(thread_bad_wire);
    json_free(&value);
    json_free(&changed);
    json_free(&valid);
    if (ok)
        thread_wire_override = thread_bad_wire;
    return ok;
}

static int thread_native_invalid(
    const char *raw, const char *key, const char *replacement)
{
    int failures = 0;
    struct json_value in;
    struct zcl_command_reply reply;
    json_init(&in);
    zcl_command_reply_init(&reply, "zcl.fleet_board_thread.v1");
    TEST("thread native: malformed success is never published") {
        ASSERT(thread_open());
        ASSERT(thread_input(&in, 32, 0));
        if (raw)
            thread_wire_override = raw;
        else
            ASSERT(thread_invalid_wire(key, replacement));
        node_rpc_client_set_test_hook(thread_rpc_hook);
        struct zcl_command_request request = {.input = &in};
        zcl_native_handle_fleet_board_thread(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "THREAD_RESPONSE_INVALID");
        ASSERT_EQ(thread_rpc_calls, 1);
        ASSERT(!json_get(&reply.data, "root"));
        ASSERT(!json_get(&reply.data, "posts"));
        ASSERT(!json_get(&reply.data, "next_offset"));
        PASS();
    }
_test_next:;
    zcl_command_reply_free(&reply);
    json_free(&in);
    thread_close();
    return failures;
}

static int thread_native_wrong_root(void)
{
    int failures = 0;
    struct json_value in, out;
    struct zcl_command_reply reply;
    json_init(&in);
    json_init(&out);
    zcl_command_reply_init(&reply, "zcl.fleet_board_thread.v1");
    TEST("thread native: root identity must match the requested id") {
        ASSERT(thread_open());
        ASSERT(thread_input(&in, 32, 0));
        thread_read(32, 0, 1100, &out);
        ASSERT(json_get_bool(json_get(&out, "ok")));
        struct json_value *root = json_get_mut(&out, "root");
        ASSERT(root && root->type == JSON_OBJ);
        struct json_value *id = json_get_mut(root, "id");
        ASSERT(id && id->type == JSON_STR);
        json_set_str(id,
            "0000000000000000000000000000000000000000000000000000000000000000");
        ASSERT(json_write(&out, thread_bad_wire, sizeof(thread_bad_wire)) <
               sizeof(thread_bad_wire));
        thread_wire_override = thread_bad_wire;
        node_rpc_client_set_test_hook(thread_rpc_hook);
        struct zcl_command_request request = {.input = &in};
        zcl_native_handle_fleet_board_thread(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "THREAD_RESPONSE_INVALID");
        ASSERT_EQ(thread_rpc_calls, 1);
        ASSERT(!json_get(&reply.data, "root"));
        ASSERT(!json_get(&reply.data, "next_offset"));
        PASS();
    }
_test_next:;
    zcl_command_reply_free(&reply);
    json_free(&out);
    json_free(&in);
    thread_close();
    return failures;
}

static int thread_native_bad_fields(void)
{
    static const struct {
        const char *key;
        const char *replacement;
    } cases[] = {
        {"ok", "\"true\""},
        {"posts", NULL},
        {"posts", "{}"},
        {"claims", "\"0\""},
        {"offers", "false"},
        {"results", "[]"},
        {"notes", "{}"},
        {"latest_claim_agent", "0"},
        {"latest_offer_id", "false"},
        {"thread_state", "0"},
        {"offset", "\"0\""},
        {"limit", "\"32\""},
        {"returned", "false"},
        {"total_replies", "\"0\""},
        {"next_offset", "{}"},
        {"has_more", "\"false\""},
        {"stopped_by", "0"},
        {"offset", "1"},
        {"limit", "31"},
        {"returned", "1"},
        {"total_replies", "1"},
        {"next_offset", "1"},
        {"has_more", "true"},
        {"stopped_by", "\"limit\""},
        {"thread_state", "\"claimed\""},
        {"latest_claim_agent", "\"unexpected\""},
        {"latest_offer_id", "\"unexpected\""},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        failures += thread_native_invalid(
            NULL, cases[i].key, cases[i].replacement);
    return failures;
}

static bool thread_registry_call(
    const struct json_value *input, struct json_value *out,
    enum zcl_command_exit *rc)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(reg, "fleet.board.thread", NULL);
    struct zcl_command_context ctx = {
        .registry = reg,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    char wire[65536];
    if (!spec)
        return false;
    size_t n = zcl_command_registry_execute_json(
        reg, spec, &ctx, input, false, "fleet.board.thread", "normal",
        65536, 0, NULL, wire, sizeof(wire), rc);
    return n > 0 && n < sizeof(wire) && json_read(out, wire, n);
}

static int thread_registry(void)
{
    int failures = 0;
    struct json_value in, out;
    json_init(&in);
    json_init(&out);
    TEST("thread registry: structured offset one reaches registered handler") {
        ASSERT(thread_open());
        ASSERT(thread_seed_post(&fixture.a, FLEET_BOARD_KIND_CLAIM,
                                "first", fixture.root.id, 1010, 3600));
        ASSERT(thread_seed_post(&fixture.b, FLEET_BOARD_KIND_OFFER,
                                "second", fixture.root.id, 1020, 3600));
        ASSERT(thread_input(&in, 1, 1));
        node_rpc_client_set_test_hook(thread_rpc_hook);
        enum zcl_command_exit rc = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(thread_registry_call(&in, &out, &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(thread_rpc_calls, 1);
        const struct json_value *data = json_get(&out, "data");
        ASSERT(data && data->type == JSON_OBJ);
        ASSERT_EQ(json_get_int(json_get(data, "offset")), 1);
        ASSERT_EQ(json_get_int(json_get(data, "returned")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(
            json_at(json_get(data, "posts"), 0), "agent")), "second");
        PASS();
    }
_test_next:;
    json_free(&out);
    json_free(&in);
    thread_close();
    return failures;
}

static int thread_registry_refusal(const char *key, int64_t value)
{
    int failures = 0;
    struct json_value in, out;
    json_init(&in);
    json_init(&out);
    TEST("thread registry: invalid bound or unknown key refuses before RPC") {
        ASSERT(thread_open());
        ASSERT(thread_input(&in, 1, 0));
        struct json_value *field = json_get_mut(&in, key);
        if (field)
            json_set_int(field, value);
        else
            ASSERT(json_push_kv_int(&in, key, value));
        node_rpc_client_set_test_hook(thread_rpc_hook);
        enum zcl_command_exit rc = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(thread_registry_call(&in, &out, &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_EQ(thread_rpc_calls, 0);
        PASS();
    }
_test_next:;
    json_free(&out);
    json_free(&in);
    thread_close();
    return failures;
}

static int thread_cli(void)
{
    int failures = 0;
    TEST("thread CLI: positional id and offset flag reach real dispatch") {
        ASSERT(thread_open());
        ASSERT(thread_seed_post(&fixture.a, FLEET_BOARD_KIND_CLAIM,
                                "first", fixture.root.id, 1010, 3600));
        ASSERT(thread_seed_post(&fixture.b, FLEET_BOARD_KIND_OFFER,
                                "second", fixture.root.id, 1020, 3600));
        char id[65];
        fleet_board_id_to_hex(fixture.root.id, id);
        const char *args[] = {
            "board", "thread", id, "--limit=1", "--offset=1"
        };
        node_rpc_client_set_test_hook(thread_rpc_hook);
        int rc = zcl_native_command_main(
            "fleet", args, 5, "", 0, CHAIN_MAIN, false);
        ASSERT_EQ(rc, 0);
        ASSERT_EQ(thread_rpc_calls, 1);
        ASSERT_EQ(thread_last_rpc_offset, 1);
        PASS();
    }
_test_next:;
    thread_close();
    return failures;
}

static int thread_describe(const char *path, size_t budget)
{
    int failures = 0;
    struct json_value doc;
    json_init(&doc);
    TEST("thread describe: document stays within the existing ceiling") {
        char wire[3585];
        size_t n = zcl_command_registry_describe_json(
            zcl_command_catalog(), path, wire, sizeof(wire));
        ASSERT(n > 0);
        ASSERT(n <= budget);
        ASSERT(n < sizeof(wire));
        ASSERT(json_read(&doc, wire, n));
        ASSERT_EQ(doc.type, JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "path")), path);
        PASS();
    }
_test_next:;
    json_free(&doc);
    return failures;
}

static bool thread_mutate_field(
    struct json_value *body, int index, const char *key, const char *raw)
{
    struct json_value *object = body;
    if (index >= 0) {
        struct json_value *posts = json_get_mut(body, "posts");
        if (!posts || posts->type != JSON_ARR)
            return false;
        if ((size_t)index >= posts->num_children)
            return false;
        object = &posts->children[index];
    }
    struct json_value *field = json_get_mut(object, key);
    if (!field)
        return false;
    struct json_value value;
    json_init(&value);
    if (!json_read(&value, raw, strlen(raw))) {
        json_free(&value);
        return false;
    }
    json_free(field);
    *field = value;
    return true;
}

static bool thread_mutate_tied_case(struct json_value *body)
{
    struct json_value *posts = json_get_mut(body, "posts");
    if (!posts || posts->type != JSON_ARR)
        return false;
    if (posts->num_children != 3)
        return false;
    struct json_value *claim = &posts->children[1];
    struct json_value *offer = &posts->children[2];
    char wire[8192], lower[65], upper[65];
    memset(lower, 'a', 64);
    memset(upper, 'A', 64);
    lower[64] = upper[64] = '\0';
    size_t n = json_write(claim, wire, sizeof(wire));
    if (!n || n >= sizeof(wire))
        return false;
    json_free(offer);
    json_init(offer);
    if (!json_read(offer, wire, n))
        return false;
    json_set_str(json_get_mut(claim, "id"), upper);
    json_set_str(json_get_mut(offer, "id"), lower);
    json_set_int(json_get_mut(body, "claims"), 2);
    json_set_int(json_get_mut(body, "offers"), 0);
    json_set_str(json_get_mut(body, "latest_offer_id"), "");
    json_set_str(json_get_mut(body, "thread_state"), "claimed");
    return true;
}

static int thread_nonempty_invalid(unsigned mode)
{
    static const struct {
        unsigned offset;
        unsigned limit;
        int index;
        const char *key;
        const char *raw;
        const char *second_key;
        const char *second_raw;
    } cases[] = {
        {0, 32, -1, "claims", "0", "latest_claim_agent", "\"\""},
        {0, 32, -1, "notes", "1", NULL, NULL},
        {0, 32, -1, "results", "1", "thread_state", "\"resolved\""},
        {0, 32, -1, "latest_claim_agent", "\"wrong\"", NULL, NULL},
        {0, 32, -1, "latest_offer_id",
         "\"1111111111111111111111111111111111111111111111111111111111111111\"",
         NULL, NULL},
        {0, 32, 0, "kind", "\"unknown-kind\"", NULL, NULL},
        {0, 32, 0, "scope", "\"unknown-scope\"", NULL, NULL},
        {0, 32, -1, NULL, NULL, NULL, NULL},
        {1, 1, -1, "claims", "0", "latest_claim_agent", "\"\""},
        {1, 32, -1, "latest_claim_agent", "\"wrong\"", NULL, NULL},
        {2, 32, -1, "latest_offer_id",
         "\"1111111111111111111111111111111111111111111111111111111111111111\"",
         NULL, NULL},
        {0, 32, -1, "thread_state", "\"open\"", NULL, NULL},
    };
    int failures = 0;
    struct json_value in, body;
    struct zcl_command_reply reply;
    json_init(&in);
    json_init(&body);
    zcl_command_reply_init(&reply, "zcl.fleet_board_thread.v1");
    TEST("thread native: nonempty page and summary must agree") {
        ASSERT(mode < sizeof(cases) / sizeof(cases[0]));
        ASSERT(thread_open());
        ASSERT(thread_seed_post(&fixture.c, FLEET_BOARD_KIND_NEED,
                                "other", fixture.root.id, 1005, 3600));
        ASSERT(thread_seed_post(&fixture.a, FLEET_BOARD_KIND_CLAIM,
                                "claimant", fixture.root.id, 1010, 3600));
        ASSERT(thread_seed_post(&fixture.b, FLEET_BOARD_KIND_OFFER,
                                "offerer", fixture.root.id, 1020, 3600));
        ASSERT(thread_input(&in, cases[mode].limit, cases[mode].offset));
        node_rpc_client_set_test_hook(thread_rpc_hook);
        struct zcl_command_request request = {.input = &in};
        zcl_native_handle_fleet_board_thread(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(thread_rpc_calls, 1);
        thread_native_reset(&reply);

        thread_read(cases[mode].limit, cases[mode].offset, 1100, &body);
        ASSERT(json_get_bool(json_get(&body, "ok")));
        if (!cases[mode].key) {
            ASSERT(thread_mutate_tied_case(&body));
        } else {
            ASSERT(thread_mutate_field(
                &body, cases[mode].index, cases[mode].key, cases[mode].raw));
            if (cases[mode].second_key)
                ASSERT(thread_mutate_field(
                    &body, -1, cases[mode].second_key,
                    cases[mode].second_raw));
        }
        size_t n = json_write(&body, thread_bad_wire, sizeof(thread_bad_wire));
        ASSERT(n > 0);
        ASSERT(n < sizeof(thread_bad_wire));
        thread_wire_override = thread_bad_wire;
        zcl_native_handle_fleet_board_thread(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "THREAD_RESPONSE_INVALID");
        ASSERT_EQ(thread_rpc_calls, 2);
        ASSERT(!json_get(&reply.data, "root"));
        ASSERT(!json_get(&reply.data, "posts"));
        ASSERT(!json_get(&reply.data, "next_offset"));
        PASS();
    }
_test_next:;
    zcl_command_reply_free(&reply);
    json_free(&body);
    json_free(&in);
    thread_close();
    return failures;
}

static int thread_native_rpc_ceiling(void)
{
    static char wire[FLEET_BOARD_THREAD_RPC_BODY_BUDGET + 2];
    static const char prefix[] = "{\"ok\":true,\"padding\":\"";
    int failures = 0;
    struct json_value in;
    struct zcl_command_reply reply;
    json_init(&in);
    zcl_command_reply_init(&reply, "zcl.fleet_board_thread.v1");
    TEST("thread native: oversized override reaches the RPC-body ceiling") {
        ASSERT(thread_open());
        ASSERT(thread_input(&in, 32, 0));
        memset(wire, 'x', sizeof(wire) - 1);
        memcpy(wire, prefix, sizeof(prefix) - 1);
        memcpy(wire + sizeof(wire) - 3, "\"}", 2);
        wire[sizeof(wire) - 1] = '\0';
        ASSERT_EQ(strlen(wire), FLEET_BOARD_THREAD_RPC_BODY_BUDGET + 1);
        thread_wire_override = wire;
        node_rpc_client_set_test_hook(thread_rpc_hook);
        struct zcl_command_request request = {.input = &in};
        zcl_native_handle_fleet_board_thread(&request, &reply);
        ASSERT_EQ(thread_rpc_calls, 1);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "THREAD_BUDGET");
        ASSERT(!json_get(&reply.data, "root"));
        ASSERT(!json_get(&reply.data, "posts"));
        ASSERT(!json_get(&reply.data, "next_offset"));
        PASS();
    }
_test_next:;
    zcl_command_reply_free(&reply);
    json_free(&in);
    thread_close();
    return failures;
}

static bool thread_seed_ceiling_page(void)
{
    char text[FLEET_BOARD_TEXT_MAX + 1];
    uint8_t seed[32], key[32];
    memset(text, '\n', sizeof(text) - 1);
    text[sizeof(text) - 1] = '\0';
    fb_test_identity(1, seed, key);
    for (unsigned i = 0; i < FLEET_BOARD_THREAD_LIMIT; i++) {
        uint64_t created = 1010 + i;
        fb_test_compose(&fixture.a, FLEET_BOARD_KIND_NOTE,
                        "large", text, created, 3600);
        fb_test_scope(&fixture.a, FLEET_BOARD_SCOPE_PUBLIC, "general");
        memcpy(fixture.a.ref, fixture.root.id, 32);
        if (fleet_board_post_sign(&fixture.a, seed, key) != FLEET_BOARD_OK)
            return false;
        if (db_fleet_board_post_ingest(
                &fixture.db, &fixture.a, created, NULL) != FLEET_BOARD_OK)
            return false;
    }
    return true;
}

static int thread_node_rpc_ceiling(void)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST("thread dispatch: escaped page exceeds the node RPC-body ceiling") {
        ASSERT(thread_open());
        ASSERT(thread_seed_ceiling_page());
        ASSERT((size_t)FLEET_BOARD_THREAD_LIMIT *
                   FLEET_BOARD_TEXT_MAX * 2 >=
               FLEET_BOARD_THREAD_RPC_BODY_BUDGET);
        thread_read(32, 0, 1100, &out);
        ASSERT(!json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "code")), "THREAD_BUDGET");
        ASSERT(!json_get(&out, "root"));
        ASSERT(!json_get(&out, "posts"));
        ASSERT(!json_get(&out, "next_offset"));
        json_free(&out);

        thread_read(1, 0, 1100, &out);
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT_EQ(json_get_int(json_get(&out, "returned")), 1);
        ASSERT_EQ(json_get_int(json_get(&out, "total_replies")), 32);
        ASSERT_EQ(json_get_int(json_get(&out, "next_offset")), 1);
        ASSERT(json_get_bool(json_get(&out, "has_more")));
        ASSERT(json_write(&out, NULL, 0) <=
               FLEET_BOARD_THREAD_RPC_BODY_BUDGET);
        size_t measured = json_write(&out, NULL, 0);
        ASSERT_EQ(json_write(&out, thread_bad_wire, sizeof(thread_bad_wire)),
                  measured);
        ASSERT_EQ(strlen(thread_bad_wire), measured);
        PASS();
    }
_test_next:;
    json_free(&out);
    thread_close();
    return failures;
}

int test_fleet_board_thread(void)
{
    int failures = 0;
    failures += thread_chronology();
    failures += thread_visitor_refusal(false);
    failures += thread_visitor_refusal(true);
    failures += thread_ties(FLEET_BOARD_KIND_CLAIM);
    failures += thread_ties(FLEET_BOARD_KIND_OFFER);
    failures += thread_states();
    failures += thread_expiry();
    failures += thread_absent(0);
    failures += thread_absent(1);
    failures += thread_absent(2);
    failures += thread_corruption(
        "UPDATE fleet_board_posts SET text='corrupt' WHERE kind=5", 1100);
    failures += thread_corruption(
        "UPDATE fleet_board_posts SET expires_at=1099 WHERE kind=5", 1100);
    failures += thread_corruption(
        "UPDATE fleet_board_posts SET expires_at=999999 WHERE kind=5", 4620);
    failures += thread_native_budget();
    failures += thread_native_rpc_ceiling();
    failures += thread_node_rpc_ceiling();
    for (unsigned mode = 0; mode < 12; mode++)
        failures += thread_nonempty_invalid(mode);
    failures += thread_native_invalid("{}", NULL, NULL);
    failures += thread_native_invalid("{\"ok\":true}", NULL, NULL);
    failures += thread_native_wrong_root();
    failures += thread_native_bad_fields();
    failures += thread_registry();
    failures += thread_registry_refusal("offset", -1);
    failures += thread_registry_refusal("offset", 10001);
    failures += thread_registry_refusal("limit", 0);
    failures += thread_registry_refusal("limit", 33);
    failures += thread_registry_refusal("unknown_thread_key", 1);
    failures += thread_cli();
    failures += thread_describe("fleet.board.thread", 2816);
    failures += thread_describe("fleet.board", 3584);
    return failures;
}
