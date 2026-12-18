/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_TEST_FLEET_BOARD_FILTER_GUARD_CASES_H
#define ZCL_TEST_FLEET_BOARD_FILTER_GUARD_CASES_H

static char flp_guard_params[2048];

static char *flp_guard_rpc(const char *method, const char *params)
{
    (void)snprintf(flp_guard_params, sizeof(flp_guard_params), "%s", params ? params : "");
    return fb_skew_rpc(method, params);
}

static bool flp_guard_input(struct json_value *in, const char *agent,
                            const char *ref, bool compact)
{
    json_set_object(in);
    return (!agent || json_push_kv_str(in, "agent", agent)) &&
           (!ref || json_push_kv_str(in, "ref", ref)) &&
           json_push_kv_bool(in, "compact", compact);
}

static bool flp_guard_body(struct json_value *body, const char *agent,
                           const char *ref, bool mixed)
{
    struct json_value posts = {0}, post = {0}, second = {0};
    json_set_object(body); json_set_array(&posts); json_set_object(&post);
    bool ok = json_push_kv_bool(body, "ok", true) && json_push_kv_bool(body, "has_more", false) &&
        json_push_kv_str(&post, "id", "1111111111111111111111111111111111111111111111111111111111111111") &&
        json_push_kv_int(&post, "created_at", 1) && json_push_kv_str(&post, "text", "fixture") &&
        (!agent || json_push_kv_str(&post, "agent", agent)) &&
        (!ref || json_push_kv_str(&post, "ref", ref)) && json_push_back(&posts, &post);
    if (ok && mixed) {
        json_set_object(&second);
        ok = json_push_kv_str(&second, "agent", "other") && json_push_back(&posts, &second);
    }
    ok = ok && json_push_kv(body, "posts", &posts);
    json_free(&second); json_free(&post); json_free(&posts);
    return ok;
}

static bool flp_guard_forwarded(const char *agent, const char *ref)
{
    struct json_value params = {0};
    bool ok = json_read(&params, flp_guard_params, strlen(flp_guard_params));
    const struct json_value *arg = json_at(&params, 0);
    const char *sent_agent = json_get_str(json_get(arg, "agent"));
    const char *sent_ref = json_get_str(json_get(arg, "ref"));
    ok = ok && (!agent || (sent_agent && !strcmp(agent, sent_agent))) &&
         (!ref || (sent_ref && !strcmp(ref, sent_ref)));
    json_free(&params);
    return ok;
}

static bool flp_guard_reply(const struct zcl_command_reply *reply, bool expected)
{
    if (expected)
        return reply->status == ZCL_COMMAND_STATUS_PASSED &&
               json_size(json_get(&reply->data, "posts")) == 1;
    return reply->status != ZCL_COMMAND_STATUS_PASSED &&
           !strcmp(reply->error.code, "BOARD_FILTER_UNSUPPORTED") &&
           !json_get(&reply->data, "posts") && !json_get(&reply->data, "next_before") &&
           !json_get(&reply->data, "next_after") && reply->next_count == 0;
}

static bool flp_filter_guard_case(const char *agent, const char *ref,
                                  const char *row_agent, const char *row_ref,
                                  bool compact, bool expected, bool mixed)
{
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(zcl_command_catalog(), "fleet.board.list", NULL);
    struct json_value input = {0}, body = {0};
    bool ok = spec && flp_guard_input(&input, agent, ref, compact) &&
              flp_guard_body(&body, row_agent, row_ref, mixed);
    char wire[4096];
    ok = ok && json_write(&body, wire, sizeof(wire)) < sizeof(wire);
    struct zcl_command_request req = {.spec = spec, .input = &input, .budget_bytes = 4096};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.fleet_board_list.v1");
    if (ok) {
        fb_skew_body = wire; flp_guard_params[0] = 0;
        node_rpc_client_set_test_hook(flp_guard_rpc);
        zcl_native_handle_fleet_board_list(&req, &reply);
        node_rpc_client_set_test_hook(NULL); fb_skew_body = NULL;
        ok = flp_guard_forwarded(agent, ref) && flp_guard_reply(&reply, expected);
    }
    zcl_command_reply_free(&reply);
    json_free(&body); json_free(&input);
    return ok;
}

static int test_fleet_board_filter_guard(void)
{
    static const char a[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static const char upper[] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    static const char b[] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    int failures = 0;
    TEST("fleet board list: reject returned rows that contradict requested filters") {
        ASSERT(flp_filter_guard_case("alpha", a, "other", a, false, false, false));
        ASSERT(flp_filter_guard_case("alpha", a, "alpha", b, true, false, false));
        ASSERT(flp_filter_guard_case("alpha", NULL, NULL, a, false, false, false));
        ASSERT(flp_filter_guard_case(NULL, a, "alpha", NULL, true, false, false));
        ASSERT(flp_filter_guard_case("alpha", upper, "alpha", a, true, true, false));
        ASSERT(flp_filter_guard_case(NULL, NULL, "other", b, false, true, false));
        ASSERT(flp_filter_guard_case("alpha", NULL, "alpha", a, true, false, true));
        PASS();
    } _test_next:;
    return failures;
}
#endif
