/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: fixed SSH landing observation transport and refusal fixtures. */
#include "command/cli_render.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "command/native_dev_fleet_landing_peer.h"
#include "json/json.h"
#include "util/spawn.h"
#include <stdio.h>
#include <string.h>

static const char *flpt_wire;
static int flpt_exit;
static bool flpt_timeout, flpt_overflow, flpt_argv_ok;
static unsigned flpt_calls;
static int flpt_transport(const char *const argv[], void *out, size_t cap, int timeout,
                          struct zcl_spawn_binary_observation *obs)
{
    static const char *const expected[] = {"ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "--",
        "r1", "z23-dev", "dev", "land", "status", "--seq=5276", "--poll=true", "--json", NULL};
    ++flpt_calls; flpt_argv_ok = timeout == 15000;
    for (size_t i = 0; expected[i]; ++i)
        if (!argv[i] || strcmp(argv[i], expected[i])) flpt_argv_ok = false;
    if (argv[14]) flpt_argv_ok = false;
    size_t n = strlen(flpt_wire);
    if (n > cap) return -1;
    memcpy(out, flpt_wire, n);
    obs->output_len = n; obs->eof = true; obs->exit_observed = true;
    obs->exit_code = flpt_exit; obs->timed_out = flpt_timeout; obs->overflow = flpt_overflow;
    return flpt_exit ? -1 : 0;
}

#define FLPT_PREFIX "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.land.status\",\"ok\":true,\"status\":\"passed\",\"data_schema\":\"zcl.land.v1\",\"data\":"
static int flpt_call(const char *wire, enum zcl_fleet_landing_peer_result expected)
{
    struct json_value out = {0};
    flpt_wire = wire; flpt_exit = 0; flpt_timeout = flpt_overflow = false;
    enum zcl_fleet_landing_peer_result got = zcl_fleet_landing_peer_read("r1", "", 5276, &out);
    int fail = got != expected || !flpt_argv_ok;
    json_free(&out); return fail;
}

static int flpt_valid(void)
{
    static const char queue[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"queued\",\"state\":\"queued\",\"train_head_seq\":5270,\"train_phase\":\"prove\",\"hint\":\"waiting\"},\"in_flight\":{\"seq\":5270,\"phase\":\"prove\",\"elapsed_s\":9},\"queued_count\":4}}";
    static const char unknown[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"unknown\",\"state\":\"unknown\",\"next_action\":\"check_submission\"}}}";
    static const char failed[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"outcome\",\"state\":\"failed\",\"detail\":\"lint failed\"}}}";
    static const char landed[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"outcome\",\"state\":\"landed\",\"tip_pushed\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}}";
    static const char publication[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"queued\",\"state\":\"queued\",\"train_publication\":{\"state\":\"recorded_published\",\"via_seq\":5270,\"published_tip\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"member_receipt\":\"pending\"}}}}";
    int failures = flpt_call(queue, ZCL_FLEET_LANDING_PEER_OK);
    failures += flpt_call(unknown, ZCL_FLEET_LANDING_PEER_OK);
    failures += flpt_call(failed, ZCL_FLEET_LANDING_PEER_OK);
    failures += flpt_call(landed, ZCL_FLEET_LANDING_PEER_OK);
    failures += flpt_call(publication, ZCL_FLEET_LANDING_PEER_OK);
    return failures;
}

static int flpt_preserved(void)
{
    static const char wire[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"in_flight\",\"state\":\"proving\",\"hint\":\"waiting\",\"proof_status_request\":{\"command\":\"dev.proof.status\",\"input\":{\"root\":\"/home/rhett/z23\",\"local_commit\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"remote_base\":\"cccccccccccccccccccccccccccccccccccccccc\"}}},\"in_flight\":{\"seq\":5276,\"phase\":\"prove\",\"elapsed_s\":9}}}";
    struct json_value out = {0}; flpt_wire = wire; flpt_exit = 0; flpt_timeout = flpt_overflow = false;
    bool ok = zcl_fleet_landing_peer_read("r1", "", 5276, &out) == ZCL_FLEET_LANDING_PEER_OK;
    const struct json_value *mine = json_get(&out, "mine");
    const struct json_value *proof = json_get(mine, "proof_status_request");
    const struct json_value *input = json_get(proof, "input");
    const struct json_value *flight = json_get(&out, "in_flight");
    ok = ok && json_get_int(json_get(mine, "seq")) == 5276 &&
         !strcmp(json_get_str(json_get(mine, "hint")), "waiting") &&
         !strcmp(json_get_str(json_get(proof, "command")), "dev.proof.status") &&
         !strcmp(json_get_str(json_get(input, "root")), "/home/rhett/z23") &&
         !strcmp(json_get_str(json_get(input, "local_commit")), "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") &&
         !strcmp(json_get_str(json_get(input, "remote_base")), "cccccccccccccccccccccccccccccccccccccccc") &&
         json_get_int(json_get(flight, "seq")) == 5276 && json_get_int(json_get(flight, "elapsed_s")) == 9;
    json_free(&out); return !ok;
}

static int flpt_outcome_action(void)
{
    static const char wire[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"outcome\",\"state\":\"failed\",\"hint\":\"inspect\",\"outcome_action\":\"review failure\"}}}";
    struct json_value out = {0}; flpt_wire = wire; flpt_exit = 0; flpt_timeout = flpt_overflow = false;
    bool ok = zcl_fleet_landing_peer_read("r1", "", 5276, &out) == ZCL_FLEET_LANDING_PEER_OK;
    const struct json_value *mine = json_get(&out, "mine");
    ok = ok && !strcmp(json_get_str(json_get(mine, "outcome_action")), "review failure") &&
         !strcmp(json_get_str(json_get(mine, "hint")), "inspect");
    json_free(&out); return !ok;
}

static bool flpt_screen(const char *observation, const char *expected)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const char *path = "dev.fleet.landing";
    const struct zcl_command_spec *spec = zcl_command_registry_find(catalog, path, NULL);
    if (!spec || (!spec->handler && spec->availability != ZCL_COMMAND_COMPAT)) return false;
    flpt_wire = observation; flpt_exit = 0; flpt_timeout = flpt_overflow = false;
    struct json_value input = {0};
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "peer", "r1") &&
              json_push_kv_int(&input, "seq", 5276);
    struct zcl_command_request request = {.spec = spec, .input = &input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, spec->output_schema);
    if (ok && spec->handler) spec->handler(&request, &reply);
    else if (ok) zcl_native_handle_dev_fleet_landing(&request, &reply);
    char wire[8192], text[512];
    size_t n = zcl_command_registry_test_reply_wire(catalog, spec, &reply, wire, sizeof(wire));
    struct zcl_cli_render_env env = {.human = true, .width = 80};
    ok = ok && flpt_argv_ok && reply.status == ZCL_COMMAND_STATUS_PASSED &&
         zcl_cli_render_doc(wire, n, path, &env, text, sizeof(text)) == strlen(expected) &&
         strcmp(text, expected) == 0;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static int flpt_published_screens(void)
{
    static const char member[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"queued\","
        "\"state\":\"queued\",\"train_publication\":{\"state\":\"recorded_published\",\"via_seq\":5270,"
        "\"published_tip\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"member_receipt\":\"pending\"}}}}";
    static const char terminal[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"outcome\","
        "\"state\":\"landed\",\"tip_pushed\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}}}";
    int failures = !flpt_screen(member, "Landing #5276 on r1\nPublished by #5270  |  member receipt pending\n"
                                       "Published tip  aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
    failures += !flpt_screen(terminal, "Landing #5276 on r1\nlanded\n"
                                       "Published tip  bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n");
    return failures;
}

static int flpt_bad(void)
{
    static const char wrong_seq[] = FLPT_PREFIX "{\"mine\":{\"seq\":5275,\"where\":\"unknown\",\"state\":\"unknown\"}}}";
    static const char dup[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"seq\":5275,\"where\":\"unknown\",\"state\":\"unknown\"}}}";
    static const char unsafe[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"queued\",\"state\":\"queued\",\"hint\":\"bad\\ntext\"}}}";
    static const char bad_proof[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"queued\",\"state\":\"queued\",\"proof_status_request\":{\"command\":\"shell\",\"input\":{\"root\":\"/tmp\",\"local_commit\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"remote_base\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}}}}}";
    static const char wrong_flight[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"in_flight\",\"state\":\"proving\",\"proof_status_request\":{\"command\":\"dev.proof.status\",\"input\":{\"root\":\"/tmp\",\"local_commit\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"remote_base\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}}},\"in_flight\":{\"seq\":5270,\"phase\":\"prove\"}}}";
    static const char contradictory[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"queued\",\"state\":\"landed\"}}}";
    static const char wrong_publication[] = FLPT_PREFIX "{\"mine\":{\"seq\":5276,\"where\":\"outcome\",\"state\":\"landed\",\"train_publication\":{\"state\":\"recorded_published\",\"via_seq\":5270,\"published_tip\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"member_receipt\":\"pending\"}}}}";
    int failures = flpt_call(wrong_seq, ZCL_FLEET_LANDING_PEER_BAD_REPLY);
    failures += flpt_call(dup, ZCL_FLEET_LANDING_PEER_BAD_REPLY);
    failures += flpt_call(unsafe, ZCL_FLEET_LANDING_PEER_BAD_REPLY);
    failures += flpt_call(bad_proof, ZCL_FLEET_LANDING_PEER_BAD_REPLY);
    failures += flpt_call(wrong_flight, ZCL_FLEET_LANDING_PEER_BAD_REPLY);
    failures += flpt_call(contradictory, ZCL_FLEET_LANDING_PEER_BAD_REPLY);
    failures += flpt_call(wrong_publication, ZCL_FLEET_LANDING_PEER_BAD_REPLY);
    failures += flpt_call("noise {}", ZCL_FLEET_LANDING_PEER_BAD_REPLY);
    return failures;
}

static int flpt_refusal(void)
{
    static const char refusal[] = "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.land.status\",\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":\"QUEUE_READ_FAILED\",\"message\":\"unavailable\",\"mutated\":false}}";
    struct json_value out = {0}; flpt_wire = refusal; flpt_exit = 1; flpt_timeout = flpt_overflow = false;
    int fail = zcl_fleet_landing_peer_read("r1", "", 5276, &out) != ZCL_FLEET_LANDING_PEER_REFUSED;
    if (strcmp(json_get_str(json_get(&out, "code")), "QUEUE_READ_FAILED") ||
        strcmp(json_get_str(json_get(&out, "message")), "unavailable")) ++fail;
    json_free(&out); flpt_exit = 255;
    if (zcl_fleet_landing_peer_read("r1", "", 5276, &out) != ZCL_FLEET_LANDING_PEER_TRANSPORT) ++fail;
    flpt_exit = 0; flpt_timeout = true;
    if (zcl_fleet_landing_peer_read("r1", "", 5276, &out) != ZCL_FLEET_LANDING_PEER_TRANSPORT) ++fail;
    flpt_timeout = false; flpt_overflow = true;
    if (zcl_fleet_landing_peer_read("r1", "", 5276, &out) != ZCL_FLEET_LANDING_PEER_TRANSPORT) ++fail;
    json_free(&out); return fail;
}

static int flpt_handler_refusal(void)
{
    static const char refusal[] = "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.land.status\",\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":\"UNKNOWN_COMMAND\",\"message\":\"no such command\",\"mutated\":false}}";
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "dev.fleet.landing", NULL);
    if (!spec || (!spec->handler && spec->availability != ZCL_COMMAND_COMPAT)) return 1;
    struct json_value input = {0}; json_set_object(&input);
    bool ok = json_push_kv_str(&input, "peer", "r1") && json_push_kv_int(&input, "seq", 5276);
    struct zcl_command_request request = {.spec = spec, .input = &input};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, spec->output_schema);
    flpt_wire = refusal; flpt_exit = 1; flpt_timeout = flpt_overflow = false;
    unsigned before = flpt_calls;
    if (ok && spec->handler) spec->handler(&request, &reply);
    else if (ok) zcl_native_handle_dev_fleet_landing(&request, &reply);
    ok = ok && reply.status == ZCL_COMMAND_STATUS_FAILED && flpt_calls == before + 1 &&
         !strcmp(reply.error.code, "LANDING_PEER_REFUSED") &&
         !strcmp(reply.error.evidence, "Peer UNKNOWN_COMMAND: no such command") &&
         strstr(reply.error.next_action, "--peer_binary") && strstr(reply.error.next_action, "queue");
    zcl_command_reply_free(&reply); json_free(&input); return !ok;
}

int test_dev_fleet_landing_peer(void)
{
    zcl_fleet_landing_peer_set_test_transport(flpt_transport);
    int failures = flpt_valid();
    failures += flpt_preserved();
    failures += flpt_published_screens();
    failures += flpt_outcome_action();
    failures += flpt_bad();
    failures += flpt_refusal();
    failures += flpt_handler_refusal();
    struct json_value out = {0}; unsigned before = flpt_calls;
    if (zcl_fleet_landing_peer_read("-bad", "", 5276, &out) != ZCL_FLEET_LANDING_PEER_BAD_INPUT || flpt_calls != before) ++failures;
    if (zcl_fleet_landing_peer_read("r1", "/tmp/../z23-dev", 5276, &out) != ZCL_FLEET_LANDING_PEER_BAD_INPUT || flpt_calls != before) ++failures;
    if (zcl_fleet_landing_peer_read("r1", "", 0, &out) != ZCL_FLEET_LANDING_PEER_BAD_INPUT || flpt_calls != before) ++failures;
    json_free(&out); zcl_fleet_landing_peer_set_test_transport(NULL);
    printf("fleet landing peer: %s\n", failures ? "FAIL" : "PASS"); return failures;
}
