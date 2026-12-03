/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: show one candidate's landing state on the peer that owns its queue. */
#include "command/native_command.h"
#include "command/native_dev_fleet_landing_peer.h"
#include "util/parse_num.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void landing_refusal(struct zcl_command_reply *reply,
                           enum zcl_fleet_landing_peer_result result)
{
    const char *code = "LANDING_REPLY_INVALID";
    const char *reason = "The peer returned no valid observation for this sequence.";
    bool retry = false;
    if (result == ZCL_FLEET_LANDING_PEER_BAD_INPUT) {
        code = "LANDING_INPUT";
        reason = "Supply a peer alias and a positive sequence from dev land submit.";
    } else if (result == ZCL_FLEET_LANDING_PEER_REFUSED) {
        code = "LANDING_PEER_REFUSED";
        reason = "The peer refused the landing status read.";
    } else if (result == ZCL_FLEET_LANDING_PEER_TRANSPORT) {
        code = "LANDING_PEER_UNAVAILABLE";
        reason = "Could not read the peer queue. Check the peer alias and z23-dev binary.";
        retry = true;
    } else if (result == ZCL_FLEET_LANDING_PEER_NO_MEMORY) {
        code = "LANDING_OUTPUT";
        reason = "Could not construct the landing status response.";
    }
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           result == ZCL_FLEET_LANDING_PEER_BAD_INPUT ?
                             ZCL_COMMAND_EXIT_INVALID : ZCL_COMMAND_EXIT_FAILED,
                           code, "observe", retry, false, reason, "dev.land.status");
}

static bool landing_title(const struct json_value *data, char *out, size_t cap)
{
    const struct json_value *mine = json_get(data, "mine");
    const struct json_value *publication = json_get(mine, "train_publication");
    const struct json_value *flight = json_get(data, "in_flight");
    const char *where = json_get_str(json_get(mine, "where"));
    int64_t train = json_get_int(json_get(mine, "train_head_seq"));
    int n;
    if (publication) {
        n = snprintf(out, cap, "Published by #%" PRId64 "  |  member receipt pending",
                     json_get_int(json_get(publication, "via_seq")));
    } else if (train > 0) {
        n = snprintf(out, cap, "Train #%" PRId64 "  |  %s", train,
                     json_get_str(json_get(mine, "train_phase")));
    } else if (!strcmp(where, "in_flight") &&
               json_get_int(json_get(flight, "seq")) == json_get_int(json_get(mine, "seq"))) {
        n = snprintf(out, cap, "In progress  |  %s", json_get_str(json_get(flight, "phase")));
    } else {
        n = snprintf(out, cap, "%s", json_get_str(json_get(mine, "state")));
    }
    return n >= 0 && (size_t)n < cap;
}

static bool landing_screen(struct json_value *data, const char *peer, int64_t seq)
{
    const struct json_value *mine = json_get(data, "mine");
    const char *tip = json_get_str(json_get(mine, "tip_pushed"));
    if (!*tip) tip = json_get_str(json_get(json_get(mine, "train_publication"), "published_tip"));
    const char *detail = json_get_str(json_get(mine, "detail"));
    const char *hint = json_get_str(json_get(mine, "outcome_action"));
    if (!*hint) hint = json_get_str(json_get(mine, "hint"));
    char status[192], screen[3072];
    if (!landing_title(data, status, sizeof status)) return false;
    int n = snprintf(screen, sizeof screen,
                     "Landing #%" PRId64 " on %s\n%s%s%s%s%s%s%s",
                     seq, peer, status, *tip ? "\nPublished tip  " : "", tip,
                     *detail ? "\n" : "", detail, *hint ? "\n" : "", hint);
    return n >= 0 && (size_t)n < sizeof screen && json_push_kv_str(data, "screen", screen);
}

void zcl_native_handle_dev_fleet_landing(const struct zcl_command_request *request,
                                         struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    const struct json_value *v = json_get(in, "seq");
    int64_t seq = 0;
    if (v && v->type == JSON_INT) seq = json_get_int(v);
    else if (!v || v->type != JSON_STR || !zcl_parse_i64(json_get_str(v), &seq)) seq = 0;
    const char *peer = json_get_str(json_get(in, "peer"));
    const struct json_value *slot = json_get(in, "peer_binary");
    if (seq <= 0 || !*peer || (slot && slot->type != JSON_STR)) {
        landing_refusal(reply, ZCL_FLEET_LANDING_PEER_BAD_INPUT);
        return;
    }
    enum zcl_fleet_landing_peer_result result =
        zcl_fleet_landing_peer_read(peer, json_get_str(slot), seq, &reply->data);
    if (result != ZCL_FLEET_LANDING_PEER_OK) {
        landing_refusal(reply, result);
        if (result == ZCL_FLEET_LANDING_PEER_REFUSED) {
            const char *code = json_get_str(json_get(&reply->data, "code"));
            const char *message = json_get_str(json_get(&reply->data, "message"));
            (void)snprintf(reply->error.evidence, sizeof reply->error.evidence,
                           "Peer %.63s: %.175s%s", code, message,
                           strlen(message) > 175 ? "..." : "");
            (void)snprintf(reply->error.next_action, sizeof reply->error.next_action,
                           "Check the peer queue or supply --peer_binary with the absolute z23-dev path.");
        }
        return;
    }
    if (!json_push_kv_str(&reply->data, "peer", peer) ||
        (!json_get_bool(json_get(in, "json")) && !landing_screen(&reply->data, peer, seq))) {
        landing_refusal(reply, ZCL_FLEET_LANDING_PEER_NO_MEMORY);
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}
