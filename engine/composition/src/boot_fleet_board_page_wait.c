/* purpose: bounded fleet page waits use the shared RPC wait slots with a
 * dedicated reserved slot so inbox waits never starve dev.agent.receive. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "boot_fleet_board_rpc_internal.h"
#include "config/boot_fleet_board.h"
#include "json/json.h"
#include "models/fleet_board_inbox.h"
#include "platform/time_compat.h"

#include <string.h>
#include <stdio.h>

static void fb_page_wait_busy(struct json_value *result, bool same)
{
    char msg[320];
    if (same) {
        (void)snprintf(msg, sizeof(msg),
            "this agent already has a wait open in the node (1 per agent); "
            "this is the plain fleet page, read at once. Wait again in retry_after_ms");
    } else {
        (void)snprintf(msg, sizeof(msg),
            "the node already holds its %d open waits; this is the plain "
            "fleet page, read at once. Wait again in retry_after_ms",
            FLEET_BOARD_WAIT_SLOTS);
    }
    (void)json_push_kv_bool(result, "wait_busy", true);
    (void)json_push_kv_str(result, "wait_note", msg);
    (void)json_push_kv_int(result, "retry_after_ms", FLEET_BOARD_WAIT_RETRY_MS);
    (void)json_push_kv_int(result, "wait_slots", FLEET_BOARD_WAIT_SLOTS);
}

static bool fb_page_wait_parse(const struct json_value *in,
                               struct json_value *result, int64_t *wait,
                               const char **waiter)
{
    const struct json_value *v = json_get(in, "wait_ms");
    *wait = 0;
    *waiter = NULL;
    if (v && v->type != JSON_NULL) {
        if (v->type != JSON_INT || json_get_int(v) < 0 ||
            json_get_int(v) > FLEET_BOARD_WAIT_SLICE_MS) {
            char message[160];
            (void)snprintf(message, sizeof(message),
                "one node-side wait is 0..%d ms; the CLI's fleet board wait chains them up to 60 s",
                FLEET_BOARD_WAIT_SLICE_MS);
            fb_error(result, "BAD_TIMEOUT", message);
            return false;
        }
        *wait = json_get_int(v);
    }
    if (!*wait)
        return true;
    const struct json_value *wv = json_get(in, "waiter");
    *waiter = wv && wv->type == JSON_STR ? json_get_str(wv) : NULL;
    if (!*waiter || !(*waiter)[0] || strnlen(*waiter, FLEET_BOARD_AGENT_MAX + 1) >
                                   FLEET_BOARD_AGENT_MAX) {
        char message[96];
        (void)snprintf(message, sizeof(message),
            "waiter must be a string of 1..%d bytes", FLEET_BOARD_AGENT_MAX);
        fb_error(result, "BAD_WAITER", message);
        return false;
    }
    return true;
}

static void fb_page_wait_loop(struct node_db *ndb, const struct json_value *in,
                              struct json_value *result, int64_t now,
                              uint64_t seen, int64_t deadline,
                              bool (*arrival)(uint64_t, int64_t))
{
    for (;;) {
        bool arrived = arrival(seen, deadline);
        /* Capture before reading, so a matching arrival during the read is
         * still visible to the next wait rather than lost between them. */
        seen = db_fleet_board_arrival_generation();
        json_free(result);
        json_init(result);
        fb_read_fleet_page(ndb, in, result, now);
        if (!json_get_bool(json_get(result, "ok")) ||
            json_get_int(json_get(result, "returned")) > 0)
            return;
        if (!arrived || platform_time_monotonic_ms() >= deadline) {
            (void)json_push_kv_bool(result, "timed_out", true);
            return;
        }
    }
}

static void fb_page_wait_run(struct node_db *ndb, const struct json_value *in,
                             struct json_value *result, int64_t now,
                             bool (*arrival)(uint64_t, int64_t))
{
    int64_t wait;
    const char *waiter;
    if (!fb_page_wait_parse(in, result, &wait, &waiter))
        return;
    if (!wait) {
        fb_read_fleet_page(ndb, in, result, now);
        return;
    }
    int64_t start = platform_time_monotonic_ms();
    uint64_t seen = db_fleet_board_arrival_generation();
    fb_read_fleet_page(ndb, in, result, now);
    if (!json_get_bool(json_get(result, "ok")))
        return;
    if (json_get_int(json_get(result, "returned")) > 0) {
        (void)json_push_kv_int(result, "waited_ms", platform_time_monotonic_ms() - start);
        return;
    }
    bool same = false;
    int slot = fb_wait_acquire_page(waiter, &same);
    if (slot < 0) {
        fb_page_wait_busy(result, same);
        return;
    }
    fb_page_wait_loop(ndb, in, result, now, seen, start + wait, arrival);
    fb_wait_release(slot);
    if (!json_get_bool(json_get(result, "ok")))
        return;
    (void)json_push_kv_int(result, "waited_ms", platform_time_monotonic_ms() - start);
}

void fb_op_fleet_page(struct node_db *ndb, const struct json_value *in,
                      struct json_value *result, int64_t now)
{
    fb_page_wait_run(ndb, in, result, now, fb_wait_arrival);
}

#ifdef ZCL_TESTING
void fb_test_page_wait_at(struct node_db *ndb, const struct json_value *in,
                          struct json_value *result, int64_t now,
                          bool (*arrival)(uint64_t, int64_t))
{
    fb_page_wait_run(ndb, in, result, now, arrival);
}
#endif
