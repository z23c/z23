/* purpose: Render a complete partial mining failure for RPC clients. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_MINING_CONTROLLER_FAILURE_H
#define ZCL_MINING_CONTROLLER_FAILURE_H
#include "util/blocker.h"
#include <errno.h>
enum { MINING_SUBMIT_ERROR_CODE = -1 };

static bool mining_debug_token(const char *debug, const char *token)
{
    const char *match = strstr(debug, token);
    return match && (match == debug || match[-1] == ' ') &&
           (!match[strlen(token)] || match[strlen(token)] == ' ');
}

static bool mining_debug_ua_height(const char *debug, unsigned long long *out)
{
    const char *cursor = strstr(debug, "ua_cursor=");
    if (!cursor || (cursor != debug && cursor[-1] != ' ')) return false;
    if (strstr(cursor + 10, "ua_cursor=")) return false;
    char *end;
    if (cursor[10] < '0' || cursor[10] > '9') return false;
    int saved_errno = errno;
    errno = 0;
    unsigned long long height = strtoull(cursor + 10, &end, 10);
    bool overflow = errno == ERANGE;
    errno = saved_errno;
    if (overflow || end == cursor + 10 || (*end && *end != ' ')) return false;
    *out = height;
    return true;
}

static bool mining_ironwood_blocker(const struct validation_state *state,
                                    struct blocker_snapshot *out)
{
    if (!state || strcmp(state->reject_reason, "block-not-finalized-by-reducer") ||
        !mining_debug_token(state->debug_message, "tf_blocked=at_utxo_frontier")) return false;
    const char *frontier = strstr(state->debug_message, "tf_blocked=");
    if (!frontier || strstr(frontier + 11, "tf_blocked=")) return false;
    unsigned long long height;
    if (!mining_debug_ua_height(state->debug_message, &height)) return false;
    char expected[80];
    int n = snprintf(expected, sizeof expected, "Ironwood at height %llu awaits ", height);
    if (n < 0 || (size_t)n >= sizeof expected) return false;
    return blocker_find_by_id("utxo_apply.ironwood", out) &&
           !strncmp(out->reason, expected, (size_t)n);
}

static char *mining_failure_message(const struct json_value *hashes, int height,
                                    const struct validation_state *state)
{
    char reason[MAX_REJECT_REASON + 64], prefix[MAX_REJECT_REASON + BLOCKER_REASON_MAX + 240];
    format_state_message(state, reason, sizeof(reason));
    struct blocker_snapshot blocker;
    bool have_blocker = mining_ironwood_blocker(state, &blocker);
    int written = snprintf(prefix, sizeof(prefix), "Mining failed at height %d (code %d): %s%s%s%s%s; accepted hashes: ",
                           height, MINING_SUBMIT_ERROR_CODE, reason[0] ? reason : "reducer rejected block",
                           have_blocker ? "; blocker " : "", have_blocker ? blocker.id : "",
                           have_blocker ? ": " : "", have_blocker ? blocker.reason : "");
    if (written < 0 || (size_t)written >= sizeof(prefix)) return NULL;
    size_t len = json_write(hashes, NULL, 0);
    if (len > SIZE_MAX - (size_t)written - 1) return NULL;
    char *message = zcl_malloc((size_t)written + len + 1, "mining failure message");
    if (!message) return NULL;
    memcpy(message, prefix, (size_t)written);
    if (json_write(hashes, message + written, len + 1) != len) {
        free(message);
        return NULL;
    }
    return message;
}
#endif
