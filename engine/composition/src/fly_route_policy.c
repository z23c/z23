/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Gate Flyover direct candidates using the current match and policy. */
#include "config/fly_route_policy.h"

static enum fly_route_direct_status fly_route_candidate_status(
    enum directlink_channel_state state)
{
    switch (state) {
    case DIRECTLINK_CHANNEL_PUNCHING:
    case DIRECTLINK_CHANNEL_CONFIRMING:
        return FLY_ROUTE_DIRECT_PENDING;
    case DIRECTLINK_CHANNEL_OPEN:
        return FLY_ROUTE_DIRECT_CONFIRMED;
    default:
        return FLY_ROUTE_DIRECT_UNAVAILABLE;
    }
}

static enum directlink_refusal fly_route_refusal(struct fly_route_match *match)
{
    static const uint8_t zero[32];
    match->peer.paired = match->peer.paired && match->match_active;
    enum directlink_refusal refusal = directlink_policy_decide(&match->policy, &match->peer);
    if (refusal == DIRECTLINK_ALLOW && memcmp(match->peer.identity, zero, sizeof zero) == 0)
        return DIRECTLINK_REFUSE_INVALID;
    return refusal;
}

struct fly_route_status_record fly_route_policy_update(
    const struct fly_route_owner *owner, uint64_t match_handle, bool request_direct)
{
    struct fly_route_status_record status = {
        .direct = request_direct ? FLY_ROUTE_DIRECT_POLICY : FLY_ROUTE_DIRECT_IDLE,
        .refusal = DIRECTLINK_REFUSE_INVALID,
    };
    if (!owner || !match_handle)
        return status;

    struct fly_route_match match = {0};
    if (owner->read)
        owner->read(owner->ctx, match_handle, &match);
    status.active = match.approved_available ? FLY_ROUTE_APPROVED : FLY_ROUTE_DISCONNECTED;
    status.refusal = fly_route_refusal(&match);
    if (!request_direct || status.refusal != DIRECTLINK_ALLOW) {
        if (owner->withdraw)
            owner->withdraw(owner->ctx, match_handle);
        return status;
    }
    if (!match.direct_supported || !owner->candidate || !owner->withdraw) {
        status.direct = FLY_ROUTE_DIRECT_UNSUPPORTED;
        if (owner->withdraw)
            owner->withdraw(owner->ctx, match_handle);
        return status;
    }
    status.direct = fly_route_candidate_status(owner->candidate(
        owner->ctx, match_handle, &match.policy, &match.peer));
    if (status.direct == FLY_ROUTE_DIRECT_CONFIRMED)
        status.active = FLY_ROUTE_DIRECT;
    return status;
}
