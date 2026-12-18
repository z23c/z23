/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * directlink policy decision. See gamelink/directlink_policy.h. */

#include "gamelink/directlink_policy.h"

#include <string.h>

const char *directlink_refusal_label(enum directlink_refusal refusal)
{
    switch (refusal) {
    case DIRECTLINK_ALLOW: return "allow";
    case DIRECTLINK_REFUSE_JOIN_IN_PROGRESS: return "join_in_progress";
    case DIRECTLINK_REFUSE_NOT_PAIRED: return "not_paired";
    case DIRECTLINK_REFUSE_SCOPE_OFF: return "scope_off";
    case DIRECTLINK_REFUSE_INVALID: return "invalid";
    case DIRECTLINK_REFUSE_ONION_ONLY: return "onion_only";
    case DIRECTLINK_REFUSE_NETWORK: return "network";
    }
    return "unknown";
}

void directlink_policy_default(struct directlink_policy *policy)
{
    if (policy)
        memset(policy, 0, sizeof *policy);
}

enum directlink_refusal directlink_may_offer_direct(
    enum directlink_scope scope, bool paired, bool join_in_progress,
    enum directlink_setting setting)
{
    if ((unsigned)scope >= DIRECTLINK_SCOPE_COUNT ||
        ((unsigned)setting != (unsigned)DIRECTLINK_SETTING_OFF &&
         (unsigned)setting != (unsigned)DIRECTLINK_SETTING_DIRECT_ALLOWED))
        return DIRECTLINK_REFUSE_INVALID;
    if (join_in_progress)
        return DIRECTLINK_REFUSE_JOIN_IN_PROGRESS;
    if (!paired)
        return DIRECTLINK_REFUSE_NOT_PAIRED;
    if (setting != DIRECTLINK_SETTING_DIRECT_ALLOWED)
        return DIRECTLINK_REFUSE_SCOPE_OFF;
    return DIRECTLINK_ALLOW;
}

enum directlink_refusal directlink_policy_decide(
    const struct directlink_policy *policy, const struct directlink_peer *peer)
{
    if (!policy || !peer || (unsigned)peer->scope >= DIRECTLINK_SCOPE_COUNT)
        return DIRECTLINK_REFUSE_INVALID;
    if (policy->onion_only)
        return DIRECTLINK_REFUSE_ONION_ONLY;
    if ((unsigned)policy->network > DIRECTLINK_NETWORK_WAN)
        return DIRECTLINK_REFUSE_INVALID;
    if (policy->network == DIRECTLINK_NETWORK_LAN &&
        peer->scope != DIRECTLINK_SCOPE_INTRA_FLEET)
        return DIRECTLINK_REFUSE_NETWORK;
    return directlink_may_offer_direct(
        peer->scope, peer->paired, peer->join_in_progress,
        policy->scope_setting[peer->scope]);
}

static unsigned permitted_paths(const struct directlink_policy *policy,
                                const struct directlink_peer *peer)
{
    if (policy->onion_only)
        return DIRECTLINK_PATH_TOR;
    unsigned paths = policy->allow_tor ? DIRECTLINK_PATH_TOR : 0u;
    if (policy->allow_relay)
        paths |= DIRECTLINK_PATH_RELAY;
    if (directlink_policy_decide(policy, peer) == DIRECTLINK_ALLOW) {
        if (policy->network != DIRECTLINK_NETWORK_WAN &&
            peer->scope == DIRECTLINK_SCOPE_INTRA_FLEET)
            paths |= DIRECTLINK_PATH_LAN;
        if (policy->network != DIRECTLINK_NETWORK_LAN)
            paths |= DIRECTLINK_PATH_WAN;
    }
    return paths;
}

static bool valid_policy(const struct directlink_policy *policy,
                         enum directlink_scope scope)
{
    return policy && (unsigned)policy->network <= DIRECTLINK_NETWORK_WAN &&
           (unsigned)policy->scope_setting[scope] <= DIRECTLINK_SETTING_DIRECT_ALLOWED;
}

struct directlink_decision directlink_negotiate(
    const struct directlink_policy *local, const struct directlink_policy *remote,
    const struct directlink_peer *peer, unsigned available)
{
    static const uint8_t zero[32];
    struct directlink_decision d = {0};
    if (!peer || !peer->paired || peer->join_in_progress ||
        memcmp(peer->identity, zero, sizeof zero) == 0 ||
        (unsigned)peer->scope >= DIRECTLINK_SCOPE_COUNT ||
        !valid_policy(local, peer->scope) || !valid_policy(remote, peer->scope))
        return d;

    d.common_paths = permitted_paths(local, peer) & permitted_paths(remote, peer);
    unsigned ready = d.common_paths & available;
    if (ready & (DIRECTLINK_PATH_LAN | DIRECTLINK_PATH_WAN)) {
        bool lan = (ready & DIRECTLINK_PATH_LAN) != 0;
        d.path = lan ? DIRECTLINK_PATH_LAN : DIRECTLINK_PATH_WAN;
        d.reason = DIRECTLINK_SELECT_DIRECT;
        d.exposure = DIRECTLINK_EXPOSURE_PEER;
        d.offer_policy.scope_setting[peer->scope] = DIRECTLINK_SETTING_DIRECT_ALLOWED;
        d.offer_policy.network = lan ? DIRECTLINK_NETWORK_LAN : DIRECTLINK_NETWORK_WAN;
    } else if (ready & DIRECTLINK_PATH_RELAY) {
        d.path = DIRECTLINK_PATH_RELAY;
        d.reason = DIRECTLINK_SELECT_RELAY;
        d.exposure = DIRECTLINK_EXPOSURE_RELAY;
    } else if (ready & DIRECTLINK_PATH_TOR) {
        d.path = DIRECTLINK_PATH_TOR;
        d.reason = DIRECTLINK_SELECT_TOR;
        d.exposure = DIRECTLINK_EXPOSURE_ONION;
        d.offer_policy.onion_only = true;
    } else {
        d.reason = d.common_paths ? DIRECTLINK_SELECT_UNAVAILABLE
                                  : DIRECTLINK_SELECT_NO_COMMON_PATH;
    }
    return d;
}
