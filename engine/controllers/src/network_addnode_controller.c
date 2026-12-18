/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: operator-directed P2P addnode RPC, including fail-closed onion
 * parsing, the observable handoff into the outbound dial scheduler, and the
 * configured-sync-peer record for the named target. */

#include "controllers/network_controller.h"
#include "controllers/strong_params.h"
#include "json/json.h"
#include "net/addrman.h"
#include "net/connman.h"
#include "net/netbase.h"
#include "net/onion_stream.h"
#include "net/protocol.h"
#include "services/configured_sync_peers.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <string.h>

/* Consult only synchronized capability observations whose writers hold the
 * same lock (addrman.cs via addrman_find_info, and cs_nodes for
 * addnode_statics). Reading cm->addnodes[] directly is avoided here because
 * sealed core/modules/net/src/noise_upgrade.c writes it without a shared lock. */
void network_addnode_preserve_known_services(struct connman *cm,
                                             struct net_address *addr)
{
    if (!cm || !addr)
        return;

    struct addr_info info;
    if (addrman_find_info(&cm->manager.addrman, &addr->svc, &info))
        addr->nServices |= (info.addr.nServices & NODE_NOISE_HYBRID);

    bool static_known = false;
    zcl_mutex_lock(&cm->manager.cs_nodes);
    for (int i = 0; i < MAX_ADDNODES; i++) {
        if (cm->addnode_statics[i].known &&
            net_service_eq(&cm->addnode_statics[i].svc, &addr->svc)) {
            static_known = true;
            break;
        }
    }
    zcl_mutex_unlock(&cm->manager.cs_nodes);
    if (static_known)
        addr->nServices |= NODE_NOISE_HYBRID;
}

static bool network_addnode_cmd(const char *cmd)
{
    if (strcmp(cmd, "remove") == 0) return true;
    if (strcmp(cmd, "onetry") == 0) return true;
    if (strcmp(cmd, "add") == 0) return true;
    return false;
}

/* Operator-directed onion peer: parse locally, never resolve via DNS and
 * never fall back to clearnet. Clearnet targets stay numeric. */
static bool network_addnode_resolve(struct connman *cm, const char *node_str,
                                    struct net_service *svc,
                                    struct json_value *result)
{
    if (net_name_is_onion(node_str)) {
        if (!lookup_onion(node_str, svc, cm->manager.default_port)) {
            json_set_str(result,
                "addnode: invalid .onion address (onion peers are parsed "
                "locally and never resolved via DNS)");
            return false;
        }
        return true;
    }
    if (!lookup_numeric(node_str, svc, cm->manager.default_port)) {
        json_set_str(result,
            "addnode requires a numeric IP address (DNS names are not resolved)");
        return false;
    }
    return true;
}

static bool network_addnode_remove(struct connman *cm, struct net_address *addr,
                                   struct json_value *result)
{
    (void)configured_sync_peer_forget(&addr->svc);
    if (!connman_remove_addnode(cm, addr)) {
        json_set_str(result, "addnode entry not found");
        return false;
    }
    json_set_null(result);
    return true;
}

static bool network_addnode_dial(struct connman *cm, const char *node_str,
                                 const char *cmd, struct net_address *addr,
                                 struct json_value *result)
{
    char host[NET_ADDR_STR_MAX + 1];
    net_addr_to_string(&addr->svc.addr, host, sizeof(host));
    connman_add_seed_node(cm, host, addr->svc.port);
    /* The authenticated RPC names this target as explicitly as
     * -addnode does, so an inbound session that proves this target's
     * Noise identity may serve headers (services/configured_sync_peers.h). */
    configured_sync_peers_attach_network(&cm->manager);
    if (configured_sync_peer_note(&addr->svc))
        LOG_INFO("net", "configured sync peer recorded target=%s cmd=%s",
                 node_str, cmd);

    if (net_name_is_onion(node_str)) {
        printf("Connecting to onion addnode %s\n", node_str);
        onion_stream_note_last_dial(node_str, "queued");
        LOG_INFO("net", "onion addnode RPC queued target=%s cmd=%s",
                 node_str, cmd);
    }

    /* Preserve learned NODE_NOISE_HYBRID capability from synchronized
     * observations before direct dial. */
    network_addnode_preserve_known_services(cm, addr);

    /* Direct connect — don't rely on addrman random selection. */
    connman_open_connection(cm, addr);
    json_set_null(result);
    return true;
}

bool network_addnode_rpc(const struct json_value *params, bool help,
                         struct json_value *result)
{
    RPC_HELP(help, result,
        "addnode \"node\" \"add|remove|onetry\"\n"
        "Attempts to add or remove a node from the addnode list.");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 2, 2);
    const char *node_str = rpc_require_str(&p, 0, "node");
    const char *cmd = rpc_require_str(&p, 1, "command");
    if (rpc_params_invalid(&p)) { rpc_params_error(&p, result); return false; }

    struct connman *cm = rpc_net_get_connman();
    if (!cm) {
        json_set_str(result, "P2P not initialized");
        return false;
    }

    if (!network_addnode_cmd(cmd)) {
        json_set_str(result, "addnode command must be add, remove, or onetry");
        return false;
    }

    struct net_service svc;
    struct net_address addr;
    if (!network_addnode_resolve(cm, node_str, &svc, result))
        return false; /* raw-return-ok:resolve already wrote the RPC error */
    net_address_init(&addr);
    addr.svc = svc;

    if (strcmp(cmd, "remove") == 0)
        return network_addnode_remove(cm, &addr, result);
    if (strcmp(cmd, "onetry") == 0 || strcmp(cmd, "add") == 0)
        return network_addnode_dial(cm, node_str, cmd, &addr, result);

    json_set_str(result, "addnode command must be add, remove, or onetry");
    return false;
}
