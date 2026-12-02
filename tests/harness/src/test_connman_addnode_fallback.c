/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "platform/socket_compat.h"
#include "platform/time_compat.h"
#include "test/test_core.h"
#include "coins/undo.h"
#include "controllers/network_controller.h"
#include "json/json.h"
#include "net/addrman.h"
#include "net/connman.h"
#include "net/noise_transport.h"
#include "net/tor_integration.h"
#include "net/onion_v3_address.h"
#include "services/configured_sync_peers.h"
#include "storage/census_read.h"
#include "util/blocker.h"
#include <unistd.h>

#include "test/test_connman_addnode_fallback_priv.h"

void test_set_ipv4(struct net_address *addr,
                          uint8_t a, uint8_t b, uint8_t c, uint8_t d,
                          uint16_t port)
{
    net_address_init(addr);
    addr->svc.addr.ip[10] = 0xff;
    addr->svc.addr.ip[11] = 0xff;
    addr->svc.addr.ip[12] = a;
    addr->svc.addr.ip[13] = b;
    addr->svc.addr.ip[14] = c;
    addr->svc.addr.ip[15] = d;
    addr->svc.port = port;
}

struct p2p_node *add_test_peer(struct connman *cm,
                                      uint8_t a, uint8_t b,
                                      uint8_t c, uint8_t d,
                                      enum peer_state state,
                                      bool inbound,
                                      bool disconnect)
{
    if (!cm)
        return NULL;
    if (!cm->manager.nodes) {
        cm->manager.nodes = zcl_calloc(8, sizeof(*cm->manager.nodes),
                                       "connman_test_nodes");
        cm->manager.nodes_cap = 8;
    }
    struct net_address addr;
    test_set_ipv4(&addr, a, b, c, d, 8033);
    struct p2p_node *node = p2p_node_create(
        &cm->manager, ZCL_INVALID_SOCKET, &addr, "connman-test", inbound);
    if (!node)
        return NULL;
    node->state = state;
    node->disconnect = disconnect;
    node->starting_height = 3117074;
    node->services = NODE_NETWORK;
    cm->manager.nodes[cm->manager.num_nodes++] = node;
    return node;
}

/* Force an addrman entry (matched by its IPv4 first octet ip[12], which is
 * unique per address in the dialer-backoff test below) into a chosen
 * consecutive-failure state: `attempts` drives connman_addrman_retry_cooldown,
 * `last_try` places the entry inside or outside its cooldown window. Returns
 * true iff an entry with that octet was found. Direct field pokes are the
 * standard fixture idiom in this file (see "addrman repeated failures cool
 * down"): they set the exact ledger state a real run reaches after N failed
 * dials without needing to actually drive N dials. Those N charges fell in
 * earlier connection epochs (addrman_attempt), so the streak carries no
 * current-epoch mark, exactly as a record loaded from peers.dat. */
bool test_addrman_set_fail(struct connman *cm, uint8_t first_octet,
                                  int attempts, int64_t last_try)
{
    for (int i = 0; i < cm->manager.addrman.id_count; i++) {
        struct addr_info *info = &cm->manager.addrman.entries[i];
        if (!info->used || !net_addr_is_ipv4(&info->addr.svc.addr))
            continue;
        if (info->addr.svc.addr.ip[12] == first_octet) {
            info->attempts = attempts;
            info->last_try = last_try;
            info->last_success = 0;   /* never handshook = dead-on-arrival */
            info->charged_epoch = 0;
            return true;
        }
    }
    return false;
}
static bool open_loopback_listener(platform_socket_t *fd_out,
                                   uint16_t *port_out)
{
    *fd_out = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (*fd_out == PLATFORM_SOCKET_INVALID)
        return false;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    size_t slen = sizeof(sa);
    if (platform_socket_bind(*fd_out, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        platform_socket_listen(*fd_out, 4) != 0 ||
        platform_socket_local_address(*fd_out, (struct sockaddr *)&sa,
                                      &slen) != 0) {
        (void)platform_socket_close(*fd_out);
        *fd_out = PLATFORM_SOCKET_INVALID;
        return false;
    }
    *port_out = ntohs(sa.sin_port);
    return true;
}

static bool addnode_rpc_onetry_noise_armed(struct connman *cm, uint16_t port,
                                           bool expect_noise)
{
    char target[64];
    snprintf(target, sizeof(target), "127.0.0.1:%u", (unsigned)port);
    struct json_value params = {0}, result = {0}, v0 = {0}, v1 = {0};
    json_set_array(&params);
    json_set_str(&v0, target);
    json_set_str(&v1, "onetry");
    json_push_back(&params, &v0);
    json_push_back(&params, &v1);
    bool ok = network_addnode_rpc(&params, false, &result);
    json_free(&v0);
    json_free(&v1);
    json_free(&params);
    json_free(&result);
    if (!ok)
        return false;
    bool found = false, armed = false;
    zcl_mutex_lock(&cm->manager.cs_nodes);
    for (size_t i = 0; i < cm->manager.num_nodes; i++) {
        struct p2p_node *n = cm->manager.nodes[i];
        if (n && !n->inbound && n->addr.svc.port == port) {
            found = true;
            armed = (n->transport != NULL);
            break;
        }
    }
    zcl_mutex_unlock(&cm->manager.cs_nodes);
    return found && (armed == expect_noise);
}

static bool check_addnode_preserve_sources(struct connman *cm)
{
    struct net_address other_port, routable, static_peer, legacy, probe;
    test_set_ipv4(&routable, 93, 184, 216, 34, 8033);
    routable.nServices |= NODE_NOISE_HYBRID;
    struct net_addr src = routable.svc.addr;
    if (!addrman_add(&cm->manager.addrman, &routable, &src, 0))
        return false;
    test_set_ipv4(&probe, 93, 184, 216, 34, 8033);
    network_addnode_preserve_known_services(cm, &probe);
    if ((probe.nServices & NODE_NOISE_HYBRID) == 0)
        return false;

    test_set_ipv4(&static_peer, 127, 0, 0, 1, 19446);
    zcl_mutex_lock(&cm->manager.cs_nodes);
    cm->addnode_statics[0].svc = static_peer.svc;
    cm->addnode_statics[0].known = true;
    memset(cm->addnode_statics[0].key, 0x33, sizeof(cm->addnode_statics[0].key));
    zcl_mutex_unlock(&cm->manager.cs_nodes);
    network_addnode_preserve_known_services(cm, &static_peer);
    if ((static_peer.nServices & NODE_NOISE_HYBRID) == 0)
        return false;

    test_set_ipv4(&other_port, 127, 0, 0, 1, 19447);
    network_addnode_preserve_known_services(cm, &other_port);
    if ((other_port.nServices & NODE_NOISE_HYBRID) != 0)
        return false;

    test_set_ipv4(&legacy, 198, 51, 100, 9, 8033);
    network_addnode_preserve_known_services(cm, &legacy);
    return (legacy.nServices & NODE_NOISE_HYBRID) == 0;
}

static bool check_addnode_rpc_loopback(struct connman *cm)
{
    uint16_t noise_port = 0, plain_port = 0;
    platform_socket_t lfd_noise = PLATFORM_SOCKET_INVALID;
    platform_socket_t lfd_plain = PLATFORM_SOCKET_INVALID;
    bool ok = open_loopback_listener(&lfd_noise, &noise_port) &&
              open_loopback_listener(&lfd_plain, &plain_port);
    if (ok) {
        struct net_address pinned_noise, plain_addr;
        test_set_ipv4(&pinned_noise, 127, 0, 0, 1, noise_port);
        test_set_ipv4(&plain_addr, 127, 0, 0, 1, plain_port);
        zcl_mutex_lock(&cm->manager.cs_nodes);
        cm->addnode_statics[1].svc = pinned_noise.svc;
        cm->addnode_statics[1].known = true;
        memset(cm->addnode_statics[1].key, 0x55,
               sizeof(cm->addnode_statics[1].key));
        zcl_mutex_unlock(&cm->manager.cs_nodes);

        struct connman *prev = rpc_net_get_connman();
        rpc_net_set_connman(cm);
        ok = addnode_rpc_onetry_noise_armed(cm, noise_port, true) &&
             addnode_rpc_onetry_noise_armed(cm, plain_port, false);
        rpc_net_set_connman(prev);
        configured_sync_peers_reset_for_testing();
        if (prev)
            configured_sync_peers_attach_network(&prev->manager);

        (void)configured_sync_peer_forget(&pinned_noise.svc);
        (void)configured_sync_peer_forget(&plain_addr.svc);
    }
    if (lfd_noise != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_close(lfd_noise);
    if (lfd_plain != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_close(lfd_plain);
    return ok;
}

static int check_addnode_rpc_preserves_noise_capability(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: addnode RPC preserves learned Noise capability... ");
    chain_params_select(CHAIN_MAIN);
    const struct chain_params *params = chain_params_get();
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = connman_init(&cm, params, &sigs);
    if (ok) {
        cm.manager.noise_enabled = true;
        memset(cm.manager.identity_priv, 0x42, sizeof(cm.manager.identity_priv));
        ok = check_addnode_preserve_sources(&cm) &&
             check_addnode_rpc_loopback(&cm);
        connman_free(&cm);
    }
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

int test_connman_addnode_fallback(void)
{
    int failures = 0;
    failures += check_addnode_rpc_preserves_noise_capability();
    failures += check_connman_addnode_dht_hint_priority_dial();
    failures += check_connman_addnode_loopback_edges_distinct();
    failures += check_connman_addnode_custom_port_onion_redial();
    failures += check_connman_addnode_zcl23_backoff_ownership();
    failures += check_connman_addnode_addnodes_drain_before_addrman();
    failures += check_connman_addnode_remove_compacts_state();
    failures += check_connman_addnode_outbound_health_diversity();
    failures += check_connman_addnode_non_network_not_floor();
    failures += check_connman_addnode_cold_start_discovery_floor();
    failures += check_connman_addnode_max_height_ignores_unusable();
    failures += check_connman_addnode_starving_redials_proven_peer();
    failures += check_connman_addnode_peer_floor_diverse_subnets();
    failures += check_connman_addnode_addrman_skips_saturated();
    failures += check_connman_addnode_inbound_ephemeral_not_block();
    failures += check_connman_dialer_gather_pins();
    failures += check_connman_addnode_dial_batch_refused_loopback();
    failures += check_connman_addnode_dial_batch_accepted_loopback();
    failures += check_connman_addnode_dial_batch_onion_tor_absent();
    failures += check_connman_zcl23_gather_pins();
    failures += check_connman_onion_slot();
    failures += check_connman_addnode_prehandshake_protocol_backoff();
    failures += check_connman_addnode_protocol_backoff_gt_tcp();
    failures += check_connman_addnode_addrman_failures_cool_down();
    failures += check_connman_addnode_failure_aware_distinct_batch();
    failures += check_connman_addnode_onion_seed_last_resort();
    failures += check_connman_addnode_ipv6_onion_diversity_caps();
    failures += check_connman_addnode_onion_queues_no_blocking();
    failures += check_connman_addnode_reactor_clamps_over_cap();
    failures += check_connman_addnode_reactor_passthrough_in_cap();
    failures += check_connman_addnode_reactor_refuses_exhausted();
    failures += check_connman_addnode_reactor_passes_default();
    failures += check_connman_addnode_retire_both_thresholds();
    failures += check_connman_addnode_retire_needs_both_gates();
    failures += check_connman_addnode_retire_suppressed_below_floor();
    failures += check_connman_addnode_retire_revive_on_success();
    failures += check_connman_addnode_retire_revive_on_readd();
    failures += check_connman_addnode_census_harvest_to_addrman();
    failures += check_connman_addnode_fixed_seeds_onion_noop();
    failures += check_connman_onion_seed_pass_early_returns();
    failures += check_connman_addnode_relay_block_handshaked_only();
    failures += check_connman_addnode_noise_capability_upgrade();
    failures += check_connman_addnode_evict_inbound_when_outbound();
    failures += check_connman_addnode_inbound_only_same_ip_stays();
    failures += check_connman_addnode_operator_local_sockets_stay();
    failures += check_connman_addnode_feeler_does_not_evict();
    failures += check_connman_addnode_unreserved_dial_serial();
    failures += check_connman_outbound_pin_characterization();
    failures += check_connman_noise_required();
    return failures;
}
