/* Copyright (c) 2009-2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* msg_version.c — Version/verack handshake processing.
 * Split from msgprocessor.c for maintainability. */

#include <stdatomic.h>
#include "platform/time_compat.h"
#include "platform/socket_compat.h"
#include "net/msg_internal.h"
#include "net/connman.h"
#include "net/addrman.h"
#include "net/version.h"
#include "net/peer_identity.h"
#include "net/p2p_message.h"
#include "net/file_service.h"
#include "net/netaddr.h"
#include "net/state_offer.h"
#include "net/peer_lifecycle.h"
#include "net/port_policy.h"
#include "net/peer_scoring.h"
#include "net/fast_sync.h"
#include "net/noise_transport.h"
#include "base/serialize_le.h"
#include "core/serialize.h"
#include "util/timedata.h"
#include "event/event.h"
#include "util/clientversion.h"
#include "util/log_macros.h"
#include "jobs/reducer_frontier.h"  // lib-layer-ok:provable-tip-served-to-peers
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* External IP for addr advertisement — set by boot from -externalip= */
static uint8_t g_external_ip[4];
static uint16_t g_external_port;
static bool g_has_external_ip = false;

static bool msg_version_parse_external_ip(const char *ip_str,
                                          uint16_t default_port,
                                          uint8_t out_ip[4],
                                          uint16_t *out_port)
{
    char host[PLATFORM_IPV4_ADDRESS_TEXT_SIZE];
    const char *port_part = NULL;
    const char *colon;
    struct in_addr addr;

    if (!ip_str || ip_str[0] == '\0')
        LOG_RETURN(false, "net", "externalip is empty");

    colon = strchr(ip_str, ':');
    if (colon) {
        size_t host_len = (size_t)(colon - ip_str);
        if (host_len == 0 || host_len >= sizeof(host))
            LOG_RETURN(false, "net", "invalid externalip host: %s", ip_str);
        memcpy(host, ip_str, host_len);
        host[host_len] = '\0';
        port_part = colon + 1;
        if (port_part[0] == '\0')
            LOG_RETURN(false, "net", "externalip port is empty: %s", ip_str);
    } else {
        size_t host_len = strlen(ip_str);
        if (host_len >= sizeof(host))
            LOG_RETURN(false, "net", "invalid externalip host: %s", ip_str);
        memcpy(host, ip_str, host_len + 1);
    }

    if (platform_socket_parse_address(AF_INET, host, &addr) != 1)
        LOG_RETURN(false, "net", "externalip is not IPv4: %s", ip_str);

    if (port_part) {
        char *end = NULL;
        unsigned long parsed;

        errno = 0;
        parsed = strtoul(port_part, &end, 10);
        if (errno != 0 || end == port_part || *end != '\0' ||
            parsed == 0 || parsed > 65535)
            LOG_RETURN(false, "net", "invalid externalip port: %s", ip_str);
        default_port = (uint16_t)parsed;
    }

    memcpy(out_ip, &addr, 4);
    *out_port = default_port;
    return true;
}

static void msg_version_save_peer(struct msg_processor *mp,
                                  const struct p2p_node *node)
{
    if (!mp || !node)
        return;
    if (!msg_version_should_save_peer(node)) {
        peer_lifecycle_note_cache_skipped(node, "inbound_ephemeral_port");
        return;
    }
    if (mp->peer_save)
        mp->peer_save(node, mp->peer_save_ctx);
}

void msg_version_set_external_ip(const char *ip_str, uint16_t port)
{
    uint8_t ip[4];
    uint16_t parsed_port = port;
    char printable_ip[PLATFORM_IPV4_ADDRESS_TEXT_SIZE];
    struct in_addr addr;

    if (!msg_version_parse_external_ip(ip_str, port, ip, &parsed_port))
        return;

    memcpy(g_external_ip, ip, 4);
    g_external_port = parsed_port;
    g_has_external_ip = true;

    memcpy(&addr, g_external_ip, 4);
    if (platform_socket_format_address(AF_INET, &addr, printable_ip,
                                       sizeof(printable_ip)))
        printf("External IP configured: %s:%u\n", printable_ip,
               g_external_port);
}

bool msg_version_get_external_ip(char *buf, size_t buflen, uint16_t *port)
{
    if (!g_has_external_ip) return false;
    struct in_addr addr;
    memcpy(&addr, g_external_ip, 4);
    if (!platform_socket_format_address(AF_INET, &addr, buf, buflen))
        return false;
    if (port) *port = g_external_port;
    return true;
}

bool msg_version_should_save_peer(const struct p2p_node *node)
{
    if (!node)
        return false;
    if (!node->inbound)
        return true;

    /* Inbound sockets usually carry the remote node's ephemeral source port.
     * Persisting that tuple turns every reconnect into a separate peer-cache
     * row. The reachable listen address is learned from version.addr_from and
     * stored in addrman instead. */
    return zcl_net_port_is_reachable_candidate(node->addr.svc.port);
}

#ifdef ZCL_TESTING
void msg_version_clear_external_ip_for_test(void)
{
    memset(g_external_ip, 0, sizeof(g_external_ip));
    g_external_port = 0;
    g_has_external_ip = false;
}
#endif

/* ── Published build identity ─────────────────────────────────────────
 * See net/version.h for the contract and its limits. Nothing here allocates
 * or logs, and the one piece of state is written exactly once under
 * pthread_once and never mutated again, so any thread may call any of it at
 * any point in the handshake. */

#define ZCL_PRODUCT_UA_BASE "/ZClassic23:0.1.0"
#define ZCL_BUILD_ID_OPEN "(src:"
#define ZCL_BUILD_ID_OPEN_LEN (sizeof(ZCL_BUILD_ID_OPEN) - 1)

/* The stamped form is compact; both forms must fit the wire field a peer
 * reads them back into. Pin the bound instead of trusting it. */
_Static_assert(sizeof(ZCL_PRODUCT_UA_BASE ZCL_BUILD_ID_OPEN ")/") +
                   ZCL_BUILD_IDENTITY_PREFIX_HEX_LEN <= MAX_SUBVERSION_LENGTH,
               "advertised subversion must fit MAX_SUBVERSION_LENGTH");

/* Exactly `n` lowercase hex characters (ZCL_BUILD_IDENTITY_HEX_LEN, or the
 * prefix length) starting at `s`, with no read past the terminator: '\0' is
 * not a hex digit, so a short string fails on its own NUL. Uppercase is
 * deliberately rejected — one spelling keeps peer values directly comparable
 * to the local one. */
static bool build_identity_hex_run(const char *s, size_t n)
{
    if (!s)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

static bool build_identity_is_exact(const char *s)
{
    return build_identity_hex_run(s, ZCL_BUILD_IDENTITY_HEX_LEN) &&
           s[ZCL_BUILD_IDENTITY_HEX_LEN] == '\0';
}

/* Formatted once, then immutable for the process lifetime. It cannot be a
 * compile-time concatenation of ZCL_BUILD_SOURCE_ID: the Makefile passes that
 * define to platform/modules/util/src/clientversion.c ALONE (CACHED_CFLAGS filters it out
 * of the shared flags so the object cache may reuse every other object across
 * source epochs), so a second TU baking the macro would read "unknown" in a
 * test build and could disagree with the one authority inside a single binary
 * — exactly what util/clientversion.h warns about. Read the accessor. */
static char g_advertised_subver[MAX_SUBVERSION_LENGTH];
static pthread_once_t g_advertised_subver_once = PTHREAD_ONCE_INIT;

static void advertised_subver_init_once(void)
{
    char id[ZCL_BUILD_IDENTITY_BUFSIZE];

    /* An unstamped build publishes the bare product identity rather than a
     * token naming a build it cannot name. The exactness check also means a
     * malformed identity can never inject a '/' or ')' into the string. */
    if (msg_version_local_build_identity(id, sizeof(id)))
        snprintf(g_advertised_subver, sizeof(g_advertised_subver),
                 ZCL_PRODUCT_UA_BASE ZCL_BUILD_ID_OPEN "%.*s)/",
                 ZCL_BUILD_IDENTITY_PREFIX_HEX_LEN, id);
    else
        snprintf(g_advertised_subver, sizeof(g_advertised_subver),
                 ZCL_PRODUCT_UA_BASE "/");
}

const char *msg_version_user_agent(void)
{
    pthread_once(&g_advertised_subver_once, advertised_subver_init_once);
    return g_advertised_subver;
}

bool msg_version_local_build_identity(char *out, size_t outlen)
{
    const char *id = zcl_build_source_id_sha256();

    if (!out || outlen < ZCL_BUILD_IDENTITY_BUFSIZE)
        return false;
    out[0] = '\0';
    if (!build_identity_is_exact(id))
        return false;
    memcpy(out, id, ZCL_BUILD_IDENTITY_HEX_LEN + 1u);
    return true;
}

bool msg_version_parse_build_identity(const char *subver, char *out,
                                      size_t outlen)
{
    const char *scan;

    if (!out || outlen < ZCL_BUILD_IDENTITY_BUFSIZE)
        return false;
    out[0] = '\0';
    if (!subver)
        return false;

    /* `subver` is a NUL-terminated copy of remote input (node->clean_sub_ver
     * is always terminated, see process_version). strstr therefore cannot run
     * off the end, and build_identity_hex_run stops at the terminator. */
    for (scan = strstr(subver, ZCL_BUILD_ID_OPEN); scan != NULL;
         scan = strstr(scan + 1, ZCL_BUILD_ID_OPEN)) {
        const char *hex = scan + ZCL_BUILD_ID_OPEN_LEN;
        if (!build_identity_hex_run(hex, ZCL_BUILD_IDENTITY_HEX_LEN))
            continue;
        if (hex[ZCL_BUILD_IDENTITY_HEX_LEN] != ')')
            continue;
        memcpy(out, hex, ZCL_BUILD_IDENTITY_HEX_LEN);
        out[ZCL_BUILD_IDENTITY_HEX_LEN] = '\0';
        return true;
    }
    return false;
}

bool msg_version_parse_build_identity_prefix(const char *subver, char *out,
                                             size_t outlen)
{
    const char *scan;

    if (!out || outlen < ZCL_BUILD_IDENTITY_PREFIX_BUFSIZE)
        return false;
    out[0] = '\0';
    if (!subver)
        return false;

    for (scan = strstr(subver, ZCL_BUILD_ID_OPEN); scan != NULL;
         scan = strstr(scan + 1, ZCL_BUILD_ID_OPEN)) {
        const char *hex = scan + ZCL_BUILD_ID_OPEN_LEN;
        size_t remaining = strlen(hex);
        if (remaining <= ZCL_BUILD_IDENTITY_PREFIX_HEX_LEN)
            continue;
        if (!build_identity_hex_run(hex, ZCL_BUILD_IDENTITY_PREFIX_HEX_LEN))
            continue;
        if (hex[ZCL_BUILD_IDENTITY_PREFIX_HEX_LEN] != ')' &&
            !(remaining > ZCL_BUILD_IDENTITY_HEX_LEN &&
              build_identity_hex_run(hex, ZCL_BUILD_IDENTITY_HEX_LEN) &&
              hex[ZCL_BUILD_IDENTITY_HEX_LEN] == ')'))
            continue;
        memcpy(out, hex, ZCL_BUILD_IDENTITY_PREFIX_HEX_LEN);
        out[ZCL_BUILD_IDENTITY_PREFIX_HEX_LEN] = '\0';
        return true;
    }
    return false;
}

static bool msg_version_subver_is_zcl23(const char *subver)
{
    return subver &&
           (strstr(subver, "ZClassic23") != NULL ||
            strstr(subver, "ZClassic-C23") != NULL);
}

bool msg_version_classify_peer(const char *subver, uint64_t services,
                               bool *is_magicbean, bool *is_zcl23)
{
    bool mb = subver && strstr(subver, "MagicBean") != NULL;
    bool z23 = peer_supports_fast_sync(services) ||
               msg_version_subver_is_zcl23(subver);
    if (is_magicbean) *is_magicbean = mb;
    if (is_zcl23) *is_zcl23 = z23;
    return mb || z23;
}

static bool addr_name_host_is_external(const char *addr_name)
{
    char ext[PLATFORM_IPV4_ADDRESS_TEXT_SIZE] = {0};
    uint16_t port = 0;
    size_t host_len;

    if (!addr_name || !msg_version_get_external_ip(ext, sizeof(ext), &port))
        return false;

    host_len = strcspn(addr_name, ":");
    return host_len == strlen(ext) &&
           strncmp(addr_name, ext, host_len) == 0;
}

bool msg_version_peer_uses_external_host(const struct p2p_node *node)
{
    char host[ZCL_PEER_HOST_KEY_MAX];

    if (!node)
        return false;
    if (zcl_peer_host_key(node, host, sizeof(host)) &&
        addr_name_host_is_external(host))
        return true;
    return addr_name_host_is_external(node->addr_name);
}

static bool msg_version_addr_is_external_self(const struct net_address *addr)
{
    if (!addr || !g_has_external_ip || !net_addr_is_ipv4(&addr->svc.addr))
        return false;
    if (memcmp(addr->svc.addr.ip + 12, g_external_ip, 4) != 0)
        return false;
    return g_external_port == 0 || addr->svc.port == g_external_port;
}

bool msg_version_learn_advertised_addr(struct net_manager *nm,
                                       const struct p2p_node *node,
                                       const struct version_message *ver)
{
    if (!nm || !node || !ver || !node->inbound)
        return false;
    if (ver->addr_from.svc.port == 0)
        return false;
    if (!net_addr_is_routable(&ver->addr_from.svc.addr))
        return false;
    if (msg_version_addr_is_external_self(&ver->addr_from))
        return false;

    struct net_address learned = ver->addr_from;
    if (learned.nTime == 0)
        learned.nTime = (uint32_t)platform_time_wall_time_t();
    if (learned.nServices == 0)
        learned.nServices = ver->services;

    struct net_addr source = node->addr.svc.addr;
    return addrman_add(&nm->addrman, &learned, &source, 0);
}

void msg_version_build(struct version_message *ver,
                       const struct msg_processor *mp,
                       const struct p2p_node *node,
                       int start_height)
{
    if (!ver || !mp || !node)
        return;
    version_message_init(ver);
    ver->protocol_version = PROTOCOL_VERSION;
    ver->services = (net_advertises_full_history() ? NODE_NETWORK : 0) |
                    NODE_ZCL23;
    if (mp->net_mgr)
        ver->services |= mp->net_mgr->local_services & NODE_STATE_OFFER_LINK;
    if (bip37_enabled())
        ver->services |= NODE_BLOOM;
    if (mp->net_mgr && mp->net_mgr->noise_enabled)
        ver->services |= NODE_NOISE_HYBRID;
    if (node->transport)
        ver->services |= NODE_NOISE_LARGE_RECORDS;
    /* A zclassicd v2.1.2-beta6 client refuses to fast-sync from a bootstrap
     * peer whose version does not carry NODE_BOOTSTRAP, and it looks for it
     * on the ORDINARY P2P port. Advertised only while the engine's beta6
     * snapshot server says it is armed and can actually answer the eight
     * commands — never as a standing claim. */
    if (mp->beta6_armed && mp->beta6_armed())
        ver->services |= NODE_BOOTSTRAP;
    ver->timestamp = (int64_t)platform_time_wall_time_t();
    ver->addr_recv = node->addr;
    if (g_has_external_ip) {
        ver->addr_from.nServices = ver->services;
        ver->addr_from.nTime = (uint32_t)platform_time_wall_time_t();
        net_addr_set_ipv4(&ver->addr_from.svc.addr, g_external_ip);
        ver->addr_from.svc.port = g_external_port;
    }
    ver->nonce = mp->net_mgr->local_host_nonce;
    /* User-agent: advertise the native ZClassic23 identity. Legacy
     * /MagicBean:.../ peers remain accepted by the classifier; this string is
     * only our public product identity, not consensus or network magic. */
    snprintf(ver->sub_version, sizeof(ver->sub_version), "%s",
             msg_version_user_agent());
    ver->start_height = start_height;
    ver->relay = true;
}

void push_version(struct msg_processor *mp, struct p2p_node *node)
{
    struct version_message ver;
    /* Advertise the PROVABLE tip (H*), not the sync-window/lookahead tip:
     * start_height is an external claim to peers about where our chain ends,
     * so it must be the height we can prove, never one that can rewind under a
     * reorg. Lock-free cached atomic — see reducer_frontier_provable_tip_cached.
     * (void) the window arg's owner intentionally: internal window readers stay
     * on active_chain_height; only this OUTWARD claim switches to H*.) */
    int start_height = reducer_frontier_external_tip_height();
    msg_version_build(&ver, mp, node, start_height);

    struct byte_stream s;
    stream_init(&s, 256);
    version_message_serialize(&ver, &s);

    if (p2p_node_begin_message(node, "version", mp->params->pchMessageStart)) {
        p2p_node_write_message_data(node, s.data, s.size);
        if (p2p_node_end_message(node))
            node->noise_large_records_advertised =
                (ver.services & NODE_NOISE_LARGE_RECORDS) != 0;
    }

    stream_free(&s);
    peer_lifecycle_note_version_sent(node, ver.services, ver.start_height,
                                     ver.sub_version);
}

void push_verack(struct msg_processor *mp, struct p2p_node *node)
{
    p2p_node_begin_message(node, "verack", mp->params->pchMessageStart);
    p2p_node_end_message(node);
}

/* One-byte opcode and LE16 payload limit. Each message fits in a legacy
 * record even if the sender has already upgraded its transmit direction. */
static bool push_noiserec(struct msg_processor *mp, struct p2p_node *node,
                          bool ack, uint16_t payload)
{
    uint8_t control[3] = {ack};
    zcl_write_u16_le(control + 1, payload);
    if (!p2p_node_begin_message(node, "noiserec", mp->params->pchMessageStart))
        return false;
    p2p_node_write_message_data(node, control, sizeof(control));
    return p2p_node_end_message(node);
}

static void offer_noise_records(struct msg_processor *mp, struct p2p_node *node)
{
    if (!node->noise_large_records_advertised || !node->noise_large_records_peer)
        return;
    zcl_mutex_lock(&node->cs_send);
    uint16_t payload = node->transport ? noise_transport_offer_records(node->transport) : 0;
    zcl_mutex_unlock(&node->cs_send);
    /* The reactor can receive a reply, but only zcl_connman_msg dispatches
     * it, after this call returns. Transport helpers take its lock under
     * cs_send. */
    if (!payload || push_noiserec(mp, node, false, payload))
        return;
    zcl_mutex_lock(&node->cs_send);
    if (node->transport)
        noise_transport_cancel_record_offer(node->transport);
    zcl_mutex_unlock(&node->cs_send);
    LOG_WARN("net", "peer %s: could not queue noiserec offer", node->addr_name);
}

static bool reject_noiserec(struct p2p_node *node, const char *reason)
{
    (void)p2p_node_request_disconnect(
        node, P2P_DISCONNECT_PROTOCOL_VIOLATION,
        P2P_DISCONNECT_SOURCE_MESSAGE_HANDLER, node->endpoint_generation);
    LOG_FAIL("net", "peer %s: refused noiserec: %s", node->addr_name, reason);
}

bool process_noiserec(struct msg_processor *mp, struct p2p_node *node,
                       struct byte_stream *s)
{
    if (!node->noise_large_records_advertised || !node->noise_large_records_peer)
        return reject_noiserec(node, "missing mutual capability");
    if (s->size != 3 || s->data[0] > 1)
        return reject_noiserec(node, "invalid control body");
    bool ack = s->data[0] == 1;
    uint16_t payload = zcl_read_u16_le(s->data + 1);
    zcl_mutex_lock(&node->cs_send);
    bool accepted = node->transport &&
                    noise_transport_accept_record_control(node->transport, ack, payload);
    zcl_mutex_unlock(&node->cs_send);
    if (!accepted)
        return reject_noiserec(node, "unexpected opcode or payload limit");
    if (ack || push_noiserec(mp, node, true, payload))
        return true;
    (void)p2p_node_request_disconnect(
        node, P2P_DISCONNECT_TRANSPORT_ERROR,
        P2P_DISCONNECT_SOURCE_MESSAGE_HANDLER, node->endpoint_generation);
    LOG_FAIL("net", "peer %s: could not queue noiserec ACK", node->addr_name);
}

/* The wire timestamp is arbitrary int64 and the wall clock is int64;
 * subtracting them directly is UB at the int64 extremes. Compare in
 * uint64 (defined) and only subtract when the bounded difference cannot
 * overflow; a clock more than ~10k years from ours is not usable time
 * evidence anyway. Zero added branches at the call site. */
static int64_t peer_time_offset(int64_t peer_ts, int64_t now)
{
    uint64_t delta = (uint64_t)peer_ts > (uint64_t)now
        ? (uint64_t)peer_ts - (uint64_t)now
        : (uint64_t)now - (uint64_t)peer_ts;
    if (delta > INT64_C(315360000000))
        return 0;
    return peer_ts - now;
}

/* A plaintext link to a peer that advertises NODE_NOISE_HYBRID is refused
 * while our own Noise transport is enabled: the link must be rebuilt over
 * Noise.  Links already carrying a Noise transport are not affected. */
static bool msg_version_plaintext_services_refused(const struct net_manager *nm,
                                                    const struct p2p_node *node,
                                                    uint64_t services)
{
    return nm && node && nm->noise_enabled && !node->transport &&
           (services & NODE_NOISE_HYBRID) != 0;
}

bool msg_version_plaintext_link_refused(const struct net_manager *nm,
                                        const struct p2p_node *node)
{
    return node && msg_version_plaintext_services_refused(nm, node, node->services);
}

/* Runs after our version and verack are queued.  Requests the one-shot
 * capability upgrade, then refuses to relay anything further over a plaintext
 * link to a Noise-capable peer.  Outbound links disconnect with the upgrade
 * reason so the dial path reconnects over Noise; inbound links are
 * quarantined so the dialer can read our version and upgrade itself.  True
 * when the link was refused. */
static bool msg_version_enforce_noise(struct msg_processor *mp,
                                      struct p2p_node *node, uint64_t services)
{
    struct connman *cm = mp->net_mgr ? mp->net_mgr->owner : NULL;
    const bool upgrade_requested =
        cm && connman_request_noise_upgrade_for_services(cm, node, services);
    if (!msg_version_plaintext_services_refused(mp->net_mgr, node, services))
        return false;
    if (node->inbound) {
        /* Our version is queued and must reach the dialer: an immediate close
         * would discard it and the dialer could never learn our Noise bit. */
        atomic_store_explicit(&node->noise_quarantine_since,
                              (int64_t)platform_time_wall_time_t(),
                              memory_order_release);
    } else {
        (void)p2p_node_request_disconnect(
            node, P2P_DISCONNECT_NOISE_UPGRADE,
            P2P_DISCONNECT_SOURCE_MESSAGE_HANDLER, node->endpoint_generation);
        /* The target already advertised Noise (no upgrade was requested), so
         * this plaintext fallback must back off like any pre-handshake
         * failure instead of redialing at once. */
        if (cm && !upgrade_requested)
            connman_note_addnode_protocol_disconnect(cm, node, "noise-required");
    }
    LOG_INFO("net", "peer %s advertises Noise; plaintext link refused",
             node->addr_name);
    return true;
}

static bool msg_version_file_port(const struct p2p_node *node, uint16_t *port)
{
    /* Inbound loopback on the Tor-forwarded port may be a local process. */
    bool onion = net_addr_is_tor(&node->addr.svc.addr) ||
                 net_peer_is_onion_ingress(node);
    if (onion)
        return fs_server_onion_published_port(port);
    if (!fs_server_is_running())
        return false;
    *port = fs_server_get_port();
    return *port != 0;
}

#ifdef ZCL_TESTING
bool msg_version_file_port_for_test(const struct p2p_node *node, uint16_t *port)
{
    return msg_version_file_port(node, port);
}
#endif

static void msg_version_push_zfileaddr(struct msg_processor *mp,
                                      struct p2p_node *node)
{
    uint16_t fport = 0;
    if (msg_version_file_port(node, &fport)) {
        uint8_t faddr[2];
        memcpy(faddr, &fport, 2);

        struct byte_stream fs_msg;
        stream_init(&fs_msg, 4);
        stream_write_bytes(&fs_msg, faddr, 2);
        /* ZRC-0011 phase 1a: say WHICH state we hold, not just that we
         * serve files. The offer batch is APPENDED after the two-byte
         * port, so an older peer reads its two bytes and ignores the rest
         * and we stay readable to every node already deployed. Nothing is
         * appended when this node has no eligible bundle or registered no
         * provider — that is the pre-offer message, byte for byte. */
        uint8_t offers[STATE_OFFER_BATCH_V1_MAX_WIRE_BYTES];
        size_t offers_len = state_offer_collect_wire(offers,
                                                     sizeof(offers));
        if (offers_len > 0)
            stream_write_bytes(&fs_msg, offers, offers_len);
        p2p_node_begin_message(node, "zfileaddr",
                                mp->params->pchMessageStart);
        p2p_node_write_message_data(node, fs_msg.data, fs_msg.size);
        p2p_node_end_message(node);
        stream_free(&fs_msg);
    }
}

static void msg_version_start_zcl23_session(struct msg_processor *mp,
                                            struct p2p_node *node)
{
    node->swarm_inflight_chunk = -1;
    for (int pi = 0; pi < PIECE_PIPELINE_DEPTH; pi++)
        node->blk_pipeline[pi].piece_index = -1;
    printf("Peer %s: supports zclassic23 fast sync [ZCL23]\n",
           node->addr_name);

    /* Exchange UTXO manifests — both peers announce what they have. */
    push_manifest(mp, node);

    /* Exchange block piece manifests for parallel block sync. */
    node->blk_manifest_advertise_armed = true;
    push_block_manifest(mp, node);

    /* Advertise file service port. The peer knows our IP from the
     * TCP connection — we just tell them which port to connect to
     * for the fast file service. They cache it in SQLite for
     * sticky reconnection across restarts.
     * Message: "zfileaddr" with [2-byte port].
     *
     * ONLY WHEN THE LISTENER IS ACTUALLY UP. This used to send
     * fs_server_get_port() unconditionally, and that getter returns the
     * compiled FS_PORT default even when no file service is running — so a
     * node with the service off still told every ZCL23 peer "my file
     * service is at 18034". That claim now matters: the receiver caches it
     * (handle_zfileaddr → db_file_service_save) and the instant-on bundle
     * fetch uses the cache as a seed source
     * (engine/composition/src/boot_bundle_fetch_peer_seeds.c). An advertisement nobody
     * can honour costs a fresh node a bounded but real fetch attempt, so
     * do not make it. Saying nothing is the correct, fail-closed answer;
     * a node that starts its file service later advertises on its next
     * handshake. */
    msg_version_push_zfileaddr(mp, node);
}

static void msg_version_apply_peer_fields(struct p2p_node *node,
                                          const struct version_message *ver)
{
    node->version = ver->protocol_version;
    node->services = ver->services;
    if (node->state < PEER_HANDSHAKE_COMPLETE) {
        node->advertised_service_valid = false;
        if (node->inbound && ver->addr_from.svc.port != 0 &&
            net_addr_is_routable(&ver->addr_from.svc.addr) &&
            net_addr_eq(&ver->addr_from.svc.addr, &node->addr.svc.addr)) {
            node->advertised_service = ver->addr_from.svc;
            node->advertised_service_valid = true;
        }
    }
    strncpy(node->sub_ver, ver->sub_version, MAX_SUBVERSION_LENGTH - 1);
    node->sub_ver[MAX_SUBVERSION_LENGTH - 1] = '\0';
    strncpy(node->clean_sub_ver, ver->sub_version, MAX_SUBVERSION_LENGTH - 1);
    node->clean_sub_ver[MAX_SUBVERSION_LENGTH - 1] = '\0';
    node->starting_height = ver->start_height;
    atomic_store(&node->best_height, ver->start_height >= 0 ? ver->start_height : -1);
    node->time_offset =
        peer_time_offset(ver->timestamp,
                         (int64_t)platform_time_wall_time_t());
    node->relay_txes = ver->relay;
}

static void msg_version_send_greetings(struct msg_processor *mp,
                                       struct p2p_node *node)
{
    /* Ask outbound peers for their address list */
    if (!node->inbound && !node->get_addr) {
        p2p_node_begin_message(node, "getaddr", mp->params->pchMessageStart);
        p2p_node_end_message(node);
        node->get_addr = true;
    }

    /* Send sendheaders — tells peer we prefer headers announcements
     * over inv. Critical for headers-first sync with legacy zclassicd. */
    p2p_node_begin_message(node, "sendheaders", mp->params->pchMessageStart);
    p2p_node_end_message(node);

    /* Advertise our external address to this peer so it can relay us */
    if (g_has_external_ip) {
        struct net_address self;
        memset(&self, 0, sizeof(self));
        self.nServices = NODE_NETWORK;
        self.nTime = (uint32_t)platform_time_wall_time_t();
        net_addr_set_ipv4(&self.svc.addr, g_external_ip);
        self.svc.port = g_external_port;
        p2p_node_push_address(node, &self);
    }
}

static void msg_version_complete_inbound(struct msg_processor *mp,
                                         struct p2p_node *node)
{
    peer_set_state_checked((uint32_t)node->id, &node->state,
                           PEER_HANDSHAKE_COMPLETE, "inbound version+verack");
    peer_lifecycle_note_handshake_complete(node);
    if (mp->net_mgr && mp->net_mgr->owner)
        connman_evict_same_ip_inbound_when_outbound(mp->net_mgr->owner,
                                                    node);
}

/* The duplicate check has already ruled out a second version. A first
 * version after verack can fill in the peer's basic metadata, but it must
 * not change negotiated services or restart the handshake. */
static bool msg_version_record_after_verack(struct msg_processor *mp,
                                             struct p2p_node *node,
                                             const struct version_message *ver)
{
    if (!node->disconnect) {
        node->starting_height = ver->start_height;
        p2p_node_note_best_height(node, ver->start_height);
        node->version = ver->protocol_version;
        (void)msg_version_enforce_noise(mp, node, ver->services);
    }
    return true;
}

bool process_version(struct msg_processor *mp, struct p2p_node *node,
                     struct byte_stream *s)
{
    if (node->version != 0) {
        event_emitf(EV_PEER_MISBEHAVE, (uint32_t)node->id,
                    "duplicate version from %s", node->addr_name);
        peer_scoring_record(mp->net_mgr, node, PEER_OFFENCE_PROTOCOL_VIOLATION,
                            "duplicate version");
        LOG_FAIL("net", "duplicate version from peer %s", node->addr_name);
    }

    struct version_message ver;
    version_message_init(&ver);
    if (!version_message_deserialize(&ver, s)) {
        peer_scoring_record(mp->net_mgr, node, PEER_OFFENCE_PROTOCOL_VIOLATION,
                            "undeserialisable version");
        LOG_FAIL("net", "failed to deserialize version message from %s",
                 node->addr_name);
    }

    if (ver.protocol_version < MIN_PEER_PROTO_VERSION) {
        event_emitf(EV_PEER_MISBEHAVE, (uint32_t)node->id,
                    "proto %d too old (min %d) %s",
                    ver.protocol_version, MIN_PEER_PROTO_VERSION,
                    node->addr_name);
        (void)p2p_node_request_disconnect(
            node, P2P_DISCONNECT_PROTOCOL_VIOLATION,
            P2P_DISCONNECT_SOURCE_MESSAGE_HANDLER,
            node->endpoint_generation);
        peer_lifecycle_note_reject(node, "protocol-too-old");
        peer_scoring_record(mp->net_mgr, node, PEER_OFFENCE_PROTOCOL_VIOLATION,
                            "protocol version too old");
        LOG_FAIL("net", "proto version %d too old (min %d) from %s",
                 ver.protocol_version, MIN_PEER_PROTO_VERSION,
                 node->addr_name);
    }

    /* Self-connection detection: if the peer's nonce matches our own
     * local_host_nonce, we are connecting to ourselves. Disconnect. */
    if (ver.nonce == mp->net_mgr->local_host_nonce &&
        mp->net_mgr->local_host_nonce != 0) {
        event_emitf(EV_TCP_DISCONNECTED, (uint32_t)node->id,
                    "self-connection %s", node->addr_name);
        (void)p2p_node_request_disconnect(
            node, P2P_DISCONNECT_SELF_CONNECTION,
            P2P_DISCONNECT_SOURCE_MESSAGE_HANDLER,
            node->endpoint_generation);
        peer_lifecycle_note_reject(node, "self-connection");
        peer_scoring_record(mp->net_mgr, node, PEER_OFFENCE_PROTOCOL_VIOLATION,
                            "self-connection nonce");
        LOG_FAIL("net", "self-connection detected for %s", node->addr_name);
    }

    if (node->state >= PEER_HANDSHAKE_COMPLETE)
        return msg_version_record_after_verack(mp, node, &ver);

    msg_version_apply_peer_fields(node, &ver);

    event_emitf(EV_PEER_VERSION, (uint32_t)node->id,
                "proto=%d h=%d %s", ver.protocol_version,
                ver.start_height, ver.sub_version);
    peer_lifecycle_note_version_received(node, ver.services,
                                         ver.start_height, ver.sub_version);
    if (msg_version_learn_advertised_addr(mp->net_mgr, node, &ver)) {
        char learned[72];
        net_service_to_string(&ver.addr_from.svc, learned, sizeof(learned));
        printf("Peer %s: learned advertised address %s from inbound version\n",
               node->addr_name, learned);
    }

    peer_set_state_checked((uint32_t)node->id, &node->state,
                           PEER_VERSION_RECEIVED, "version msg received");

    if (!node->inbound) {
        AddTimeData((const unsigned char *)node->addr_name,
                    (int)strlen(node->addr_name), node->time_offset);
    }

    /* An inbound peer must send its version before its verack.  Sending the
     * verack first lets an outbound peer mark the handshake complete before
     * it has processed our advertised service bits; its following version is
     * then treated as a duplicate and the one-shot Noise capability upgrade can
     * never run.  Both messages use the same ordered send queue. */
    if (node->inbound)
        push_version(mp, node);

    push_verack(mp, node);

    /* Publish immutable handshake metadata before the release transition to
     * HANDSHAKE_COMPLETE.  Diagnostic readers use an acquire state load as
     * the publication barrier for services/version/height/subversion. */
    bool is_magicbean = false;
    bool is_zcl23 = false;
    msg_version_classify_peer(node->sub_ver, node->services,
                              &is_magicbean, &is_zcl23);
    (void)is_magicbean;
    if (is_zcl23)
        node->services |= NODE_ZCL23;

    /* An outbound peer first reached over legacy framing may reveal the Noise capability only
     * in its version message.  Remember that authenticated capability in the
     * existing dial sources and reconnect exactly once; the next connect sees
     * the bit before any bytes are sent and net.c starts Noise XX. */
    if (msg_version_enforce_noise(mp, node, node->services))
        return true;

    node->noise_large_records_peer =
        (node->services & NODE_NOISE_LARGE_RECORDS) != 0;
    offer_noise_records(mp, node);

    /* For outbound connections, we already sent version; now we received
     * their version and sent verack. Mark connected once we also get their
     * verack (handled in process_verack). For inbound, the peer initiated,
     * so mark connected after we send our version+verack. */
    if (node->inbound) {
        msg_version_complete_inbound(mp, node);
    }

    msg_version_send_greetings(mp, node);

    event_emitf(EV_PEER_VERSION, (uint32_t)node->id,
                "%s v=%d h=%d %s%s",
                node->addr_name, node->version, node->starting_height,
                node->sub_ver,
                peer_supports_fast_sync(node->services) ? " [ZCL23]" : "");

    /* Detect zclassic23 peers via subversion string.
     * Service bit detection is secondary — some peers filter unknown bits. */
    if (is_zcl23) {
        msg_version_start_zcl23_session(mp, node);
    }

    return true;
}

bool process_verack(struct msg_processor *mp, struct p2p_node *node)
{
    node->recv_version = PROTOCOL_VERSION;
    peer_lifecycle_note_verack_received(node);

    /* Outbound: handshake complete (we sent version, got version+verack).
     * Inbound: already marked in process_version. */
    if (!node->inbound && node->state < PEER_HANDSHAKE_COMPLETE) {
        peer_set_state_checked((uint32_t)node->id, &node->state,
                               PEER_HANDSHAKE_COMPLETE, "verack received");
        peer_lifecycle_note_handshake_complete(node);
        printf("Peer %s: handshake complete (outbound)\n", node->addr_name);
        if (mp->net_mgr && mp->net_mgr->owner)
            connman_evict_same_ip_inbound_when_outbound(mp->net_mgr->owner,
                                                        node);
    } else if (node->state < PEER_HANDSHAKE_COMPLETE) {
        peer_set_state_checked((uint32_t)node->id, &node->state,
                               PEER_HANDSHAKE_COMPLETE, "verack received");
        peer_lifecycle_note_handshake_complete(node);
        printf("Peer %s: verack received\n", node->addr_name);
        if (mp->net_mgr && mp->net_mgr->owner)
            connman_evict_same_ip_inbound_when_outbound(mp->net_mgr->owner,
                                                        node);
    }

    /* Mark peer as good in addrman — increases selection priority */
    if (mp->net_mgr) {
        const struct net_service *stable =
            node->inbound && node->advertised_service_valid
                ? &node->advertised_service : &node->addr.svc;
        addrman_good(&mp->net_mgr->addrman, stable,
                      (int64_t)platform_time_wall_time_t());
        addrman_connected(&mp->net_mgr->addrman, stable,
                           (int64_t)platform_time_wall_time_t());
    }

    /* Eager peer exchange with ZCL23 nodes — don't wait for getaddr.
     * The receiver rejects any single addr message above MAX_ADDR_TO_SEND,
     * so this unsolicited path must use that same wire bound. */
    if (peer_supports_fast_sync(node->services) && mp->net_mgr) {
        struct net_address addrs[MAX_ADDR_TO_SEND];
        size_t num = addrman_get_addr(&mp->net_mgr->addrman, addrs,
                                      MAX_ADDR_TO_SEND);
        if (num > 0) {
            struct byte_stream addr_msg;
            stream_init(&addr_msg, num * 30 + 8);
            stream_write_compact_size(&addr_msg, num);
            for (size_t i = 0; i < num; i++)
                net_address_serialize(&addrs[i], &addr_msg, true);
            p2p_node_begin_message(node, "addr",
                                    mp->params->pchMessageStart);
            p2p_node_write_message_data(node, addr_msg.data, addr_msg.size);
            p2p_node_end_message(node);
            stream_free(&addr_msg);
            printf("Peer %s: pushed %zu addresses (ZCL23 peer exchange)\n",
                   node->addr_name, num);
        }
    }

    /* Mempool sync-on-connect: pull this peer's mempool inventory once
     * now that the handshake round-trip is confirmed complete (we sent
     * verack, and this IS the peer's verack coming back). Internally
     * gated on relay_txes / IBD / the per-peer once-only guard — see
     * msg_tx.c::msg_tx_maybe_request_mempool. */
    msg_tx_maybe_request_mempool(mp, node);

    /* Peer persistence is advisory and caller-owned; the app shell decides
     * whether to enqueue a model write so handshake processing stays a net
     * protocol concern. */
    msg_version_save_peer(mp, node);
    return true;
}
