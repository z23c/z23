/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Keep ZCODE swarm membership derived from live peer sessions. */

#include "config/boot_zcode_swarm_membership.h"
#include "config/boot_zcode_swarm_receipt.h"

#include "crypto/sha3.h"
#include "net/fast_sync.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/peer_identity.h"
#include "net/peer_scoring.h"
#include "util/log_macros.h"
#include "vcs/package_swarm_node.h"
#include "vcs/zcode_work_node.h"

#include "base/cleanse.h"
#include "core/random.h"
#include "crypto/common.h"
#include "net/netaddr.h"
#include "net/noise_transport.h"
#include "net/v2_identity.h"

#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

#define ZCODE_SWARM_KEY_DOMAIN "zcl.zcode_swarm_peer.v1"
#define ZCODE_SWARM_KEY_DOMAIN_NOISE "zcl.zcode_swarm_peer.noise.v1"
#define ZCODE_SWARM_KEY_DOMAIN_CONN "zcl.zcode_swarm_peer.conn.v1"

uint64_t boot_zcode_swarm_peer_id(const struct p2p_node *node)
{
    return node && node->id >= 0 ? (uint64_t)node->id + 1u : 0;
}

static unsigned char s_session_salt[16];
static pthread_once_t s_session_salt_once = PTHREAD_ONCE_INIT;

static void boot_zcode_swarm_salt_init(void)
{
    GetRandBytes(s_session_salt, sizeof(s_session_salt));
}

static void boot_zcode_swarm_key_hash(const char *domain,
                                      const unsigned char *a, size_t a_len,
                                      const unsigned char *b, size_t b_len,
                                      uint8_t out[33])
{
    out[0] = 0x02;
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    sha3_256_write(&h, (const unsigned char *)domain, strlen(domain));
    sha3_256_write(&h, a, a_len);
    if (b_len)
        sha3_256_write(&h, b, b_len);
    sha3_256_finalize(&h, out + 1);
}

/* A loopback inbound peer is not identified by its address: every Tor
 * hidden-service stream reaches the listener from 127.0.0.1, so a host key
 * would pool all of them into one offence/budget book entry. Such a peer is
 * keyed by its Noise static key when the handshake authenticated one (the
 * same key on a reconnect, so offences recorded in the service book stay
 * against it), and otherwise by a per-connection id mixed with a random
 * per-process salt (distinct per connection, never colliding with a book
 * entry a previous run wrote for the same small node id). */
bool boot_zcode_swarm_peer_key(const struct p2p_node *node, uint8_t out[33])
{
    if (!out || !boot_zcode_swarm_peer_id(node) || atomic_load(&node->disconnect))
        return false;
    if (node->inbound &&
        net_addr_is_operator_local(&node->addr.svc.addr)) {
        struct noise_transport_snapshot snap;
        if (node->transport &&
            noise_transport_snapshot(node->transport, &snap)) {
            boot_zcode_swarm_key_hash(ZCODE_SWARM_KEY_DOMAIN_NOISE,
                                      snap.remote_static, 32, NULL, 0, out);
            return true;
        }
        (void)pthread_once(&s_session_salt_once, boot_zcode_swarm_salt_init);
        unsigned char id[8];
        WriteLE64(id, (uint64_t)node->id);
        boot_zcode_swarm_key_hash(ZCODE_SWARM_KEY_DOMAIN_CONN, id, sizeof(id),
                                  s_session_salt, sizeof(s_session_salt), out);
        return true;
    }
    char host[ZCL_PEER_HOST_KEY_MAX];
    if (!zcl_peer_host_key(node, host, sizeof(host)))
        return false;
    boot_zcode_swarm_key_hash(ZCODE_SWARM_KEY_DOMAIN,
                              (const unsigned char *)host, strlen(host),
                              NULL, 0, out);
    return true;
}

bool boot_zcode_swarm_eligible(const struct p2p_node *node)
{
    if (!boot_zcode_swarm_peer_id(node))
        return false;
    enum peer_state st = atomic_load(&node->state);
    return st >= PEER_HANDSHAKE_COMPLETE && st <= PEER_SNAPSHOT_RECEIVING &&
           !atomic_load(&node->disconnect) && !node->is_feeler &&
           !node->one_shot && peer_supports_fast_sync(node->services);
}

static bool swarm_add_snapshot_peer(
    struct vcs_swarm_engine *engine, struct vcs_zcode_work_node *work,
    uint64_t peer, const uint8_t key[33], bool announce_complete)
{
    bool known = vcs_swarm_engine_peer_known(engine, peer);
    if (!vcs_swarm_engine_peer_add(engine, peer, key))
        return false;
    if (!vcs_zcode_work_node_peer_add(work, peer)) {
        if (!known) {
            vcs_swarm_engine_peer_drop(engine, peer);
            boot_zcode_swarm_receipt_peer_drop(peer);
        }
        return false;
    }
    if (!known || announce_complete)
        (void)vcs_swarm_engine_announce_to(engine, peer);
    return true;
}

bool boot_zcode_swarm_add_peer(
    struct vcs_swarm_engine *engine, struct vcs_zcode_work_node *work,
    struct p2p_node *node, bool announce_complete)
{
    if (!engine || !work || !boot_zcode_swarm_eligible(node))
        return false;
    uint8_t key[33];
    if (!boot_zcode_swarm_peer_key(node, key))
        return false;
    return swarm_add_snapshot_peer(engine, work, boot_zcode_swarm_peer_id(node),
                                   key, announce_complete);
}

struct swarm_membership_peer {
    uint64_t id;
    uint8_t key[33];
    bool keyed;
};

static size_t swarm_membership_slot(const uint64_t *ids, size_t count,
                                    uint64_t id)
{
    for (size_t i = 0; i < count; i++)
        if (ids[i] == id)
            return i;
    return count;
}

static size_t swarm_membership_snapshot(
    struct net_manager *nm, const uint64_t *ids, size_t known,
    struct swarm_membership_peer *peers)
{
    size_t count = known;
    zcl_mutex_lock(&nm->cs_nodes);
    for (size_t i = 0; i < nm->num_nodes; i++) {
        const struct p2p_node *node = nm->nodes[i];
        if (!node || !boot_zcode_swarm_eligible(node))
            continue;
        uint64_t id = boot_zcode_swarm_peer_id(node);
        size_t slot = swarm_membership_slot(ids, known, id);
        if (slot == known)
            slot = count;
        if (slot == known + VCS_SWARM_MAX_PEERS)
            continue;
        peers[slot].id = id;
        peers[slot].keyed = boot_zcode_swarm_peer_key(node, peers[slot].key);
        if (slot == count && peers[slot].keyed)
            count++;
    }
    zcl_mutex_unlock(&nm->cs_nodes);
    return count;
}

/* Caller holds the swarm state lock. Acquire cs_nodes only for the snapshot. */
void boot_zcode_swarm_sync_membership(
    struct msg_processor *mp, struct vcs_swarm_engine *engine,
    struct vcs_zcode_work_node *work)
{
    struct net_manager *nm = mp ? mp->net_mgr : NULL;
    if (!nm || !engine || !work)
        return;

    uint64_t ids[VCS_SWARM_MAX_PEERS];
    size_t known = vcs_swarm_engine_peer_ids(engine, ids, VCS_SWARM_MAX_PEERS);
    struct swarm_membership_peer peers[2 * VCS_SWARM_MAX_PEERS] = {0};
    size_t count = swarm_membership_snapshot(nm, ids, known, peers);
    for (size_t i = 0; i < known; i++) {
        if (peers[i].keyed)
            continue;
        vcs_swarm_engine_peer_drop(engine, ids[i]);
        vcs_zcode_work_node_peer_drop(work, ids[i]);
        boot_zcode_swarm_receipt_peer_drop(ids[i]);
    }
    for (size_t i = 0; i < count; i++)
        if (peers[i].keyed)
            (void)swarm_add_snapshot_peer(engine, work, peers[i].id,
                                          peers[i].key, true);
}

bool boot_zcode_swarm_send_checked(struct msg_processor *mp, struct p2p_node *node,
                                   const uint8_t *frame, size_t frame_len)
{
    if (!p2p_node_begin_message(node, "zpkgswm",
                                mp->params->pchMessageStart)) {
        LOG_ERROR("net.zcode_swarm", "Could not prepare a package-sharing "
                  "message for peer %lld; check the peer connection",
                  (long long)node->id);
        return false;
    }
    p2p_node_write_message_data(node, frame, frame_len);
    if (!p2p_node_end_message(node)) {
        LOG_ERROR("net.zcode_swarm", "Could not queue a package-sharing "
                  "message for peer %lld; check the peer connection",
                  (long long)node->id);
        return false;
    }
    return true;
}

void boot_zcode_swarm_send(struct msg_processor *mp, struct p2p_node *node,
                           const uint8_t *frame, size_t frame_len)
{
    (void)boot_zcode_swarm_send_checked(mp, node, frame, frame_len);
}

enum peer_offence boot_zcode_swarm_offence(enum vcs_swarm_penalty penalty)
{
    switch (penalty) {
    case VCS_SWARM_PENALTY_MALFORMED:
        return PEER_OFFENCE_INVALID_MESSAGE;
    case VCS_SWARM_PENALTY_ANNOUNCE_FLOOD:
    case VCS_SWARM_PENALTY_REQUEST_FLOOD:
        return PEER_OFFENCE_FLOOD;
    case VCS_SWARM_PENALTY_REPLAYED_REQUEST:
    case VCS_SWARM_PENALTY_REPLAYED_DATA:
        return PEER_OFFENCE_INVALID_PAYLOAD;
    case VCS_SWARM_PENALTY_UNREQUESTED_DATA:
        return PEER_OFFENCE_UNREQUESTED;
    case VCS_SWARM_PENALTY_INVALID_DATA:
        return PEER_OFFENCE_INVALID_CHUNK;
    case VCS_SWARM_PENALTY_NONE:
    default:
        return PEER_OFFENCE_NONE;
    }
}

size_t boot_zcode_swarm_onion_peers(
    struct net_manager *nm, struct vcs_swarm_engine *engine,
    struct vcs_zcode_work_node *work, const char *onion, uint64_t *ids,
    size_t max)
{
    /* A v3 name is 56 base32 characters plus ".onion"; a trailing :port is
     * not part of the match. Caller holds nm->cs_nodes. */
    enum { ONION_LEN = 62 };
    if (!nm || !engine || !work || !onion || !ids || strlen(onion) < ONION_LEN)
        return 0;
    char host[ONION_LEN + 1];
    memcpy(host, onion, ONION_LEN);
    host[ONION_LEN] = '\0';
    size_t n = 0;
    for (size_t i = 0; i < nm->num_nodes && n < max; i++) {
        struct p2p_node *node = nm->nodes[i];
        if (!node || !strstr(node->addr_name, host) ||
            !boot_zcode_swarm_add_peer(engine, work, node, false))
            continue;
        ids[n++] = boot_zcode_swarm_peer_id(node);
    }
    return n;
}

static bool boot_zcode_swarm_node_matches_noise(
    struct p2p_node *node, const uint8_t fingerprint[32])
{
    struct noise_transport_snapshot snap;
    zcl_mutex_lock(&node->cs_recv);
    bool ok = node->transport &&
              noise_transport_snapshot(node->transport, &snap);
    zcl_mutex_unlock(&node->cs_recv);
    if (!ok || !snap.established)
        return false;
    uint8_t fp[32];
    bool match = v2_identity_public_fingerprint(snap.remote_static, fp) &&
                 memcmp(fp, fingerprint, 32) == 0;
    memory_cleanse(&snap, sizeof(snap));
    memory_cleanse(fp, sizeof(fp));
    return match;
}

size_t boot_zcode_swarm_noise_peers(
    struct net_manager *nm, struct vcs_swarm_engine *engine,
    struct vcs_zcode_work_node *work, const uint8_t fingerprint[32],
    uint64_t *ids, size_t max)
{
    if (!nm || !engine || !work || !fingerprint || !ids || max == 0)
        return 0;
    size_t n = 0;
    for (size_t i = 0; i < nm->num_nodes && n < max; i++) {
        struct p2p_node *node = nm->nodes[i];
        if (!node || !boot_zcode_swarm_node_matches_noise(node, fingerprint) ||
            !boot_zcode_swarm_add_peer(engine, work, node, false))
            continue;
        ids[n++] = boot_zcode_swarm_peer_id(node);
    }
    return n;
}
