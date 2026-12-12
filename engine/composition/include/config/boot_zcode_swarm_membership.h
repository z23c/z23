/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Authenticated session membership for the ZCODE swarm adapter. */

#ifndef ZCL_CONFIG_BOOT_ZCODE_SWARM_MEMBERSHIP_H
#define ZCL_CONFIG_BOOT_ZCODE_SWARM_MEMBERSHIP_H

#include "net/peer_scoring.h"
#include "util/sync.h"
#include "vcs/package_swarm_node.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct msg_processor;
struct net_manager;
struct p2p_node;
struct vcs_swarm_engine;
struct vcs_zcode_work_node;

extern zcl_mutex_t zcode_swarm_lock_state;
void boot_zcode_swarm_lock(void);

uint64_t boot_zcode_swarm_peer_id(const struct p2p_node *node);
bool boot_zcode_swarm_peer_key(const struct p2p_node *node, uint8_t out[33]);
bool boot_zcode_swarm_eligible(const struct p2p_node *node);
bool boot_zcode_swarm_add_peer(
    struct vcs_swarm_engine *engine, struct vcs_zcode_work_node *work,
    struct p2p_node *node, bool announce_complete);
/* Caller holds the swarm state lock. */
void boot_zcode_swarm_sync_membership(
    struct msg_processor *mp, struct vcs_swarm_engine *engine,
    struct vcs_zcode_work_node *work);
bool boot_zcode_swarm_send_checked(struct msg_processor *mp, struct p2p_node *node,
                                   const uint8_t *frame, size_t frame_len);
void boot_zcode_swarm_send(struct msg_processor *mp, struct p2p_node *node,
                           const uint8_t *frame, size_t frame_len);
enum peer_offence boot_zcode_swarm_offence(enum vcs_swarm_penalty penalty);
/* Register and return the swarm handles of the connected peers whose
 * address names the v3 `onion`. Caller holds nm->cs_nodes. */
size_t boot_zcode_swarm_onion_peers(
    struct net_manager *nm, struct vcs_swarm_engine *engine,
    struct vcs_zcode_work_node *work, const char *onion, uint64_t *ids,
    size_t max);
/* Register and return the swarm handles of the connected Noise peers whose
 * authenticated remote static key hashes to `fingerprint` (SHA3-256 via
 * v2_identity_public_fingerprint). Caller holds nm->cs_nodes. */
size_t boot_zcode_swarm_noise_peers(
    struct net_manager *nm, struct vcs_swarm_engine *engine,
    struct vcs_zcode_work_node *work, const uint8_t fingerprint[32],
    uint64_t *ids, size_t max);

#endif /* ZCL_CONFIG_BOOT_ZCODE_SWARM_MEMBERSHIP_H */
