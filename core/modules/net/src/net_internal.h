/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* Shared P2P node table and receive queue operations. */

#ifndef ZCL_NET_INTERNAL_H
#define ZCL_NET_INTERNAL_H

#include "net/net.h"

/* Append an already-constructed node to nm->nodes[], growing the array if
 * needed. CALLER MUST HOLD nm->cs_nodes. Defined in net.c; also used by the
 * accept path in net_listen.c. */
bool nm_add_node(struct net_manager *nm, struct p2p_node *node);

/* Transfers the first complete message into msg and wakes a blocked reader. */
bool p2p_node_pop_complete_message(struct p2p_node *node, struct net_message *msg);
bool p2p_node_prioritize_received(struct p2p_node *node, struct net_message *msg);
bool p2p_node_grow_recv_queue(struct p2p_node *node);
int p2p_recv_read_frame(struct p2p_node *node, struct net_message *msg,
                        const char *data, unsigned int nbytes,
                        unsigned int orig_nbytes, int msg_idx);
bool p2p_node_stage_receive(struct p2p_node *node, const char *data,
                            unsigned int nbytes, const unsigned char *msgstart,
                            bool *wake);

/* Refresh send queue congestion under cs_send. */
void p2p_node_update_bulk_congestion_locked(struct p2p_node *node, uint64_t now_ns);

#endif /* ZCL_NET_INTERNAL_H */
