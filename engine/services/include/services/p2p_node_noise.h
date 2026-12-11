/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * The established Noise session is published on the reference-held node.
 * Phase and attachment reads use cs_recv to guard plaintext fallback. */
#ifndef SERVICES_P2P_NODE_NOISE_H
#define SERVICES_P2P_NODE_NOISE_H

#include <stdbool.h>
#include "net/net.h"
#include "net/noise_transport.h"
#include "util/sync.h"

enum p2p_node_noise_phase {
    P2P_NODE_NOISE_NONE,        /* no transport attached: plaintext, or fallen back */
    P2P_NODE_NOISE_HANDSHAKING, /* transport attached, not yet established */
    P2P_NODE_NOISE_ESTABLISHED  /* transport attached and established */
};

/* Phase of a reference-held node. The optional snapshot uses the node's
 * published session. Attachment and handshake state use cs_recv. */
static inline enum p2p_node_noise_phase p2p_node_noise_read(
    const struct p2p_node *node, struct noise_transport_snapshot *snap)
{
    struct p2p_node *n = (struct p2p_node *)node;
    if (snap && p2p_node_noise_snapshot(node, snap))
        return P2P_NODE_NOISE_ESTABLISHED;
    zcl_mutex_lock(&n->cs_recv);
    const struct noise_transport *t = n->transport;
    enum p2p_node_noise_phase phase = P2P_NODE_NOISE_NONE;
    if (t)
        phase = t->state == NOISE_ESTABLISHED ? P2P_NODE_NOISE_ESTABLISHED
                                              : P2P_NODE_NOISE_HANDSHAKING;
    zcl_mutex_unlock(&n->cs_recv);
    return phase;
}

/* True when a transport (established or not) is attached right now. */
static inline bool p2p_node_noise_attached(const struct p2p_node *node)
{
    if (!node)
        return false;
    struct p2p_node *n = (struct p2p_node *)node;
    zcl_mutex_lock(&n->cs_recv);
    bool attached = n->transport != NULL; /* pointer test only, no deref */
    zcl_mutex_unlock(&n->cs_recv);
    return attached;
}

#endif /* SERVICES_P2P_NODE_NOISE_H */
