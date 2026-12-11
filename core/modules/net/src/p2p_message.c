/* Copyright (c) 2009-2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#include "net/p2p_message.h"
#include "net_internal.h"
#include "net/connman.h"
#include "base/serialize_le.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include <stdlib.h>
#include <string.h>

/* Priority classification is only a queue decision. The normal checksum,
 * Noise session, and stream admission checks still run at dispatch. */
static uint8_t recv_stream_kind(const struct net_message *msg, uint64_t *id)
{
    const size_t prefix = MESH_STREAM_FRAME_PREFIX_LEN;
    if (!net_message_complete(msg) || msg->data_pos < prefix + 9u ||
        strncmp(msg->hdr.pchCommand, "zpkgswm", COMMAND_SIZE) != 0 ||
        memcmp(msg->recv_data, MESH_STREAM_FRAME_PREFIX, prefix) != 0)
        return 0;
    *id = zcl_read_u64_le(msg->recv_data + prefix + 1u);
    return msg->recv_data[prefix];
}

static bool recv_bulk_control(uint8_t kind)
{
    return kind == MESH_STREAM_KIND_OPEN || kind == MESH_STREAM_KIND_WINDOW ||
           kind == MESH_STREAM_KIND_FEATURE_OFFER || kind == MESH_STREAM_KIND_FEATURE_ACK;
}

static bool recv_is_handshake_command(const struct net_message *msg)
{
    const char *cmd = msg->hdr.pchCommand;
    return strncmp(cmd, "version", COMMAND_SIZE) == 0 ||
           strncmp(cmd, "verack", COMMAND_SIZE) == 0 ||
           strncmp(cmd, "noiserec", COMMAND_SIZE) == 0;
}

static bool recv_should_prioritize(const struct p2p_node *node,
                                   const struct net_message *msg)
{
    if (strncmp(msg->hdr.pchCommand, "ping", COMMAND_SIZE) == 0 ||
        strncmp(msg->hdr.pchCommand, "pong", COMMAND_SIZE) == 0)
        return true;

    uint64_t id = 0;
    uint8_t kind = recv_stream_kind(msg, &id);
    bool is_interactive = (id & MESH_STREAM_ID_INTERACTIVE) != 0;
    bool is_bulk_ctrl = (id & MESH_STREAM_ID_BULK_CONTROL) != 0 && recv_bulk_control(kind);
    if (!is_interactive && !is_bulk_ctrl)
        return false;

    /* Keep frames in stream order. A bulk-control WINDOW can pass DATA. */
    for (size_t i = 0; i + 1 < node->recv_msg_count; i++) {
        uint64_t earlier_id = 0;
        uint8_t earlier = recv_stream_kind(p2p_node_recv_message_at(node, i),
                                           &earlier_id);
        if (earlier && earlier_id == id &&
            !(is_bulk_ctrl && kind == MESH_STREAM_KIND_WINDOW &&
              earlier == MESH_STREAM_KIND_DATA))
            return false;
    }
    return true;
}

static struct net_message *recv_prio_at(const struct p2p_node *node, size_t index)
{
    size_t slot = node->recv_prio_head + index;
    if (slot >= node->recv_prio_cap)
        slot -= node->recv_prio_cap;
    return &node->recv_prio[slot];
}

static bool recv_grow_prio(struct p2p_node *node)
{
    size_t cap = node->recv_prio_cap ? node->recv_prio_cap * 2 : 16;
    if (cap > MAX_RECV_MESSAGES)
        cap = MAX_RECV_MESSAGES;
    struct net_message *messages = zcl_malloc(cap * sizeof(*messages), "recv_prio");
    if (!messages)
        return false;
    for (size_t i = 0; i < node->recv_prio_count; i++)
        messages[i] = *recv_prio_at(node, i);
    free(node->recv_prio);
    node->recv_prio = messages;
    node->recv_prio_head = 0;
    node->recv_prio_cap = cap;
    return true;
}

static void recv_trim_prio(struct p2p_node *node)
{
    if (node->recv_prio_count == 0 && node->recv_prio_cap > 64) {
        free(node->recv_prio);
        node->recv_prio = NULL;
        node->recv_prio_cap = 0;
        node->recv_prio_head = 0;
    }
}

bool p2p_node_prioritize_received(struct p2p_node *node, struct net_message *msg)
{
    /* Keep earlier handshake and transport negotiation in wire order. */
    if (recv_is_handshake_command(msg)) {
        node->recv_handshake_queued++;
        return true;
    }
    if (node->state < PEER_HANDSHAKE_COMPLETE || node->recv_handshake_queued > 0)
        return true;
    if (!recv_should_prioritize(node, msg))
        return true;
    if (node->recv_prio_count == node->recv_prio_cap && !recv_grow_prio(node))
        return false;
    *recv_prio_at(node, node->recv_prio_count++) = *msg;
    if (--node->recv_msg_count == 0)
        node->recv_msg_head = 0;
    return true;
}

void p2p_node_clear_recv_messages(struct p2p_node *node)
{
    for (size_t i = 0; i < node->recv_msg_count; i++)
        net_message_free(p2p_node_recv_message_at(node, i));
    for (size_t i = 0; i < node->recv_prio_count; i++)
        net_message_free(recv_prio_at(node, i));
    node->recv_msg_head = node->recv_msg_count = 0;
    node->recv_handshake_queued = 0;
    node->recv_prio_head = node->recv_prio_count = 0;
    node->recv_prio_streak = 0;
    recv_trim_prio(node);
}

/* A fairness turn can pass independent priority frames. A same-stream
 * OPEN or feature must still precede its DATA. A WINDOW can commute
 * with DATA but must stay before a later CLOSE. */
static bool recv_bulk_unblocked(const struct p2p_node *node,
                                const struct net_message *bulk)
{
    uint64_t id = 0;
    uint8_t kind = recv_stream_kind(bulk, &id);
    if (!(id & (MESH_STREAM_ID_BULK_CONTROL | MESH_STREAM_ID_INTERACTIVE)))
        return true;
    for (size_t i = 0; i < node->recv_prio_count; i++) {
        uint64_t prio_id = 0;
        uint8_t prio = recv_stream_kind(recv_prio_at(node, i), &prio_id);
        bool is_bulk_ctrl = (id & MESH_STREAM_ID_BULK_CONTROL) != 0;
        if (prio && prio_id == id &&
            !(is_bulk_ctrl && prio == MESH_STREAM_KIND_WINDOW && kind == MESH_STREAM_KIND_DATA))
            return false;
    }
    return true;
}

static void recv_pop_bulk(struct p2p_node *node, const struct net_message *msg)
{
    if (node->recv_handshake_queued > 0 && recv_is_handshake_command(msg))
        node->recv_handshake_queued--;
    if (!--node->recv_msg_count || ++node->recv_msg_head == node->recv_msg_cap)
        node->recv_msg_head = 0;
    node->recv_prio_streak = 0;
}

bool p2p_node_pop_complete_message(struct p2p_node *node, struct net_message *msg)
{
    enum { RECV_PRIORITY_BURST = 3 };
    zcl_mutex_lock(&node->cs_recv);
    const struct net_message *bulk = node->recv_msg_count
        ? p2p_node_recv_message_at(node, 0) : NULL;
    bool bulk_ready = bulk && net_message_complete(bulk);
    bool was_full = p2p_node_recv_queue_count(node) >= MAX_RECV_MESSAGES;
    if (node->recv_prio_count &&
        (node->recv_prio_streak < RECV_PRIORITY_BURST ||
         !bulk_ready || !recv_bulk_unblocked(node, bulk))) {
        *msg = *recv_prio_at(node, 0);
        if (!--node->recv_prio_count || ++node->recv_prio_head == node->recv_prio_cap)
            node->recv_prio_head = 0;
        recv_trim_prio(node);
        if (node->recv_prio_streak < RECV_PRIORITY_BURST)
            node->recv_prio_streak++;
    } else if (bulk_ready) {
        *msg = *bulk;
        recv_pop_bulk(node, msg);
    } else {
        zcl_mutex_unlock(&node->cs_recv);
        return false;
    }
    zcl_mutex_unlock(&node->cs_recv);
    if (was_full)
        connman_wake_socket_handler(node->owner);
    return true;
}

bool version_message_serialize(const struct version_message *v,
                               struct byte_stream *s)
{
    if (!stream_write_i32_le(s, v->protocol_version)) LOG_FAIL("p2p", "write protocol_version failed");
    if (!stream_write_u64_le(s, v->services)) LOG_FAIL("p2p", "write services failed");
    if (!stream_write_i64_le(s, v->timestamp)) LOG_FAIL("p2p", "write timestamp failed");
    if (!net_address_serialize(&v->addr_recv, s, false)) LOG_FAIL("p2p", "serialize addr_recv failed");
    if (!net_address_serialize(&v->addr_from, s, false)) LOG_FAIL("p2p", "serialize addr_from failed");
    if (!stream_write_u64_le(s, v->nonce)) LOG_FAIL("p2p", "write nonce failed");

    size_t subver_len = strlen(v->sub_version);
    if (!stream_write_compact_size(s, subver_len)) LOG_FAIL("p2p", "write subver_len failed");
    if (subver_len > 0) {
        if (!stream_write_bytes(s, (const unsigned char *)v->sub_version,
                                subver_len))
            LOG_FAIL("p2p", "write sub_version failed");
    }

    if (!stream_write_i32_le(s, v->start_height)) LOG_FAIL("p2p", "write start_height failed");
    uint8_t relay_byte = v->relay ? 1 : 0;
    if (!stream_write_u8(s, relay_byte)) LOG_FAIL("p2p", "write relay byte failed");
    return true;
}

bool version_message_deserialize(struct version_message *v,
                                 struct byte_stream *s)
{
    if (!stream_read_i32_le(s, &v->protocol_version)) LOG_FAIL("p2p", "read protocol_version failed");
    if (!stream_read_u64_le(s, &v->services)) LOG_FAIL("p2p", "read services failed");
    if (!stream_read_i64_le(s, &v->timestamp)) LOG_FAIL("p2p", "read timestamp failed");
    if (!net_address_deserialize(&v->addr_recv, s, false)) LOG_FAIL("p2p", "deserialize addr_recv failed");
    if (!net_address_deserialize(&v->addr_from, s, false)) LOG_FAIL("p2p", "deserialize addr_from failed");
    if (!stream_read_u64_le(s, &v->nonce)) LOG_FAIL("p2p", "read nonce failed");

    uint64_t subver_len;
    if (!stream_read_compact_size(s, &subver_len)) LOG_FAIL("p2p", "read subver_len failed");
    if (subver_len >= MAX_SUBVER_LENGTH) LOG_FAIL("p2p", "subver_len %llu >= MAX_SUBVER_LENGTH", (unsigned long long)subver_len);
    if (subver_len > 0) {
        if (!stream_read_bytes(s, (unsigned char *)v->sub_version, subver_len))
            LOG_FAIL("p2p", "read sub_version failed");
    }
    v->sub_version[subver_len] = '\0';

    if (!stream_read_i32_le(s, &v->start_height)) LOG_FAIL("p2p", "read start_height failed");

    if (s->read_pos < s->size) {
        uint8_t relay_byte;
        if (!stream_read_u8(s, &relay_byte)) LOG_FAIL("p2p", "read relay byte failed");
        v->relay = relay_byte != 0;
    } else {
        v->relay = true;
    }
    return true;
}

bool getdata_blocks_serialize(struct byte_stream *s,
                              const struct uint256 *hashes,
                              size_t count)
{
    if (!s || (!hashes && count > 0))
        LOG_FAIL("p2p", "getdata_blocks: null stream or hashes with count=%zu", count);
    if (!stream_write_compact_size(s, (uint64_t)count))
        LOG_FAIL("p2p", "getdata_blocks: write count failed");

    for (size_t i = 0; i < count; i++) {
        struct inv_item inv;
        inv_item_init_typed(&inv, MSG_BLOCK, &hashes[i]);
        if (!inv_item_serialize(&inv, s))
            LOG_FAIL("p2p", "getdata_blocks: serialize inv %zu failed", i);
    }

    return true;
}

bool getheaders_serialize(struct byte_stream *s,
                          const struct block_locator *locator,
                          const struct uint256 *stop_hash)
{
    struct uint256 zero;

    if (!s || !locator)
        LOG_FAIL("p2p", "getheaders: null stream or locator");
    if (!block_locator_serialize(locator, s))
        LOG_FAIL("p2p", "getheaders: serialize block_locator failed");

    if (!stop_hash) {
        uint256_set_null(&zero);
        stop_hash = &zero;
    }
    return stream_write_bytes(s, stop_hash->data, 32);
}
