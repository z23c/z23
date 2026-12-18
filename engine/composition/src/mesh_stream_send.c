/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Outbound ZSTRM frame encoding and transport writes. */

#include "mesh_stream_internal.h"
#include "boot_mesh_status_internal.h"
#include "services/p2p_node_noise.h"

#include "base/serialize_le.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "util/log_macros.h"

#include <string.h>

/* Frame header bounds. OPEN is the widest: id, credit, name length, the
 * name itself, and the payload length. */
#define STREAM_HDR_MAX                                              \
    (MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 4u + 1u +             \
     MESH_STREAM_SERVICE_NAME_MAX + 2u)

/* Write the ZSTRM header and payload without a frame-sized copy. */
static bool stream_write_frame(struct msg_processor *mp, struct p2p_node *node,
                               const uint8_t *header, size_t header_len,
                               const uint8_t *payload, size_t payload_len,
                               bool bulk)
{
    if (!mp || !mp->params || !node)
        LOG_FAIL("net.mesh_stream", "send: composition incomplete");
    if (header_len > MESH_STREAM_FRAME_MAX ||
        payload_len > MESH_STREAM_FRAME_MAX - header_len)
        LOG_FAIL("net.mesh_stream", "send: header %zu and payload %zu exceed the frame bound",
                 header_len, payload_len);
    size_t frame_len = header_len + payload_len;
    if (!p2p_node_begin_message_sized(node, "zpkgswm", mp->params->pchMessageStart,
                                      frame_len))
        LOG_FAIL("net.mesh_stream", "begin_message failed for peer %lld",
                 (long long)node->id);
    p2p_node_write_message_data(node, header, header_len);
    if (payload_len)
        p2p_node_write_message_data(node, payload, payload_len);
    bool queued;
    if (header_len >= MESH_STREAM_FRAME_PREFIX_LEN + 9u &&
        header[MESH_STREAM_FRAME_PREFIX_LEN] == MESH_STREAM_KIND_CLOSE) {
        uint64_t id = zcl_read_u64_le(header + MESH_STREAM_FRAME_PREFIX_LEN + 1u);
        queued = p2p_node_end_stream_close(node, id);
    } else if (bulk) {
        uint64_t id = zcl_read_u64_le(header + MESH_STREAM_FRAME_PREFIX_LEN + 1u);
        queued = p2p_node_end_bulk_message(node, id);
    } else {
        queued = p2p_node_end_message(node);
    }
    if (!queued)
        LOG_FAIL("net.mesh_stream", "end_message failed for peer %lld",
                 (long long)node->id);
    return true;
}

static size_t stream_put_prefix(uint8_t *out, uint8_t kind, uint64_t id)
{
    memcpy(out, MESH_STREAM_FRAME_PREFIX, MESH_STREAM_FRAME_PREFIX_LEN);
    out[MESH_STREAM_FRAME_PREFIX_LEN] = kind;
    zcl_write_u64_le(out + MESH_STREAM_FRAME_PREFIX_LEN + 1u, id);
    return MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u;
}

static bool stream_write_bound_frame(
    struct msg_processor *mp, struct p2p_node *node, const uint8_t *header,
    size_t header_len, const uint8_t *payload, size_t payload_len,
    const struct noise_transport_snapshot *expected)
{
    struct noise_transport_snapshot now;
    return p2p_node_noise_snapshot(node, &now) &&
           mesh_stream_same_session(&now, expected) &&
           stream_write_frame(mp, node, header, header_len, payload, payload_len, false);
}

bool mesh_stream_send_open(
    struct msg_processor *mp, struct p2p_node *node, uint64_t id,
    const char *name, uint32_t initial_window, const uint8_t *payload,
    size_t payload_len, const struct noise_transport_snapshot *expected)
{
    uint8_t header[STREAM_HDR_MAX];
    size_t n = stream_put_prefix(header, MESH_STREAM_KIND_OPEN, id);
    zcl_write_u32_le(header + n, initial_window);
    n += 4u;
    size_t name_len = strlen(name);
    header[n++] = (uint8_t)name_len;
    memcpy(header + n, name, name_len);
    n += name_len;
    zcl_write_u16_le(header + n, (uint16_t)payload_len);
    n += 2u;
    return stream_write_bound_frame(mp, node, header, n, payload, payload_len,
                                    expected);
}

bool mesh_stream_send_data(
    struct msg_processor *mp, struct p2p_node *node, uint64_t id,
    const uint8_t *payload, size_t payload_len, bool bulk,
    const struct noise_transport_snapshot *expected,
    struct stream_data_authority *authority)
{
    uint8_t header[STREAM_HDR_MAX];
    size_t n = stream_put_prefix(header, MESH_STREAM_KIND_DATA, id);
    zcl_write_u16_le(header + n, (uint16_t)payload_len);
    n += 2u;

    if (expected) {
        struct noise_transport_snapshot now;
        if (atomic_load(&node->disconnect) ||
            atomic_load(&node->state) < PEER_HANDSHAKE_COMPLETE ||
            !p2p_node_noise_snapshot(node, &now) ||
            !mesh_stream_same_session(&now, expected))
            return false;
    }

    /* Pairing admits DATA under cs_send after waiting for the queue. The
     * builder recursively takes cs_send; pairing only takes the DB mutex.
     * The stream's I/O pin defers any concurrent CLOSE until send returns. */
    zcl_mutex_lock(&node->cs_send);
    authority->refused = authority->paired &&
                         !mesh_stream_data_pairing_current(authority);
    bool sent = !authority->refused &&
                !atomic_load_explicit(authority->ended, memory_order_acquire) &&
                stream_write_frame(mp, node, header, n, payload, payload_len, bulk);
    zcl_mutex_unlock(&node->cs_send);
    return sent;
}

bool mesh_stream_send_u32(
    struct msg_processor *mp, struct p2p_node *node,
    const struct noise_transport_snapshot *snap, uint8_t kind, uint64_t id,
    uint32_t value)
{
    uint8_t header[STREAM_HDR_MAX];
    size_t n = stream_put_prefix(header, kind, id);
    zcl_write_u32_le(header + n, value);
    n += 4u;
    return stream_write_bound_frame(mp, node, header, n, NULL, 0, snap);
}

bool mesh_stream_send_close(
    struct msg_processor *mp, struct p2p_node *node, uint64_t id,
    enum mesh_stream_refusal reason, const uint8_t *payload, size_t payload_len)
{
    uint8_t header[STREAM_HDR_MAX];
    size_t n = stream_put_prefix(header, MESH_STREAM_KIND_CLOSE, id);
    header[n++] = (uint8_t)reason;
    zcl_write_u16_le(header + n, (uint16_t)payload_len);
    n += 2u;
    return stream_write_frame(mp, node, header, n, payload, payload_len, false);
}

#if defined(ZCL_TESTING) || defined(ZCL_FUZZ_SEAMS)
bool mesh_stream_test_write_frame(struct msg_processor *mp, struct p2p_node *node,
                                   const uint8_t *header, size_t header_len,
                                   const uint8_t *payload, size_t payload_len)
{
    return stream_write_frame(mp, node, header, header_len, payload, payload_len, false);
}
#endif

struct p2p_node *mesh_stream_find_peer(struct net_manager *nm,
                                      const struct mesh_stream *st,
                                      struct noise_transport_snapshot *snap)
{
    return boot_mesh_find_session_bound(nm, st->peer_static, st->transcript_hash,
                                        st->connection_generation, snap);
}

void mesh_stream_drop_peer(struct net_manager *nm, struct p2p_node *peer)
{
    zcl_mutex_lock(&nm->cs_nodes);
    p2p_node_release(peer);
    zcl_mutex_unlock(&nm->cs_nodes);
}

#ifdef ZCL_TESTING
static _Thread_local size_t g_hint_hits;
size_t mesh_stream_test_hint_hits(void) { return g_hint_hits; }
#endif

struct p2p_node *mesh_stream_find_hinted(struct net_manager *nm, const struct mesh_stream *st,
                                         struct mesh_peer_hint *hint,
                                         struct noise_transport_snapshot *snap)
{
    struct p2p_node *peer = boot_mesh_capture_hint(nm, hint);
    if (peer) {
        if (p2p_node_noise_snapshot(peer, snap) && stream_binds_session(st, snap)) {
#ifdef ZCL_TESTING
            g_hint_hits++;
#endif
            return peer;
        }
        mesh_stream_drop_peer(nm, peer);
    }

    /* Reordering or reconnect can invalidate either half of the hint.
     * Only the original bound session may repopulate it. */
    hint->slot_plus_one = 0;
    peer = mesh_stream_find_peer(nm, st, snap);
    if (peer) {
        zcl_mutex_lock(&nm->cs_nodes);
        for (size_t i = 0; i < nm->num_nodes; ++i) {
            if (nm->nodes[i] == peer) {
                hint->node_id = peer->id;
                hint->slot_plus_one = i + 1u;
                break;
            }
        }
        zcl_mutex_unlock(&nm->cs_nodes);
    }
    return peer;
}
