/* Copyright (c) 2009-2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE
#include "connman_internal.h"
#include "core/utiltime.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "net_internal.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"

#include <stdlib.h>

enum {
    SOCKET_SEND_BATCH_BYTES = 4 * 64 * 1024,
    SOCKET_SEND_BATCH_FRAMES = 4,
    SOCKET_SEND_IOVECS = 16,
};

static bool p2p_node_plain_pending_locked(const struct p2p_node *node)
{
    return (node->prio_plain.head || node->bulk_plain.head) &&
           (!node->transport || node->transport->state == NOISE_ESTABLISHED);
}

/* Raw handshake flights go first. P2P frames wait for Noise establishment
 * (or legacy fallback) in the plaintext queues. Called by the reactor. */
bool p2p_node_send_pending_locked(const struct p2p_node *node)
{
    return node->send_head || p2p_node_plain_pending_locked(node);
}

/* Hard ceiling on ONE peer's queued send bytes — the backstop under the
 * advisory cap above.
 *
 * net_send_over_budget() is ADVISORY: a serve path has to remember to ask.
 * Exactly one path in the tree does (process_getdata for blocks), so every
 * other thing we serve — headers, addr, inv, snapshot chunks, block pieces
 * — appended to node->send_size unconditionally. A peer that pipelines
 * requests and then stops reading its socket therefore made us retain
 * arbitrary memory: the queue only shrinks as fast as the kernel drains it,
 * and upload is additionally throttled per peer, so it grows faster than it
 * drains for as long as the attacker keeps asking.
 *
 * This ceiling is enforced at the two places bytes actually enter the queue,
 * so no serve path can opt out of it. It is deliberately a MULTIPLE of the
 * advisory cap rather than equal to it, for two reasons:
 *
 *  - the advisory cap must still be the first thing that trips, so the
 *    paths that do consult it keep pausing politely (in protocol, the rest
 *    is served when the peer reads again) instead of being cut off; and
 *  - the headroom is what separates "serving a peer that reads slowly" from
 *    "holding memory for a peer that is not reading at all". A peer on a
 *    7200rpm box, or on a long Tor circuit, is slow — it is not a peer with
 *    2× its whole 32 MiB budget outstanding and still asking for more.
 *
 * This is a bound on RESOURCES, not on time: there is no deadline anywhere
 * in it, so an honest peer that takes as long as it likes to drain what it
 * asked for is never punished. Overridable with the same env knob that sets
 * the advisory cap. */
size_t net_send_peer_bytes_hard_cap(void)
{
    size_t cap = net_send_peer_bytes_cap();
    if (cap > SIZE_MAX / 2)
        return SIZE_MAX;
    return cap * 2;
}

static void send_segments_clear(struct send_segment **head)
{
    while (*head) {
        struct send_segment *seg = *head;
        *head = seg->next;
        send_segment_free(seg);
    }
}

void p2p_node_clear_send_locked(struct p2p_node *node)
{
    send_segments_clear(&node->send_head);
    send_segments_clear(&node->prio_plain.head);
    send_segments_clear(&node->bulk_plain.head);
    node->send_tail = NULL;
    node->prio_plain.tail = NULL;
    node->bulk_plain.tail = NULL;
    node->send_size = 0;
    node->send_offset = 0;
    node->reactor_send_oldest_ns = 0;
    node->bulk_send_paused = false;
}

static struct send_segment *p2p_node_pop_plain_locked(struct p2p_node *node)
{
    struct send_plain_queue *queue = &node->prio_plain;
    struct send_segment *prev = NULL;
    struct send_segment *seg = queue->head;
    const struct send_segment *bulk = node->bulk_plain.head;
    /* Independent control can pass a CLOSE waiting for its own DATA. */
    while (seg && bulk && bulk->bulk_sequence <= seg->bulk_sequence) {
        prev = seg;
        seg = seg->next;
    }
    if (!seg) {
        queue = &node->bulk_plain;
        prev = NULL;
        seg = queue->head;
    }
    if (!seg)
        return NULL;
    if (prev)
        prev->next = seg->next;
    else
        queue->head = seg->next;
    if (seg == queue->tail)
        queue->tail = prev;
    seg->next = NULL;
    return seg;
}

static bool socket_seal_plain(struct p2p_node *node, struct send_segment *seg,
                              size_t *size)
{
    *size = seg->plain_size;
    if (!node->transport)
        return true;
    uint8_t *wire = NULL;
    if (!noise_transport_write(node->transport, seg->data, seg->plain_size,
                               &wire, size)) {
        free(wire);
        (void)p2p_node_request_disconnect(
            node, P2P_DISCONNECT_TRANSPORT_ERROR,
            P2P_DISCONNECT_SOURCE_SOCKET, node->endpoint_generation);
        LOG_FAIL("net", "Noise queued send failed for node id=%d", (int)node->id);
    }
    free(seg->data);
    seg->data = wire;
    return true;
}

static bool p2p_node_seal_plain_locked(struct p2p_node *node,
                                       struct send_segment *seg)
{
    size_t size;
    if (!socket_seal_plain(node, seg, &size)) {
        node->send_size -= seg->size;
        send_segment_free(seg);
        return false;
    }
    /* Negotiation or plaintext fallback can reduce the wire reservation. */
    node->send_size -= seg->size - size;
    if (!size) {
        /* During handback an unfinished handshake can buffer the frame. */
        send_segment_free(seg);
        if (send_queue_would_exceed_hard_cap(node, 0)) {
            (void)p2p_node_request_disconnect(
                node, P2P_DISCONNECT_RESOURCE_LIMIT,
                P2P_DISCONNECT_SOURCE_RESOURCE_GOVERNOR, node->endpoint_generation);
            return false;
        }
        return true;
    }
    send_segment_reduce_size(seg, size);
    seg->plain_size = 0;
    if (node->send_tail)
        node->send_tail->next = seg;
    else
        node->send_head = seg;
    node->send_tail = seg;
    return true;
}

bool p2p_node_drain_plain_locked(struct p2p_node *node)
{
    while (!node->disconnect) {
        struct send_segment *seg = p2p_node_pop_plain_locked(node);
        if (!seg)
            return true;
        if (!p2p_node_seal_plain_locked(node, seg))
            break;
    }
    p2p_node_clear_send_locked(node);
    return false;
}

#define BULK_SOJOURN_TARGET_NS 500000u
#define BULK_FLOOR_BYTES (2u * 65536u)
#define BULK_MAX_BYTES (2u * 1024u * 1024u)
#define BULK_SAMPLE_NS 1000000u

static uint64_t send_sojourn_locked(const struct p2p_node *node, uint64_t now_ns)
{
    const struct send_segment *heads[] = {
        node->send_head, node->prio_plain.head, node->bulk_plain.head,
    };
    uint64_t oldest = node->reactor_send_oldest_ns
                    ? node->reactor_send_oldest_ns : now_ns;
    for (size_t i = 0; i < sizeof(heads) / sizeof(heads[0]); i++) {
        if (heads[i] && heads[i]->enqueued_ns < oldest)
            oldest = heads[i]->enqueued_ns;
    }
    return now_ns - oldest;
}

static bool bulk_send_congested_locked(const struct p2p_node *node, uint64_t now_ns)
{
    size_t queued = node->send_size - node->send_offset;
    if (queued < BULK_FLOOR_BYTES)
        return false;
    return queued >= node->bulk_hi_bytes ||
           (queued >= node->bulk_lo_bytes &&
            (node->bulk_send_paused ||
             send_sojourn_locked(node, now_ns) >= BULK_SOJOURN_TARGET_NS));
}

bool p2p_node_bulk_send_congested(struct p2p_node *node)
{
    zcl_mutex_lock(&node->cs_send);
    bool congested = bulk_send_congested_locked(node, platform_time_monotonic_ns());
    zcl_mutex_unlock(&node->cs_send);
    return congested;
}

uint64_t p2p_node_send_sojourn_ns(struct p2p_node *node)
{
    zcl_mutex_lock(&node->cs_send);
    uint64_t sojourn = send_sojourn_locked(node, platform_time_monotonic_ns());
    zcl_mutex_unlock(&node->cs_send);
    return sojourn;
}

void p2p_node_update_bulk_congestion_locked(struct p2p_node *node, uint64_t now_ns)
{
    if (!node->bulk_hi_bytes) {
        node->bulk_hi_bytes = BULK_FLOOR_BYTES;
        node->bulk_lo_bytes = BULK_FLOOR_BYTES;
    }
    node->bulk_send_paused = bulk_send_congested_locked(node, now_ns);
}

static void p2p_node_note_send_drain_locked(struct p2p_node *node, size_t sent)
{
    uint64_t now_ns = platform_time_monotonic_ns();
    uint64_t elapsed = now_ns >= node->drain_sample_start_ns
                       ? now_ns - node->drain_sample_start_ns : 0;
    node->drain_sample_bytes += sent;
    if (elapsed >= BULK_SAMPLE_NS) {
        /* Cap the sample at the rate that saturates the high watermark. */
        uint64_t rate = node->drain_sample_bytes * 1000000000ULL / elapsed;
        uint64_t rate_cap = BULK_MAX_BYTES * (1000000000ULL / BULK_SOJOURN_TARGET_NS);
        if (rate > rate_cap)
            rate = rate_cap;
        node->drain_rate_Bps = node->drain_rate_Bps
                               ? (7 * node->drain_rate_Bps + rate) / 8 : rate;
        size_t high = (size_t)(node->drain_rate_Bps /
                              (1000000000ULL / BULK_SOJOURN_TARGET_NS));
        node->bulk_hi_bytes = high > BULK_FLOOR_BYTES ? high : BULK_FLOOR_BYTES;
        size_t low = node->bulk_hi_bytes / 2;
        node->bulk_lo_bytes = low > BULK_FLOOR_BYTES ? low : BULK_FLOOR_BYTES;
        node->drain_sample_start_ns = now_ns;
        node->drain_sample_bytes = 0;
    }
    p2p_node_update_bulk_congestion_locked(node, now_ns);
}

static void socket_consume_sent_segments(struct p2p_node *node, size_t sent)
{
    atomic_store_explicit(&node->last_send, GetTime(), memory_order_relaxed);
    atomic_fetch_add_explicit(&node->send_bytes, sent, memory_order_relaxed);
    node->send_offset += sent;
    while (node->send_head && node->send_offset >= node->send_head->size) {
        struct send_segment *segment = node->send_head;
        node->send_head = segment->next;
        node->send_size -= segment->size;
        node->send_offset -= segment->size;
        send_segment_free(segment);
    }
    if (!node->send_head)
        node->send_tail = NULL;
}

static int socket_send_vectors(struct connman *owner, zcl_socket_t fd,
                               platform_socket_send_buffer *buffers, size_t count)
{
#ifdef ZCL_TESTING
    if (owner && owner->socket_send_vector_for_test) {
        const struct connman_test_send_vectors vectors = {buffers, count};
        return owner->socket_send_vector_for_test(owner, fd, &vectors);
    }
#else
    (void)owner;
#endif
    return platform_socket_send_vector(fd, buffers, count);
}

static int socket_send_segment_batch(struct connman *owner, zcl_socket_t fd,
                                      const struct send_segment *head,
                                      size_t offset, size_t budget, size_t *offered)
{
    platform_socket_send_buffer buffers[SOCKET_SEND_IOVECS];
    size_t count = 0;
    *offered = 0;
    if (budget > SOCKET_SEND_BATCH_BYTES)
        budget = SOCKET_SEND_BATCH_BYTES;
    for (const struct send_segment *segment = head;
         segment && count < sizeof(buffers) / sizeof(buffers[0]) && *offered < budget;
         segment = segment->next) {
        size_t len = segment->size - offset;
        if (len > budget - *offered)
            len = budget - *offered;
        buffers[count++] = platform_socket_send_buffer_make(segment->data + offset, len);
        *offered += len;
        offset = 0;
    }

    int sent = socket_send_vectors(owner, fd, buffers, count);
    if (sent < 0) {
        int error = platform_socket_last_error();
        if (!platform_socket_error_would_block(error) &&
            !platform_socket_error_interrupted(error) &&
            !platform_socket_error_in_progress(error))
            return -1;
        return 0;
    }
    return sent;
}

size_t socket_send_data_budget(struct p2p_node *node, size_t budget)
{
    if (!node->send_head || !budget)
        return 0;
    p2p_node_update_bulk_congestion_locked(node, platform_time_monotonic_ns());
    size_t written = 0;
    while (node->send_head && written < budget) {
        size_t offered;
        int sent = socket_send_segment_batch(NULL, node->socket, node->send_head,
                                              node->send_offset, budget - written, &offered);
        if (sent < 0)
            p2p_node_close_socket(node);
        if (sent <= 0)
            break;
        socket_consume_sent_segments(node, (size_t)sent);
        written += (size_t)sent;
        if ((size_t)sent < offered)
            break;
    }
    if (written)
        p2p_node_note_send_drain_locked(node, written);
    return written;
}

void socket_send_data(struct p2p_node *node)
{
    (void)socket_send_data_budget(node, SIZE_MAX);
}

/* Reservations stay in send_size until the socket turn commits. */
struct reactor_send_batch socket_take_send_batch(struct p2p_node *node,
                                                  size_t budget)
{
    struct reactor_send_batch batch = {
        .head = node->send_head, .tail = node->send_tail, .offset = node->send_offset,
    };
    uint64_t now_ns = platform_time_monotonic_ns();
    p2p_node_update_bulk_congestion_locked(node, now_ns);
    node->reactor_send_oldest_ns = now_ns - send_sojourn_locked(node, now_ns);
    size_t queued = 0, offset = node->send_offset;
    unsigned int count = 0;
    for (const struct send_segment *seg = node->send_head;
         seg && count < SOCKET_SEND_IOVECS && queued < budget;
         seg = seg->next, count++) {
        queued += seg->size - offset;
        offset = 0;
    }
    struct send_segment **next = &batch.plain;
    for (unsigned int i = 0; i < SOCKET_SEND_BATCH_FRAMES && count < SOCKET_SEND_IOVECS &&
         queued < budget && p2p_node_plain_pending_locked(node); i++, count++) {
        struct send_segment *seg = p2p_node_pop_plain_locked(node);
        *next = seg;
        next = &seg->next;
        queued += seg->size;
    }
    node->send_head = node->send_tail = NULL;
    return batch;
}

void socket_seal_send_batch(struct p2p_node *node, struct reactor_send_batch *batch)
{
    while (batch->plain) {
        struct send_segment *seg = batch->plain;
        batch->plain = seg->next;
        seg->next = NULL;
        size_t size;
        if (!node->disconnect && socket_seal_plain(node, seg, &size) && size) {
            /* A noiserec ACK or plaintext fallback can reduce the reservation. */
            batch->released += seg->size - size;
            send_segment_reduce_size(seg, size);
            seg->plain_size = 0;
            if (batch->tail)
                batch->tail->next = seg;
            else
                batch->head = seg;
            batch->tail = seg;
        } else {
            batch->released += seg->size;
            send_segment_free(seg);
        }
    }
}

void socket_write_send_batch(struct connman *owner, struct reactor_send_batch *batch,
                              zcl_socket_t fd, size_t budget)
{
    const struct send_segment *head = batch->head;
    size_t offset = batch->offset;
    while (head && batch->written < budget) {
        size_t offered;
        int sent = socket_send_segment_batch(owner, fd, head, offset, budget - batch->written,
                                              &offered);
        if (sent <= 0) {
            batch->io_error = sent < 0;
            break;
        }
        batch->written += (size_t)sent;
        if ((size_t)sent < offered)
            break;
        offset += (size_t)sent;
        while (head && offset >= head->size) {
            offset -= head->size;
            head = head->next;
        }
    }
}

void socket_commit_send_batch(struct p2p_node *node,
                               struct reactor_send_batch *batch)
{
    node->reactor_send_oldest_ns = 0;
    node->send_size -= batch->released;
    if (batch->tail) {
        batch->tail->next = node->send_head;
        node->send_head = batch->head;
        if (!node->send_tail)
            node->send_tail = batch->tail;
    }
    if (batch->written) {
        socket_consume_sent_segments(node, batch->written);
        p2p_node_note_send_drain_locked(node, batch->written);
    }
    if (batch->io_error)
        (void)p2p_node_request_disconnect(
            node, P2P_DISCONNECT_IO_ERROR, P2P_DISCONNECT_SOURCE_SOCKET,
            node->endpoint_generation);
    if (node->disconnect)
        p2p_node_clear_send_locked(node);
}
