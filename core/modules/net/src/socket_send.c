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
#include "net_internal.h"
#include "platform/time_compat.h"

#define BULK_SOJOURN_TARGET_NS 500000u
#define BULK_FLOOR_BYTES (2u * 65536u)
#define BULK_MAX_BYTES (2u * 1024u * 1024u)
#define BULK_SAMPLE_NS 1000000u

static uint64_t send_sojourn_locked(const struct p2p_node *node, uint64_t now_ns)
{
    if (!node->send_head || now_ns <= node->send_head->enqueued_ns)
        return 0;
    return now_ns - node->send_head->enqueued_ns;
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
    node->last_send = GetTime();
    node->send_bytes += sent;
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

static size_t socket_send_segment_batch(struct p2p_node *node, size_t budget,
                                        size_t *offered)
{
    platform_socket_send_buffer buffers[16];
    size_t count = 0;
    size_t offset = node->send_offset;
    *offered = 0;
    if (budget > 0x10000)
        budget = 0x10000;
    for (struct send_segment *segment = node->send_head;
         segment && count < sizeof(buffers) / sizeof(buffers[0]) && *offered < budget;
         segment = segment->next) {
        size_t len = segment->size - offset;
        if (len > budget - *offered)
            len = budget - *offered;
        buffers[count++] = platform_socket_send_buffer_make(segment->data + offset, len);
        *offered += len;
        offset = 0;
    }

    int sent = platform_socket_send_vector(node->socket, buffers, count);
    if (sent < 0) {
        int error = platform_socket_last_error();
        if (!platform_socket_error_would_block(error) &&
            !platform_socket_error_interrupted(error) &&
            !platform_socket_error_in_progress(error))
            p2p_node_close_socket(node);
        return 0;
    }
    return (size_t)sent;
}

size_t socket_send_data_budget(struct p2p_node *node, size_t budget)
{
    if (!node->send_head || !budget)
        return 0;
    p2p_node_update_bulk_congestion_locked(node, platform_time_monotonic_ns());
    size_t written = 0;
    while (node->send_head && written < budget) {
        size_t offered;
        size_t sent = socket_send_segment_batch(node, budget - written, &offered);
        if (sent == 0)
            break;
        socket_consume_sent_segments(node, sent);
        written += sent;
        if (sent < offered)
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
