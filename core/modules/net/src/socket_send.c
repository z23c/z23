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
    return written;
}

void socket_send_data(struct p2p_node *node)
{
    (void)socket_send_data_budget(node, SIZE_MAX);
}
