/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: private state and helpers shared by the DirectLink channel and sender. */

#ifndef ZCL_DIRECTLINK_CHANNEL_INTERNAL_H
#define ZCL_DIRECTLINK_CHANNEL_INTERNAL_H

#include "gamelink/directlink_channel.h"
#include "gamelink_internal.h"

#define CHANNEL_FEC_GROUPS 8u
#define CHANNEL_FEC_HEADER 11u /* type, mode, index, group ID */
#define CHANNEL_DATA_HEADER 35u /* FEC header, frame ID, deadline anchor, slack */
#define CHANNEL_PROBE_HEADER 15u /* type, probe ID, generation, wire size */

struct channel_fec_group {
    uint64_t id;
    int64_t deadline_us;
    enum gamelink_fec_mode mode;
    uint16_t present, width;
    uint8_t next;
    uint8_t shard[10][GAMELINK_V2_UDP_CEILING + 2u];
};

struct channel_fec_slot {
    uint64_t id, last_seen_us;
    struct channel_fec_group *group;
};

struct directlink_recovery {
    struct gamelink_recovery packet;
    struct gamelink_pmtu pmtu;
    struct gamelink_delivery_window delivered;
    struct gamelink_fec_policy fec_policy;
    struct directlink_recovery_config config;
    struct gamelink_delivery_queue queue;
    struct channel_fec_group *tx;
    struct channel_fec_slot rx[CHANNEL_FEC_GROUPS];
    uint64_t next_group, newest_group;
    struct gamelink_packet_event incoming;
    uint64_t anchor_pn, anchor_us, ack_since_us;
    uint64_t sending_id, ack_delay_us;
    uint8_t probe_ack[CHANNEL_PROBE_HEADER];
    uint8_t sealed[GAMELINK_V2_UDP_CEILING];
    size_t sealed_len;
    unsigned large_losses;
    bool received, have_anchor, ack_pending, probe_reply;
    bool sending_eliciting, sending_probe, sending_pto, sending_interactive, planned_send;
};

uint64_t directlink_now_us(const struct directlink_channel *ch);
bool directlink_channel_allows(const struct directlink_channel *ch);
size_t directlink_recovery_overhead(const struct directlink_channel *ch);
void directlink_sync_pmtu(struct directlink_channel *ch);
void directlink_fec_discard(struct directlink_recovery *r, struct channel_fec_group **group);
size_t directlink_write_parity(const struct channel_fec_group *g, unsigned index,
    uint8_t frame[GAMELINK_MAX_PAYLOAD]);
struct channel_fec_group *directlink_prepare_source_fec(struct directlink_channel *ch,
    const struct gamelink_delivery_frame *f, uint64_t now, size_t wire, bool pto);
void directlink_fec_source_sent(struct directlink_recovery *r, int64_t deadline_us,
    const uint8_t *wire, size_t len);
bool directlink_fec_add_source(struct channel_fec_group *g, int64_t deadline_us,
    const uint8_t *wire, size_t len);
void directlink_write_delivery(const struct directlink_recovery *r,
    const struct gamelink_delivery_frame *f, const struct channel_fec_group *g,
    unsigned index, uint8_t frame[GAMELINK_MAX_PAYLOAD]);
void directlink_delivery_sent(struct directlink_recovery *r,
    struct gamelink_delivery_frame *f, uint64_t pn);
void directlink_send_parity_batch(struct directlink_channel *ch);
void directlink_send_delivery_batch(struct directlink_channel *ch);

#endif
