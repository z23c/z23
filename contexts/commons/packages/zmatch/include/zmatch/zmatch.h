/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMATCH_H
#define ZMATCH_H

#include <stdint.h>

struct zmt_ticket {
    uint32_t ticket_id;
    uint32_t mmr;
    uint32_t party_size; /* 1..4 */
    uint32_t region_mask;
    uint32_t max_rtt_ms;
    uint64_t enqueue_s;
    uint16_t region_rtt_ms[8];
};

struct zmt_cfg {
    uint32_t team_count; /* 2..4 */
    uint32_t team_size;  /* 1..8 */
    uint32_t base_mmr_window;
    uint32_t mmr_expand_per_s;
    uint32_t max_mmr_window;
    uint32_t max_wait_s;
};

struct zmt_match {
    uint32_t region_idx;
    uint32_t max_pair_rtt_ms;
    uint32_t mmr_spread;
    uint32_t team_mmr_delta;
    uint32_t ticket_count;
    uint32_t ticket_ids[32];
    uint8_t team_assignments[32]; /* Zero-based, parallel to ticket_ids */
};

struct zmt_queue {
    struct zmt_ticket *tickets;
    uint32_t cap;
    uint32_t count;
    struct zmt_cfg cfg;
};

bool zmt_queue_init(struct zmt_queue *q, const struct zmt_cfg *cfg,
                    struct zmt_ticket *tickets, uint32_t cap);
bool zmt_queue_enqueue(struct zmt_queue *q, const struct zmt_ticket *ticket);
bool zmt_queue_cancel(struct zmt_queue *q, uint32_t ticket_id);
bool zmt_queue_expire(struct zmt_queue *q, uint64_t now_s, uint32_t *out_expired_ids,
                      uint32_t out_cap, uint32_t *out_expired_count);
bool zmt_queue_matchmake(struct zmt_queue *q, uint64_t now_s,
                         struct zmt_match *out_match, bool *out_found);

#endif
