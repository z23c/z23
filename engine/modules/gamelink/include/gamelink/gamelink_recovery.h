/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: datagram recovery, path MTU discovery and delivery interfaces. */
#ifndef ZCL_GAMELINK_RECOVERY_H
#define ZCL_GAMELINK_RECOVERY_H

#include "gamelink/gamelink.h"

#define GAMELINK_SENT_HISTORY 2048u
#define GAMELINK_GRANULARITY_US UINT64_C(1000)
#define GAMELINK_INITIAL_RTT_US UINT64_C(333000)
#define GAMELINK_PACING_BURST 3u
#define GAMELINK_ACK_DELAY_UNKNOWN UINT64_MAX

/* The owner supplies an exact-grant port. A successful open pins the
 * authority through close, which releases all remaining reservations.
 * An empty port is for standalone channels with only their local limits. */
struct gamelink_buffer_ops {
    bool (*open)(uint64_t peer_id, void **ctx);
    bool (*reserve)(void *ctx, bool interactive, size_t bytes);
    void (*release)(void *ctx, bool interactive, size_t bytes);
    void (*close)(void *ctx);
};

struct gamelink_buffer_port {
    struct gamelink_buffer_ops ops;
    void *ctx;
};

static inline bool gamelink_buffer_reserve(const struct gamelink_buffer_port *port,
    bool interactive, size_t bytes)
{
    return !bytes || !port->ops.reserve || port->ops.reserve(port->ctx, interactive, bytes);
}

static inline void gamelink_buffer_release(const struct gamelink_buffer_port *port,
    bool interactive, size_t bytes)
{
    if (bytes && port->ops.release)
        port->ops.release(port->ctx, interactive, bytes);
}

struct gamelink_rtt {
    uint64_t min_rtt, smoothed_rtt, rttvar, latest_rtt, max_ack_delay;
    bool sampled;
};

enum gamelink_sent_state {
    GAMELINK_SENT_EMPTY, GAMELINK_SENT_PENDING, GAMELINK_SENT_NON_ELICITING,
    GAMELINK_SENT_ACKED,
    GAMELINK_SENT_LOST
};

struct gamelink_sent_packet {
    uint64_t number, sent_us, frame_id;
    uint32_t generation;
    uint16_t wire_bytes;
    enum gamelink_sent_state state;
    bool eliciting, pmtu_probe, interactive, early_gap;
};

struct gamelink_recovery {
    struct gamelink_rtt rtt;
    struct gamelink_sent_packet sent[GAMELINK_SENT_HISTORY];
    uint64_t committed[GAMELINK_SENT_HISTORY]; /* recent successful PN + 1 */
    uint64_t largest_sent, largest_acked, recovery_start, first_sample_us;
    uint64_t last_eliciting_us, loss_time_us;
    uint64_t cwnd, ssthresh, in_flight, avoidance_credit;
    uint64_t departure_us, pacing_cap;
    uint32_t generation;
    uint16_t mtu;
    uint8_t pto_count, burst, reorder_acks_left;
    bool sent_any, acked_any, recovering;
};

typedef void (*gamelink_recovery_event_fn)(void *user,
    const struct gamelink_sent_packet *packet);

void gamelink_rtt_sample(struct gamelink_rtt *rtt, uint64_t latest_us,
                         uint64_t ack_delay_us);
void gamelink_recovery_init(struct gamelink_recovery *r, uint32_t generation,
                            uint16_t mtu, uint64_t max_ack_delay_us,
                            uint64_t pacing_cap);
const struct gamelink_sent_packet *gamelink_recovery_find(
    const struct gamelink_recovery *r, uint64_t pn);
bool gamelink_recovery_can_send(const struct gamelink_recovery *r, uint64_t pn,
    uint64_t now_us, uint16_t bytes, bool eliciting, bool pto_probe);
void gamelink_recovery_sent(struct gamelink_recovery *r, uint64_t pn,
    uint64_t now_us, uint16_t bytes, bool eliciting, bool pmtu_probe,
    uint64_t frame_id);
void gamelink_recovery_ack(struct gamelink_recovery *r,
    const struct gamelink_ack_range *ranges, size_t count, uint64_t now_us,
    uint64_t ack_delay_us, gamelink_recovery_event_fn acked,
    gamelink_recovery_event_fn lost, void *user);
void gamelink_recovery_detect(struct gamelink_recovery *r, uint64_t now_us,
                              gamelink_recovery_event_fn lost, void *user);
uint64_t gamelink_recovery_pto(const struct gamelink_recovery *r);
bool gamelink_recovery_pto_due(const struct gamelink_recovery *r, uint64_t now_us);
void gamelink_recovery_pto_sent(struct gamelink_recovery *r);
uint64_t gamelink_recovery_rate(const struct gamelink_recovery *r);

enum gamelink_pmtu_state {
    GAMELINK_PMTU_BASE, GAMELINK_PMTU_SEARCHING, GAMELINK_PMTU_SEARCH_COMPLETE,
    GAMELINK_PMTU_BLACKHOLE, GAMELINK_PMTU_ERROR
};

struct gamelink_pmtu {
    enum gamelink_pmtu_state state;
    uint64_t probe_id, due_us;
    uint32_t generation;
    uint16_t base, limit, ceiling, upper, target;
    uint8_t attempts;
    bool pending;
};

void gamelink_pmtu_init(struct gamelink_pmtu *p, uint32_t generation, uint16_t ceiling);
uint16_t gamelink_pmtu_next(struct gamelink_pmtu *p, uint64_t now_us);
void gamelink_pmtu_sent(struct gamelink_pmtu *p, uint64_t now_us);
bool gamelink_pmtu_confirm(struct gamelink_pmtu *p, uint32_t generation,
    uint64_t id, uint16_t size, uint64_t now_us);
void gamelink_pmtu_emsgsize(struct gamelink_pmtu *p, uint16_t size, uint64_t now_us);
void gamelink_pmtu_blackhole(struct gamelink_pmtu *p, uint64_t now_us);

enum gamelink_fec_mode {
    GAMELINK_FEC_NONE, GAMELINK_FEC_XOR_4_1, GAMELINK_FEC_RS_8_2
};

struct gamelink_fec_policy {
    uint32_t loss_ppm;
    uint8_t mode;
};

enum directlink_delivery {
    DIRECTLINK_ONE_SHOT, DIRECTLINK_UNTIL_DEADLINE, DIRECTLINK_RELIABLE_CONTROL
};

#define GAMELINK_DELIVERY_SLOTS 32u
#define GAMELINK_DELIVERY_BULK 1u
#define GAMELINK_DELIVERY_INTERACTIVE 2u

static inline unsigned gamelink_delivery_class(enum directlink_delivery kind)
{
    return kind == DIRECTLINK_RELIABLE_CONTROL ? GAMELINK_DELIVERY_INTERACTIVE
                                               : GAMELINK_DELIVERY_BULK;
}

struct gamelink_delivery_frame {
    uint64_t id, last_packet;
    int64_t deadline_us;
    size_t len;
    enum directlink_delivery kind;
    bool high_priority, waiting;
    uint8_t *payload;
};

struct gamelink_delivery_queue {
    uint64_t next_id;
    struct gamelink_buffer_port budget;
    struct gamelink_delivery_frame frames[GAMELINK_DELIVERY_SLOTS];
};

bool gamelink_delivery_push(struct gamelink_delivery_queue *queue,
    const uint8_t *payload, size_t len, enum directlink_delivery kind,
    int64_t deadline_us, bool high_priority);
struct gamelink_delivery_frame *gamelink_delivery_find(
    struct gamelink_delivery_queue *queue, uint64_t id);
struct gamelink_delivery_frame *gamelink_delivery_next(
    struct gamelink_delivery_queue *queue, uint64_t now_us, size_t max_payload,
    bool pto, bool have_anchor, unsigned blocked_classes, uint64_t *expired);
void gamelink_delivery_clear(struct gamelink_delivery_queue *queue,
    struct gamelink_delivery_frame *frame);
bool gamelink_delivery_expired(const struct gamelink_delivery_frame *frame, uint64_t now_us);

struct gamelink_delivery_window {
    uint64_t highest, bits[4];
    bool initialized;
};

unsigned gamelink_fec_sources(enum gamelink_fec_mode mode);
unsigned gamelink_fec_total(enum gamelink_fec_mode mode);
uint8_t gamelink_gf256_mul(uint8_t a, uint8_t b);
bool gamelink_fec_encode(enum gamelink_fec_mode mode, uint8_t *shards[10],
                          size_t shard_len);
bool gamelink_fec_recover(enum gamelink_fec_mode mode, uint8_t *shards[10],
                           uint16_t present, size_t shard_len);
void gamelink_fec_observe(struct gamelink_fec_policy *policy, bool lost);
enum gamelink_fec_mode gamelink_fec_select(const struct gamelink_fec_policy *policy,
    bool high_priority, int64_t now_us, int64_t deadline_us, int64_t rtt_us);
bool gamelink_delivery_eligible(int64_t now_us, int64_t deadline_us, int64_t rtt_us);
bool gamelink_delivery_accept(struct gamelink_delivery_window *window,
    uint64_t id, int64_t now_us, int64_t deadline_us);

#endif
