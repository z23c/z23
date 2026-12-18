/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: The push's sending round as its two files share it: the queue
 * entry, the per-peer table a round builds and the steps that judge, batch
 * and hold a post, shared across boot_fleet_board_push.c and
 * boot_fleet_board_push_fanout.c, with the fan-out walk in the latter. Nothing
 * outside the push half includes this. */

#ifndef ZCL_BOOT_FLEET_BOARD_PUSH_ROUND_INTERNAL_H
#define ZCL_BOOT_FLEET_BOARD_PUSH_ROUND_INTERNAL_H

#include "boot_fleet_board_authority_internal.h"
#include "config/boot_fleet_board.h"
#include "models/mesh_pairing.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_svc_ctx;
struct db_fleet_board_post;
struct node_db;
struct noise_transport_snapshot;

/* Results a sending step returns beyond the skip reasons. */
#define PUSH_OK ((int)FLEET_BOARD_PUSH_SKIPS)
#define PUSH_HOLD ((int)FLEET_BOARD_PUSH_SKIPS + 1)
#define PUSH_UNASKED ((int)FLEET_BOARD_PUSH_SKIPS + 2)

/* One post id waiting for the tick, with the post it answers or the box the
 * local caller's hint named (the hint lives here and nowhere else). */
struct push_queued {
    uint8_t id[32];
    uint8_t ref[32];
    uint8_t host[32];
    int64_t queued;
    uint64_t created_at; /* signed timestamp for latest-presence ordering */
    uint64_t enqueue_seq; /* monotonic arrival tie-breaker for equal created_at */
    bool has_to; /* `to` is the hinted addressee's board key; ref unused */
    uint8_t to[32];
    bool waiting; /* held once already: the peer it was meant for */
    uint8_t waiting_peer[32];
    bool roster_wait; /* fan-out held for this exact roster session */
    uint8_t waiting_transcript[32];
    uint64_t waiting_generation;
    bool retry; /* explicit one-recipient result reoffer */
    bool fanout; /* also offered to every connected peer a pull would serve */
    bool fanned; /* held by the fan-out for one peer: counted when it rides */
    bool is_presence; /* true ONLY for verified presence.v1 heartbeats */
    char presence_key[FLEET_BOARD_AGENT_MAX + 1]; /* role within `host` */
};

/* One pairing row as this round sees it. The first (newest) row of each
 * Noise key leads it: the lead holds that peer's judgment and the push being
 * built for it, so one peer gets one push however many rows it has. */
struct push_peer {
    struct db_mesh_pairing row;
    struct board_route route;
    struct db_mesh_pairing authorized;
    bool route_checked;
    char route_pairing[MESH_PAIRING_ID_HEX + 1];
    uint8_t online[32];
    struct push_peer *lead; /* this row's Noise key's newest row */
    int ready;              /* lead only: PUSH_UNASKED until judged */
    uint8_t ready_to[32];   /* lead only: the board key it was judged for */
    int fan_ready;          /* lead only: the fan-out's judgment, once */
    uint8_t fan_to[32];     /* lead only: the board key the pull would serve */
    uint8_t n;
    size_t len;
    uint8_t ids[FLEET_BOARD_PUSH_POSTS_MAX][32];
    uint8_t *frame; /* FLEET_BOARD_PUSH_MAX bytes once it holds a record */
};

struct push_round_peer_stat {
    uint8_t peer[32];
    size_t eng_batched;
    size_t pres_batched;
    size_t pres_held;
};

struct push_round_fair_sent {
    uint8_t id[32];
    uint8_t peer[32];
};

/* A round allocates its peer table and post buffers, and walks the pairing
 * rows, only when an entry needs resolving: a round whose every entry waits
 * for a push still open does neither. */
struct push_round {
    struct boot_svc_ctx *svc;
    struct node_db *store;
    int64_t now;
    bool ready;  /* the peer table and the buffers below are built */
    struct push_peer *peers;
    size_t n_peers;
    struct push_queued taken[FLEET_BOARD_PUSH_QUEUE_MAX];
    struct push_queued held[FLEET_BOARD_PUSH_QUEUE_MAX];
    size_t n_held;
    struct db_fleet_board_post *row;     /* the post being offered */
    struct db_fleet_board_post *ref_row; /* the post it answers */
    /* Connected roster-only peers the roster answer would serve, which the
     * fan-out cannot reach (they have no pairing row): counted once a round
     * for the author key in roster_host. */
    bool roster_counted;
    uint8_t roster_host[32];
    size_t roster_unpushed;
    struct push_round_peer_stat peer_stats[FLEET_BOARD_FLEET_PEERS_MAX];
    size_t n_peer_stats;
    struct push_round_fair_sent fair_sent[FLEET_BOARD_FLEET_PEERS_MAX];
    size_t n_fair_sent;
};

int board_push_link(const struct push_round *r, struct push_peer *p);
bool board_push_id_zero(const uint8_t id[32]);
int board_push_resolve(struct push_round *r, const struct push_queued *q, uint8_t to[32]);
int board_push_match(struct push_round *r, const uint8_t to[32], struct push_peer **out);

/* ── boot_fleet_board_push.c ─────────────────────────────────────────── */

/* Count `n` posts not pushed for `why`, logged rate limited.
 * Invalid reasons are ignored before any indexing or logging. */
void board_push_skip(enum fleet_board_push_skip why, uint64_t n);
/* A push to this peer is still waiting for its receipt. */
bool board_push_out_live(const uint8_t peer_static[32]);
void board_push_offer_addressed(struct push_round *r, const struct push_queued *q);
bool board_push_round_ready(struct push_round *r);
/* This session answered the push type as an older node does. */
bool board_push_session_unsupported(const uint8_t peer_static[32],
                                    const struct noise_transport_snapshot *snap);
/* ── boot_fleet_board_push_fanout.c ──────────────────────────────────── */

/* Add the round's resolved post to `p`'s push: PUSH_OK, PUSH_HOLD when the
 * push is full, PUSH_UNASKED when already batched (a no-op), or the skip
 * reason. */
int board_push_batch_add(struct push_round *r, struct push_peer *p,
                         const struct push_queued *q);

/* Keep `q` for the next round while `p`'s push is open, within
 * FLEET_BOARD_PUSH_WAIT_S of its queueing; else it is left to the pull. */
void board_push_hold(struct push_round *r, const struct push_queued *q,
                     const struct push_peer *p);
void board_push_offer(struct push_round *r, const struct push_queued *q);

/* Offer the round's resolved post `q` to every lead peer but `done` (the
 * addressed push's peer, or NULL): connected, served by the pull's own
 * disclosure decision, and not proving the post's author key. Connected
 * roster-only peers are offered one "board.rpush" OPEN of this post. A peer
 * that OPEN did not take is counted in push_fanout_roster_unpushed. A post
 * that finds no live session in either walk is push_fanout_no_session. */
void board_push_fanout(struct push_round *r, const struct push_queued *q,
                       const struct push_peer *done, const uint8_t *roster_done);
/* An explicit retry checks an exact peer receipt before opening. */
int board_push_retry_peer(struct push_round *r, const struct push_queued *q,
                          const uint8_t peer[32]);
/* Resolve a roster-only addressee; PUSH_UNASKED means no roster match. */
int board_push_roster_addressed(struct push_round *r, const struct push_queued *q,
                                const uint8_t to[32],
                                const uint8_t *paired, uint8_t selected[32],
                                bool *matched);
/* A post the fan-out held for one peer rode a push after its wait. */
void board_push_fanout_sent(void);
/* Fill the fan-out fields of the lane's counters. */
void board_push_fanout_counts(struct boot_fleet_board_fleet_counts *out);
/* Tag presence metadata on a newly constructed queue entry. */
void board_push_init_presence(struct push_queued *q,
                              const struct fleet_board_post *post);
/* Enqueue with same-sender presence coalescing and engineering-protected cap.
 * Returns true if `q` entered the queue, false if dropped/superseded. */
bool board_push_queue_put_locked(struct push_queued *queue, size_t *head,
                                 size_t *len, const struct push_queued *q,
                                 bool *dropped_out, uint64_t *coalesced_out);
/* Requeue held entries after a round: engineering first, then non-superseded
 * presence within FLEET_BOARD_PUSH_PRESENCE_QUEUE_MAX. Returns dropped count. */
size_t board_push_requeue_locked(struct push_queued *queue, size_t *head,
                                 size_t *len, const struct push_queued *held,
                                 size_t n, uint64_t *coalesced_out);
/* Count queued presence entries under the push lock. */
size_t board_push_queue_presence_count_locked(const struct push_queued *queue,
                                              size_t head, size_t len);
/* Compact duplicate sender presence in `r->taken[0..n-1]` and offer entries
 * with per-peer starvation-free fairness and engineering-first ordering. */
void board_push_round_offer_all(struct push_round *r, size_t n);
/* Update per-peer starvation-free fairness state after one sending round. */
void board_push_fair_round_finish(const struct push_round *r);
/* Record coalesced presence rows and reset fanout fairness state. */
void board_push_presence_coalesced_bump(uint64_t n);
void board_push_fanout_forget(void);

#endif /* ZCL_BOOT_FLEET_BOARD_PUSH_ROUND_INTERNAL_H */
