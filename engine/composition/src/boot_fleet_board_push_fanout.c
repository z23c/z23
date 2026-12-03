/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: The push's fan-out (config/boot_fleet_board.h, PUSH). A new FLEET
 * post from the local post path is offered, in the same sending round as its
 * addressed push, to every paired peer that has a live session now and that
 * the answering half's own disclosure decision (board_push_disclosure: the
 * pairing row, a current delegation on that session, the read role, the
 * roster) would serve on a pull. A peer with no session is left to the pull;
 * a peer the decision refuses is counted by the check that failed and never
 * pushed to; a peer proving the post's author key is the author's own box.
 * A post that cannot ride now waits for that one peer exactly as an addressed
 * post does, within FLEET_BOARD_PUSH_WAIT_S, and is counted as fanned out
 * when it rides. Nothing here is retried.
 *
 * A peer on the fleet roster with no pairing row is pushed on "board.rpush"
 * (boot_fleet_board_roster_push.c), one OPEN per fan-out post. The paired
 * service is not used and push_opened does not move. A peer that OPEN did
 * not take is counted in push_fanout_roster_unpushed. Eligibility is the
 * same question the roster answer asks: the key proved on THIS session, its
 * standing, and the read role. The roster pull remains the repair. A fan-out
 * post that finds no live session among its paired rows and its learned
 * roster peers is counted once in push_fanout_no_session.
 */

#include "boot_fleet_board_push_round_internal.h"
#include "boot_fleet_board_push_internal.h"
#include "boot_fleet_board_frame_internal.h"
#include "base/safe_alloc.h"

#include "boot_fleet_board_authority_internal.h"
#include "boot_fleet_board_roster_internal.h"
#include "boot_mesh_status_internal.h"
#include "config/boot_internal.h"
#include "config/runtime.h"

#include "models/fleet_board_post.h"
#include "models/fleet_board_delivery.h"
#include "models/database.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"

#include <stdatomic.h>
#include <string.h>

/* The pull's own disclosure decision for `lead`'s Noise key
 * (board_push_disclosure), counted as a push judgment when it refuses; its
 * row must prove `to`. Then the link: connected, under its send budget, not
 * an older node this session, and no push to it already open. */
int board_push_link(const struct push_round *r, struct push_peer *p)
{
    if (!p->route_checked) {
        p->route_checked = true;
        memcpy(p->route_pairing, p->authorized.pairing_id, sizeof p->route_pairing);
        (void)board_select_route(r->svc, &p->authorized, r->now, &p->route);
    }
    if (strcmp(p->route_pairing, p->authorized.pairing_id) != 0) {
        p->route.transport = BOARD_TRANSPORT_UNKNOWN;
        p->route.verdict = BOOT_MESH_ROUTE_IDENTITY_MISMATCH;
        p->n = 0;
    }
    if (!p->route.transport) {
        switch (p->route.verdict) {
        case BOOT_MESH_ROUTE_PENDING:
        case BOOT_MESH_ROUTE_BUSY:
        case BOOT_MESH_ROUTE_RESOURCE_DEFERRED:
            return PUSH_HOLD;
        default:
            return FLEET_BOARD_PUSH_SKIP_NOT_CONNECTED;
        }
    }
    return p->route.over_budget ? FLEET_BOARD_PUSH_SKIP_OVER_BUDGET : PUSH_OK;
}

/* Add the resolved post to the peer's push. A push that is full waits for
 * the next tick; a post that cannot ride an OPEN alone is never pushed. */
int board_push_batch_add(struct push_round *r, struct push_peer *p,
                         const struct push_queued *q)
{
    for (size_t i = 0; i < p->n; ++i)
        if (!memcmp(p->ids[i], q->id, 32)) return PUSH_UNASKED;
    if (!p->frame) {
        p->frame = zcl_malloc(FLEET_BOARD_PUSH_MAX, "fleet_board_push_frame");
        if (!p->frame)
            return FLEET_BOARD_PUSH_SKIP_OPEN_FAILED;
        board_push_begin(p->frame);
        p->len = FLEET_BOARD_PUSH_HEAD;
    }
    if (board_push_append_post(p->frame, &p->len, &r->row->post)) {
        memcpy(p->ids[p->n++], q->id, 32);
        return PUSH_OK;
    }
    return p->n == 0 ? FLEET_BOARD_PUSH_SKIP_TOO_LARGE : PUSH_HOLD;
}

static _Atomic uint64_t g_fanout;
static _Atomic uint64_t g_fanout_refused[FLEET_BOARD_PUSH_REFUSALS];
static _Atomic uint64_t g_fanout_roster_unpushed;
static _Atomic uint64_t g_fanout_no_session;

/* The live session to `noise`, under its send budget: PUSH_OK, or why not.
 * `snap` receives the session. */
static int fanout_link(const struct push_round *r, const uint8_t noise[32],
                       struct noise_transport_snapshot *snap)
{
    memset(snap, 0, sizeof *snap);
    struct p2p_node *node =
        r->svc && r->svc->msg_processor && r->svc->msg_processor->net_mgr
            ? boot_mesh_find_session_peer(r->svc->msg_processor->net_mgr,
                                          noise, snap)
            : NULL;
    if (!node)
        return FLEET_BOARD_PUSH_SKIP_NOT_CONNECTED;
    bool over = net_send_over_budget(node);
    p2p_node_release(node);
    return over ? FLEET_BOARD_PUSH_SKIP_OVER_BUDGET : PUSH_OK;
}

/* One lead's fan-out judgment, once a round: connected first (a peer with
 * no session is the pull's, and is not judged or counted), then the pull's
 * own disclosure decision, which supplies the board key it would serve in
 * `fan_to`; then an older node this session, and an open push. */
static int fanout_judge(const struct push_round *r, struct push_peer *lead)
{
    const uint8_t *noise = lead->row.peer_noise_pubkey;
    struct noise_transport_snapshot any;
    if (fanout_link(r, noise, &any) == FLEET_BOARD_PUSH_SKIP_NOT_CONNECTED)
        return FLEET_BOARD_PUSH_SKIP_NOT_CONNECTED;
    enum fleet_board_push_refusal refusal =
        board_push_authorized_row(noise, lead->fan_to, &lead->authorized);
    if (refusal != FLEET_BOARD_PUSH_REFUSALS) {
        atomic_fetch_add_explicit(&g_fanout_refused[refusal], 1,
                                  memory_order_relaxed);
        return FLEET_BOARD_PUSH_SKIP_INELIGIBLE;
    }
    int link = board_push_link(r, lead);
    if (link != PUSH_OK)
        return link;
    if (board_push_session_unsupported(noise, &lead->route.session))
        return FLEET_BOARD_PUSH_SKIP_UNSUPPORTED;
    return board_push_out_live(noise) ? PUSH_HOLD : PUSH_OK;
}

/* A post waits for the next tick while its peer's push is open, for at most
 * FLEET_BOARD_PUSH_WAIT_S; then it is left to the pull. */
void board_push_hold(struct push_round *r, const struct push_queued *q,
                     const struct push_peer *p)
{
    if (r->now < q->queued || r->now - q->queued >= FLEET_BOARD_PUSH_WAIT_S ||
        r->n_held >= FLEET_BOARD_PUSH_QUEUE_MAX) {
        board_push_skip(FLEET_BOARD_PUSH_SKIP_BUSY, 1);
        return;
    }
    struct push_queued *h = &r->held[r->n_held++];
    *h = *q;
    h->fanout = false; /* held for one peer: never fanned out again */
    if (p) {
        h->waiting = true;
        memcpy(h->waiting_peer, p->row.peer_noise_pubkey, 32);
    }
}

/* A held roster offer never enters addressed resolution or paired fallback.
 * Check age before any dispatch, including when its old stream has closed. */
static void push_offer_roster_held(struct push_round *r,
                                  const struct push_queued *q)
{
    struct noise_transport_snapshot expected = {0};
    uint8_t to[32];

    if (r->now < q->queued ||
        (uint64_t)r->now - (uint64_t)q->queued >= FLEET_BOARD_PUSH_WAIT_S) {
        board_push_skip(FLEET_BOARD_PUSH_SKIP_BUSY, 1);
        return;
    }
    if (!board_push_round_ready(r)) {
        board_push_skip(FLEET_BOARD_PUSH_SKIP_OPEN_FAILED, 1);
        return;
    }
    int step = board_push_resolve(r, q, to);
    if (step != PUSH_OK) {
        board_push_skip((enum fleet_board_push_skip)step, 1);
        return;
    }
    memcpy(expected.transcript_hash, q->waiting_transcript, 32);
    expected.connection_generation = q->waiting_generation;
    int opened = boot_fleet_board_roster_push_offer_bound(
        r->svc, q->waiting_peer, &r->row->post, &expected, to);
    if (opened == 2)
        board_push_hold(r, q, NULL);
    else if (opened == 1)
        board_push_fanout_sent();
    else
        board_push_skip(opened < 0 ? FLEET_BOARD_PUSH_SKIP_UNSUPPORTED
                                  : FLEET_BOARD_PUSH_SKIP_OPEN_FAILED, 1);
}

void board_push_offer(struct push_round *r, const struct push_queued *q)
{
    if (q->roster_wait) {
        push_offer_roster_held(r, q);
        return;
    }
    board_push_offer_addressed(r, q);
}

/* Wait for `p`'s open push as an entry addressed to the key it was judged
 * for, so the next round offers the post to that peer alone. */
static void fanout_hold(struct push_round *r, const struct push_queued *q,
                        const struct push_peer *p)
{
    struct push_queued one = *q;
    one.fanout = false;
    one.fanned = true;
    one.has_to = true;
    memcpy(one.to, p->fan_to, 32);
    board_push_hold(r, &one, p);
}

/* The fan-out's step for one lead: a peer with no session, one the pull
 * would not serve and the author's own box are passed over without a skip
 * (the refusal is counted by fanout_judge). */
static void fanout_offer(struct push_round *r, const struct push_queued *q,
                         struct push_peer *p)
{
    if (p->fan_ready == PUSH_UNASKED)
        p->fan_ready = fanout_judge(r, p);
    int step = p->fan_ready;
    if (step == FLEET_BOARD_PUSH_SKIP_NOT_CONNECTED ||
        step == FLEET_BOARD_PUSH_SKIP_INELIGIBLE)
        return;
    if (memcmp(p->fan_to, q->host, 32) == 0)
        return;
    if (step == PUSH_OK)
        step = board_push_batch_add(r, p, q);
    if (step == PUSH_UNASKED)
        return;
    if (step == PUSH_OK)
        atomic_fetch_add_explicit(&g_fanout, 1, memory_order_relaxed);
    else if (step == PUSH_HOLD)
        fanout_hold(r, q, p);
    else
        board_push_skip((enum fleet_board_push_skip)step, 1);
}

/* The pull's authority on this exact session, excluding the author.
 * Return the proved board key for a session-bound offer or hold. */
static bool fanout_roster_serves(
    struct node_db *pairings, const uint8_t noise[32],
    const uint8_t host[32], const struct noise_transport_snapshot *snap,
    uint8_t key[32])
{
    return fleet_board_roster_session_standing(
               pairings, board_db(), noise, snap->transcript_hash,
               snap->connection_generation, board_now(), key) &&
           memcmp(key, host, 32) != 0 && board_push_may_read(key);
}

/* Retain this recipient and session only. The original enqueue time
 * remains the deadline authority; an ordinary addressed retry is forbidden. */
static void fanout_roster_hold(
    struct push_round *r, const struct push_queued *q,
    const uint8_t noise[32], const uint8_t key[32],
    const struct noise_transport_snapshot *snap)
{
    struct push_queued one = *q;

    one.fanout = false;
    one.fanned = true;
    one.has_to = true;
    memcpy(one.to, key, 32);
    one.waiting = true;
    memcpy(one.waiting_peer, noise, 32);
    one.roster_wait = true;
    memcpy(one.waiting_transcript, snap->transcript_hash, 32);
    one.waiting_generation = snap->connection_generation;
    one.retry = false;
    board_push_hold(r, &one, NULL);
}

/* A busy eligible offer waits in the existing bounded queue rather than
 * being counted as an unpushed roster offer. */
static size_t fanout_roster_offer(
    struct push_round *r, const struct push_queued *q,
    struct node_db *pairings, const uint8_t noise[32],
    const struct noise_transport_snapshot *snap)
{
    uint8_t key[32];

    if (!fanout_roster_serves(pairings, noise, q->host, snap, key))
        return 0;
    int opened = r->row
        ? boot_fleet_board_roster_push_offer_bound(
              r->svc, noise, &r->row->post, snap, key)
        : 0;
    if (opened == 2) {
        fanout_roster_hold(r, q, noise, key, snap);
        return 0;
    }
    return opened == 0;
}

/* Unsupported sessions remain the pull's work. Busy sessions retain a
 * bounded offer tied to the session whose standing was checked. */
static size_t fanout_roster_missed(struct push_round *r,
                                  const struct push_queued *q,
                                  const uint8_t *done, bool *live)
{
    struct node_db *pairings = app_runtime_node_db();
    struct net_manager *nm =
        r->svc && r->svc->msg_processor ? r->svc->msg_processor->net_mgr
                                        : NULL;
    if (!nm || !pairings || !app_runtime_node_db_handle_open(pairings))
        return 0;
    uint8_t noise[FLEET_BOARD_FLEET_PEERS_MAX][32];
    size_t n = fleet_board_roster_learned_peers(
        noise, FLEET_BOARD_FLEET_PEERS_MAX);
    size_t missed = 0;
    for (size_t i = 0; i < n; i++) {
        struct noise_transport_snapshot snap;
        if (done && memcmp(done, noise[i], 32) == 0)
            continue;
        if (fanout_link(r, noise[i], &snap) ==
            FLEET_BOARD_PUSH_SKIP_NOT_CONNECTED)
            continue;
        *live = true;
        missed += fanout_roster_offer(r, q, pairings, noise[i], &snap);
    }
    return missed;
}

void board_push_fanout(struct push_round *r, const struct push_queued *q,
                       const struct push_peer *done, const uint8_t *roster_done)
{
    bool live = roster_done != NULL;
    size_t missed;
    for (size_t i = 0; i < r->n_peers; i++) {
        struct push_peer *p = &r->peers[i];
        struct noise_transport_snapshot snap;
        if (p->lead == p && p != done)
            fanout_offer(r, q, p);
        if (p->lead == p &&
            fanout_link(r, p->row.peer_noise_pubkey, &snap) !=
                FLEET_BOARD_PUSH_SKIP_NOT_CONNECTED)
            live = true;
    }
    missed = fanout_roster_missed(r, q, roster_done, &live);
    if (missed > 0)
        atomic_fetch_add_explicit(&g_fanout_roster_unpushed, missed,
                                  memory_order_relaxed);
    if (!live)
        atomic_fetch_add_explicit(&g_fanout_no_session, 1,
                                  memory_order_relaxed);
}

static int roster_addressed_candidate(struct push_round *r,
                                      struct net_manager *nm,
                                      struct node_db *pairings,
                                      const uint8_t peer[32],
                                      const uint8_t to[32],
                                      struct noise_transport_snapshot *snap)
{
    uint8_t transcript[32], key[32];
    uint64_t generation;
    if (!fleet_board_roster_learned_session(peer, transcript, &generation))
        return PUSH_UNASKED;
    struct p2p_node *node = boot_mesh_find_session_bound(
        nm, peer, transcript, generation, snap);
    if (!node) return PUSH_UNASKED;
    int ready = net_send_over_budget(node)
        ? FLEET_BOARD_PUSH_SKIP_OVER_BUDGET : PUSH_OK;
    p2p_node_release(node);
    if (!fleet_board_roster_session_standing(pairings, board_db(), peer,
            snap->transcript_hash, snap->connection_generation, r->now, key) ||
        memcmp(key, to, 32) != 0 || !board_push_may_read(key))
        return PUSH_UNASKED;
    return ready;
}

static bool roster_addressed_conflict(const uint8_t *paired,
                                      const uint8_t peer[32], bool matched,
                                      const uint8_t selected[32],
                                      const struct noise_transport_snapshot *chosen,
                                      const struct noise_transport_snapshot *snap)
{
    return (paired && memcmp(paired, peer, 32) != 0) ||
           (matched && (memcmp(selected, peer, 32) != 0 ||
            memcmp(chosen->transcript_hash, snap->transcript_hash, 32) != 0 ||
            chosen->connection_generation != snap->connection_generation));
}

static int roster_addressed_offer(struct push_round *r, const struct push_queued *q,
                                  const uint8_t to[32], const uint8_t selected[32],
                                  const struct noise_transport_snapshot *chosen, const char **observation)
{
    if (q->retry) {
        int check = board_push_retry_peer(r, q, selected);
        if (check != PUSH_OK) {
            if (check == PUSH_HOLD && boot_fleet_board_roster_push_out_live(selected))
                *observation = "roster_stream_busy";
            return check;
        }
    }
    int opened = boot_fleet_board_roster_push_offer_bound(r->svc, selected,
                                                         &r->row->post, chosen, to);
    if (opened == 1) return PUSH_OK;
    if (opened == 2) { *observation = "roster_stream_busy"; return PUSH_HOLD; }
    if (opened == 0) *observation = "roster_not_opened";
    return opened < 0 ? FLEET_BOARD_PUSH_SKIP_UNSUPPORTED : FLEET_BOARD_PUSH_SKIP_OPEN_FAILED;
}

static void roster_addressed_note(struct push_round *r, const struct push_queued *q,
                                  struct net_manager *nm, struct node_db *pairings,
                                  const uint8_t to[32], const uint8_t peer[32],
                                  const struct noise_transport_snapshot *chosen,
                                  const char *observation)
{
    struct noise_transport_snapshot current;
    if (!observation || !r->row || r->row->post.kind != FLEET_BOARD_KIND_RESULT ||
        roster_addressed_candidate(r, nm, pairings, peer, to, &current) == PUSH_UNASKED ||
        memcmp(current.transcript_hash, chosen->transcript_hash, 32) ||
        current.connection_generation != chosen->connection_generation) return;
    (void)board_delivery_note_local(peer, q->id, observation, r->now);
}

/* Match only a live session that proved this exact board key and still has
 * roster standing and the read role. More than one Noise identity refuses. */
int board_push_roster_addressed(struct push_round *r, const struct push_queued *q,
                                const uint8_t to[32],
                                const uint8_t *paired, uint8_t selected[32],
                                bool *matched)
{
    struct node_db *pairings = app_runtime_node_db();
    struct net_manager *nm = r->svc && r->svc->msg_processor
        ? r->svc->msg_processor->net_mgr : NULL;
    *matched = false;
    if (!nm || !pairings || !app_runtime_node_db_handle_open(pairings))
        return PUSH_UNASKED;
    uint8_t peers[FLEET_BOARD_FLEET_PEERS_MAX][32];
    size_t n = fleet_board_roster_learned_peers(peers, FLEET_BOARD_FLEET_PEERS_MAX);
    struct noise_transport_snapshot chosen = {0};
    int link = PUSH_OK;
    for (size_t i = 0; i < n; i++) {
        struct noise_transport_snapshot snap;
        int ready = roster_addressed_candidate(r, nm, pairings, peers[i], to, &snap);
        if (ready == PUSH_UNASKED) continue;
        if (roster_addressed_conflict(paired, peers[i], *matched, selected,
                                      &chosen, &snap))
            return FLEET_BOARD_PUSH_SKIP_AMBIGUOUS;
        memcpy(selected, peers[i], 32);
        chosen = snap;
        *matched = true;
        link = ready;
    }
    if (!*matched) return PUSH_UNASKED;
    if (paired) { *matched = false; return PUSH_UNASKED; }
    const char *observation = NULL;
    int step = link;
    if (link == PUSH_OK)
        step = roster_addressed_offer(r, q, to, selected, &chosen, &observation);
    else if (link == FLEET_BOARD_PUSH_SKIP_OVER_BUDGET)
        observation = "roster_not_opened";
    roster_addressed_note(r, q, nm, pairings, to, selected, &chosen, observation);
    return step;
}

void board_push_fanout_sent(void)
{
    atomic_fetch_add_explicit(&g_fanout, 1, memory_order_relaxed);
}

void board_push_fanout_counts(struct boot_fleet_board_fleet_counts *out)
{
    out->push_fanout = atomic_load_explicit(&g_fanout, memory_order_relaxed);
    out->push_fanout_roster_unpushed = atomic_load_explicit(
        &g_fanout_roster_unpushed, memory_order_relaxed);
    out->push_fanout_no_session = atomic_load_explicit(
        &g_fanout_no_session, memory_order_relaxed);
    for (size_t i = 0; i < FLEET_BOARD_PUSH_REFUSALS; i++)
        out->push_fanout_refused[i] =
            atomic_load_explicit(&g_fanout_refused[i], memory_order_relaxed);
}

static bool retry_result_valid(const struct push_queued *q, const struct db_fleet_board_post *row)
{
    return !q->retry || (row->post.kind == FLEET_BOARD_KIND_RESULT &&
                         fleet_board_post_verify(&row->post) == FLEET_BOARD_OK);
}

static bool retry_reference_valid(struct push_round *r, const struct push_queued *q)
{
    return db_fleet_board_post_lookup_checked(r->store, q->ref, r->ref_row) == FLEET_BOARD_LOOKUP_FOUND &&
        r->ref_row->post.scope == FLEET_BOARD_SCOPE_FLEET &&
        fleet_board_post_verify(&r->ref_row->post) == FLEET_BOARD_OK &&
        memcmp(r->ref_row->post.host_pubkey, q->to, 32) == 0;
}

/* The post, still one a pull would serve, and the board key it goes to: the
 * hinted box when the entry carries one, else the author of the answered
 * post when that is another box. */
int board_push_resolve(struct push_round *r, const struct push_queued *q,
                        uint8_t to[32])
{
    if (db_fleet_board_post_lookup_checked(r->store, q->id, r->row) !=
            FLEET_BOARD_LOOKUP_FOUND ||
        r->row->post.scope != FLEET_BOARD_SCOPE_FLEET ||
        memcmp(r->row->post.host_pubkey, q->host, 32) != 0)
        return FLEET_BOARD_PUSH_SKIP_GONE;
    if (!retry_result_valid(q, r->row))
        return FLEET_BOARD_PUSH_SKIP_GONE;
    /* The pull serves an unexpired post or a wiki page, nothing else. */
    if (r->row->post.kind != FLEET_BOARD_KIND_WIKI &&
        r->row->expires_at <= r->now)
        return FLEET_BOARD_PUSH_SKIP_EXPIRED;
    if (q->has_to) {
        if (q->retry && !retry_reference_valid(r, q))
            return FLEET_BOARD_PUSH_SKIP_NO_ADDRESSEE;
        memcpy(to, q->to, 32);
        return PUSH_OK;
    }
    /* No addressee at all: only a fan-out entry is queued so. */
    if (board_push_id_zero(q->ref) || memcmp(q->ref, q->id, 32) == 0)
        return PUSH_UNASKED;
    if (db_fleet_board_post_lookup_checked(r->store, q->ref, r->ref_row) !=
            FLEET_BOARD_LOOKUP_FOUND ||
        memcmp(r->ref_row->post.host_pubkey, q->host, 32) == 0)
        return FLEET_BOARD_PUSH_SKIP_NO_ADDRESSEE;
    memcpy(to, r->ref_row->post.host_pubkey, 32);
    return PUSH_OK;
}

/* The paired peer whose board key is `to`: its rows may be many, but they
 * must all belong to one Noise key, whose lead is returned. */
int board_push_match(struct push_round *r, const uint8_t to[32],
                      struct push_peer **out)
{
    struct push_peer *lead = NULL;
    for (size_t i = 0; i < r->n_peers; i++) {
        if (memcmp(r->peers[i].online, to, 32) != 0)
            continue;
        if (lead && r->peers[i].lead != lead)
            return FLEET_BOARD_PUSH_SKIP_AMBIGUOUS;
        lead = r->peers[i].lead;
    }
    if (!lead)
        return FLEET_BOARD_PUSH_SKIP_UNRESOLVED;
    *out = lead;
    return PUSH_OK;
}


int board_push_retry_peer(struct push_round *r, const struct push_queued *q,
                          const uint8_t peer[32])
{
    if (board_push_out_live(peer) || boot_fleet_board_roster_push_out_live(peer) ||
        board_delivery_pending_for(q->id, peer)) return PUSH_HOLD;
    struct node_db_status status;
    node_db_get_status(r->store, &status);
    if (status.tx_open) return FLEET_BOARD_PUSH_SKIP_OPEN_FAILED;
    int64_t verdict = -1;
    int found = db_fleet_board_delivery_recorded(r->store, q->id, peer, &verdict);
    if (found < 0) return FLEET_BOARD_PUSH_SKIP_OPEN_FAILED;
    if (found == 1 && (verdict == FLEET_BOARD_DELIVERY_STORED ||
                       verdict == FLEET_BOARD_DELIVERY_HELD)) return PUSH_UNASKED;
    return PUSH_OK;
}
