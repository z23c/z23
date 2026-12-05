/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_swarm_gate — the public-hosting admission gate and the
 * rate-limited reasons for every silent serve-side drop.
 *
 * A node that stays quiet gives its operator nothing to read when a fetch
 * stalls against it. Each drop below names its reason in the log, once per
 * reason per window, with a count of how many repeats were folded in. */

#include "package_swarm_priv.h"

#include "platform/clock.h"
#include "platform/time_compat.h"
#include "support/log_throttle.h"

#include <stdint.h>
#include <string.h>

#define SWARM_DROP_LOG_WINDOW_SECS 300

/* Zero-initialised: last_key 0 differs from the key used below, so the
 * first drop of each reason always logs. */
static struct log_throttle g_drop_log[VCS_SWARM_DROP_COUNT];

bool vcs_swarm_drop_due(enum vcs_swarm_drop why, uint64_t *suppressed)
{
    *suppressed = 0;
    if ((unsigned)why >= VCS_SWARM_DROP_COUNT)
        return true;
    return log_throttle_should_emit(&g_drop_log[why], 1, (int64_t)platform_time_wall_time_t(),
                                    SWARM_DROP_LOG_WINDOW_SECS, suppressed);
}

/* Public-hosting admission for one root.
 *
 * Every byte this node offers a stranger passes through here: the ANNOUNCE
 * that advertises a root and the WANT that asks for its manifest or its
 * chunks. Completeness is not enough. The root must match one of the
 * closed shapes in vcs/package_public_shape.h, and the shapes that carry
 * source for other people to build must re-derive their whole signed,
 * permissively licensed closure — dependency graph included — out of the
 * bytes we hold. Anything else is refused by name.
 *
 * Caching. A self-contained verdict is only invalidated by this package
 * changing, so it keys on the package's own generation. A verdict that
 * rested on the dependency graph can be falsified by a SIBLING package
 * being evicted or mutated, which that generation cannot see, so it keys
 * on the store-wide epoch as well. Getting this wrong would keep serving a
 * package whose dependencies this node can no longer hand over.
 *
 * Called with engine->lock held; takes the store lock beneath it, which is
 * the order the serve path already uses. */
bool vcs_swarm_public_serveable(struct vcs_swarm_engine *engine,
                                const uint8_t root[32], const char **rule_out)
{
    struct vcs_package_possession_receipt receipt;
    memset(&receipt, 0, sizeof(receipt));
    if (!vcs_package_store_possession_snapshot(engine->store, root,
                                               &receipt)) {
        if (rule_out) *rule_out = "not-tracked";
        return false;
    }
    uint64_t epoch = vcs_package_store_mutation_epoch(engine->store);
    struct swarm_public_entry *slot =
        &engine->public_cache[root[0] % VCS_SWARM_PUBLIC_CACHE_SLOTS];
    bool stale = !slot->used || memcmp(slot->root, root, 32) != 0 ||
                 slot->generation != receipt.mutation_generation ||
                 (slot->dep_scoped && slot->epoch != epoch);
    if (stale) {
        struct vcs_package_public_verdict verdict;
        vcs_package_public_shape_classify(engine->store, root, &verdict);
        memcpy(slot->root, root, 32);
        slot->generation = receipt.mutation_generation;
        slot->epoch = epoch;
        slot->shape = verdict.shape;
        slot->rule = verdict.rule;
        slot->dep_scoped = verdict.dep_scoped;
        slot->used = true;
    }
    if (rule_out)
        *rule_out = slot->rule;
    return slot->shape != VCS_PACKAGE_PUBLIC_REFUSED;
}

/* ── sender side of the ANNOUNCE contract ────────────────────────────── */

/* The receiver (handle_announce) counts each NEW unique root against an
 * hourly budget (VCS_SWARM_ANNOUNCE_WINDOW_TICKS) and treats the next one as
 * ANNOUNCE_FLOOD; a root it already holds is a free keep-alive and its
 * advertisement lasts the whole session. There is no withdraw frame, so the
 * sender keeps to the same budget and rotates its remembered inventory.
 *
 * The receiver re-anchors its window at whatever frame arrives first after
 * expiry, so a fixed sender window can be out of phase with it. The sender
 * therefore uses a SLIDING window: a ring of the last 64 send
 * times, and a send is allowed only when the 64th-previous one is at least
 * WINDOW + MARGIN old. Any interval shorter than the window then holds at
 * most 64 sends, wherever the receiver anchors its own.
 *
 * Time is the platform MONOTONIC clock (seconds), never wall time: a forward
 * wall-clock step must not release a burst.
 *
 * MARGIN is 300 s. Sends are stamped when queued; the receiver sees send i
 * after a transit-plus-queue delay d_i, and two sends 64 apart reach it
 * (3600 + MARGIN + d_{i+64} - d_i) apart. Five minutes covers a slow Tor
 * circuit or a drained-late outbound queue; the cost is 64 roots per 3900 s
 * instead of per 3600 s.
 *
 * When the remembered inventory is full, a newer root takes the slot of an
 * entry that is no longer on the current shelf. The evicted root stays
 * advertised on the receiver until the session ends; a new session starts
 * from the current shelf, pins and newest first. */
#define SWARM_ANNOUNCE_WINDOW_MARGIN 300u
#define SWARM_ANNOUNCE_SEND_WINDOW (VCS_SWARM_ANNOUNCE_WINDOW_TICKS + \
                                    SWARM_ANNOUNCE_WINDOW_MARGIN)

static uint64_t announce_now(void)
{
    int64_t ns = clock_now_monotonic_ns();
    return ns > 0 ? (uint64_t)ns / 1000000000u : 0;
}

static bool announce_budget_open(const struct swarm_peer *peer)
{
    if (peer->ann_ring_count < VCS_SWARM_MAX_LOCAL_ANNOUNCES)
        return true;
    uint64_t oldest = peer->ann_ring[peer->ann_ring_pos];
    return announce_now() >= oldest + SWARM_ANNOUNCE_SEND_WINDOW;
}

int vcs_swarm_announce_plan(struct vcs_swarm_engine *engine,
                            struct swarm_peer *peer, const uint8_t root[32],
                            const struct vcs_package_store_summary *shelf,
                            size_t shelf_n)
{
    (void)engine;
    if (!announce_budget_open(peer)) {
        SWARM_DROP(VCS_SWARM_DROP_ANNOUNCE_FULL,
                   "Package announcement deferred: this peer's hourly limit "
                   "has been reached. Wait for capacity in the hourly limit before retrying.");
        return -1;
    }
    for (size_t i = 0; i < peer->announced_count; i++)
        if (memcmp(peer->announced[i], root, 32) == 0)
            return (int)i;
    if (peer->announced_count < VCS_SWARM_MAX_LOCAL_ANNOUNCES)
        return (int)peer->announced_count;
    for (size_t i = 0; i < peer->announced_count; i++) {
        bool on_shelf = false;
        for (size_t s = 0; s < shelf_n && !on_shelf; s++)
            on_shelf = memcmp(peer->announced[i], shelf[s].root, 32) == 0;
        if (!on_shelf && memcmp(peer->announced[i], root, 32) != 0)
            return (int)i;
    }
    SWARM_DROP(VCS_SWARM_DROP_ANNOUNCE_FULL,
               "Package announcement skipped: this connection's package list is full. "
               "A new connection can advertise the current package selection.");
    return -1;
}

void vcs_swarm_announce_commit(struct swarm_peer *peer, int slot,
                               const uint8_t root[32], uint64_t offer, bool priority)
{
    peer->announced_retried[slot] = (size_t)slot < peer->announced_count &&
        memcmp(peer->announced[slot], root, 32) == 0;
    memcpy(peer->announced[slot], root, 32);
    peer->announced_offer[slot] = offer;
    if ((size_t)slot == peer->announced_count)
        peer->announced_count++;
    uint64_t now = announce_now();
    peer->announced_at[slot] = now;
    peer->ann_ring[peer->ann_ring_pos] = now;
    peer->ann_priority[peer->ann_ring_pos] = priority;
    peer->ann_ring_pos = (peer->ann_ring_pos + 1) % VCS_SWARM_MAX_LOCAL_ANNOUNCES;
    if (peer->ann_ring_count < VCS_SWARM_MAX_LOCAL_ANNOUNCES)
        peer->ann_ring_count++;
}

/* Priority consumes the SAME conservative ring, with at most half its slots.
 * A continuous explicit-offer stream cannot consume the catalog's half. */
bool vcs_swarm_announce_priority_open(const struct swarm_peer *peer)
{
    uint64_t now = announce_now();
    size_t priority = 0;
    for (size_t i = 0; i < peer->ann_ring_count; ++i)
        if (peer->ann_priority[i] && (now < peer->ann_ring[i] ||
            now - peer->ann_ring[i] < SWARM_ANNOUNCE_SEND_WINDOW))
            priority++;
    return priority < VCS_SWARM_MAX_LOCAL_ANNOUNCES / 2u;
}

static int peer_announced_index(const struct swarm_peer *peer,
                                const uint8_t root[32])
{
    for (size_t i = 0; i < peer->announced_count; i++)
        if (memcmp(peer->announced[i], root, 32) == 0)
            return (int)i;
    return -1;
}

void vcs_swarm_announce_pending_done(struct vcs_swarm_engine *engine,
    const uint8_t root[32], uint64_t offer)
{
    if (!offer) return;
    bool any = false;
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; ++i) {
        const struct swarm_peer *p = &engine->peers[i];
        if (!p->used) continue;
        int slot = peer_announced_index(p, root);
        if (slot < 0 || p->announced_offer[slot] != offer) return;
        any = true;
    }
    if (any) vcs_package_store_clear_announce(engine->store, root, offer);
}

static struct swarm_peer *announce_peer(struct vcs_swarm_engine *engine,
                                        uint64_t peer)
{
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++)
        if (engine->peers[i].used && engine->peers[i].id == peer)
            return &engine->peers[i];
    return NULL;
}

static bool announce_has_new(struct vcs_swarm_engine *engine,
                             const struct swarm_peer *peer,
                             const struct vcs_package_store_summary *summaries,
                             size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (peer_announced_index(peer, summaries[i].root) < 0 &&
            vcs_swarm_public_serveable(engine, summaries[i].root, NULL))
            return true;
    return false;
}

static bool announce_retry_due(const struct vcs_swarm_engine *engine,
                               const struct swarm_peer *peer, int announced,
                               bool retries, uint64_t announce_tick)
{
    uint64_t previous = peer->announced_tick[announced];
    return retries && engine->ticked && announce_tick >= previous &&
           announce_tick - previous >= VCS_SWARM_ANNOUNCE_RETRY_TICKS;
}

bool vcs_swarm_announce_root_due(const struct vcs_swarm_engine *engine,
                                 const struct swarm_peer *peer,
                                 const uint8_t root[32], bool retries)
{
    int announced = peer_announced_index(peer, root);
    return announced < 0 || announce_retry_due(
        engine, peer, announced, retries, engine->ticked ? engine->last_tick : 0);
}

static bool announce_ordinary_due(const struct vcs_swarm_engine *engine,
    const struct swarm_peer *peer, const uint8_t root[32], bool retries)
{
    int slot = peer_announced_index(peer, root);
    if (slot < 0) return true;
    if (!announce_retry_due(engine, peer, slot, retries, engine->last_tick))
        return false;
    /* Give a lost frame one prompt retry. Later periodic sends still cost
     * budget because the receiver may not have recorded the root. */
    return !peer->announced_retried[slot] ||
           announce_now() >= peer->announced_at[slot] +
                             SWARM_ANNOUNCE_SEND_WINDOW;
}

static bool announce_queue(struct vcs_swarm_engine *engine, uint64_t peer,
                           const struct vcs_package_store_summary *summary)
{
    struct vcs_package_swarm_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = VCS_PACKAGE_SWARM_ANNOUNCE;
    memcpy(msg.body.announce.package_root, summary->root, 32);
    msg.body.announce.manifest_bytes = summary->manifest_bytes;
    msg.body.announce.file_count = summary->file_count;
    msg.body.announce.total_bytes = summary->total_bytes;
    msg.body.announce.total_chunks = summary->total_chunks;
    return vcs_swarm_queue_frame(engine, peer, &msg);
}

static bool announce_shelf_contains(const struct vcs_package_store_summary *shelf,
                                    size_t n, const uint8_t root[32])
{
    for (size_t i = 0; i < n; ++i)
        if (!memcmp(shelf[i].root, root, 32)) return true;
    return false;
}

static size_t announce_shelf_merge(struct vcs_package_store_summary *shelf,
    const struct vcs_package_store_summary *pending, size_t count,
    const struct vcs_package_store_summary *ordinary, size_t ordinary_count)
{
    memcpy(shelf, pending, count * sizeof(*shelf));
    for (size_t i = 0; i < ordinary_count && count < VCS_SWARM_MAX_LOCAL_ANNOUNCES; ++i)
        if (!announce_shelf_contains(shelf, count, ordinary[i].root))
            shelf[count++] = ordinary[i];
    return count;
}

static int announce_send(struct vcs_swarm_engine *engine, struct swarm_peer *peer,
    const struct vcs_package_store_summary *summary,
    const struct vcs_package_store_summary *shelf, size_t n, bool priority)
{
    if (priority && !vcs_swarm_announce_priority_open(peer)) return 0;
    if (!vcs_swarm_public_serveable(engine, summary->root, NULL)) {
        vcs_package_store_clear_announce(engine->store, summary->root, summary->pending_announce);
        return 0;
    }
    int keep = vcs_swarm_announce_plan(engine, peer, summary->root, shelf, n);
    if (keep < 0 || !announce_queue(engine, peer->id, summary)) return -1;
    vcs_swarm_announce_commit(peer, keep, summary->root, summary->pending_announce, priority);
    peer->announced_tick[keep] = engine->ticked ? engine->last_tick : 0;
    vcs_swarm_announce_pending_done(engine, summary->root, summary->pending_announce);
    return 1;
}

static size_t announce_pending(struct vcs_swarm_engine *engine, struct swarm_peer *p,
    const struct vcs_package_store_summary *shelf, size_t pending, size_t n)
{
    size_t queued = 0;
    for (size_t i = 0; i < pending; ++i) {
        int slot = peer_announced_index(p, shelf[i].root);
        if (slot >= 0 && p->announced_offer[slot] == shelf[i].pending_announce) {
            vcs_swarm_announce_pending_done(engine, shelf[i].root, shelf[i].pending_announce);
            continue;
        }
        if (!vcs_swarm_announce_root_due(engine, p, shelf[i].root, true)) continue;
        int sent = announce_send(engine, p, &shelf[i], shelf, n, true);
        if (sent < 0) break;
        queued += (size_t)sent;
    }
    return queued;
}

static size_t announce_ordinary(struct vcs_swarm_engine *engine, struct swarm_peer *p,
    const struct vcs_package_store_summary *shelf, size_t pending, size_t n)
{
    bool retries = !announce_has_new(engine, p, shelf + pending, n - pending);
    size_t queued = 0;
    for (size_t i = pending; i < n; ++i) {
        if (!announce_ordinary_due(engine, p, shelf[i].root, retries)) continue;
        int sent = announce_send(engine, p, &shelf[i], shelf, n, false);
        if (sent < 0) break;
        queued += (size_t)sent;
    }
    return queued;
}

size_t vcs_swarm_engine_announce_to(struct vcs_swarm_engine *engine, uint64_t peer)
{
    if (!engine || !engine->store || peer == 0)
        return 0;
    struct vcs_package_store_summary ordinary[VCS_SWARM_MAX_LOCAL_ANNOUNCES];
    struct vcs_package_store_summary pending[VCS_SWARM_MAX_LOCAL_ANNOUNCES / 2u];
    struct vcs_package_store_summary shelf[VCS_SWARM_MAX_LOCAL_ANNOUNCES];
    pthread_mutex_lock(&engine->lock);
    struct swarm_peer *p = announce_peer(engine, peer);
    if (!p) {
        pthread_mutex_unlock(&engine->lock);
        return 0;
    }
    /* Serialize snapshots with immediate explicit-offer registration. */
    size_t normal = vcs_package_store_list_announce_summaries(
        engine->store, ordinary, VCS_SWARM_MAX_LOCAL_ANNOUNCES);
    size_t priority = vcs_package_store_pending_announces(
        engine->store, pending, VCS_SWARM_MAX_LOCAL_ANNOUNCES / 2u);
    size_t n = announce_shelf_merge(shelf, pending, priority, ordinary, normal);
    size_t queued = announce_pending(engine, p, shelf, priority, n);
    queued += announce_ordinary(engine, p, shelf, priority, n);
    pthread_mutex_unlock(&engine->lock);
    return queued;
}
