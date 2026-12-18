/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * The only net-to-fleet-board adapter; see config/boot_fleet_board.h. */

#include "config/boot_fleet_board.h"
#include "boot_fleet_board_authority_internal.h"
#include "boot_fleet_board_push_internal.h"
#include "session/fleet_board_proto_pq.h"
#include "session/fleet_wiki_entry.h"

#include "config/boot_fleet_roster.h"
#include "config/boot_internal.h"
#include "config/runtime.h"
#include "base/cleanse.h"

#include "util/fleet_role_check.h"
#include "models/fleet_board_post.h"
#include "net/fast_sync.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "net/peer_scoring.h"
#include "platform/time_compat.h"
#include "platform/private_file.h"
#include "util/log_macros.h"
#include "util/sync.h"
#include "vcs/zcode_dht_identity.h"
#include "vcs/app_offer.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static zcl_mutex_t s_lock;
static zcl_once_t s_lock_once = ZCL_ONCE_INIT;
/* Posts refused because the host key that signed them holds no role on this
 * node. Counted since this process started and reported by `fleet board
 * status`: a number that climbs is the operator's cue to grant a role, and
 * it is invisible in every other field there. */
static _Atomic uint64_t s_role_refused;
/* Host scans that stopped at the bound with another distinct key still
 * to come, since this process started. Reported by `fleet board status`
 * as `grandfather_truncated`: above zero means some key that has posted
 * here was never looked at, and its posts are refused for that reason. */
static _Atomic uint64_t s_grandfather_truncated;
/* Inventory lines sent relaying a public post a peer delivered and this node
 * stored for the first time (fleet_board_relay), one per receiving peer. */
static _Atomic uint64_t s_relayed;

static struct boot_svc_ctx *s_svc;      /* borrowed; set by wire() */

/* Per-peer rate-limit slots. A fixed table rather than a growing map: the
 * board must never let a peer buy memory by connecting. A full table refuses
 * new identities until a slot has been inactive through both protection
 * periods; evicting a live slot would reset its receive and announce budgets,
 * letting identity churn move unbounded work onto chain threads. */
struct fleet_board_peer_slot {
    int64_t peer_id;
    int64_t window_start;
    int64_t last_announce;
    int64_t last_activity;
    int64_t inventory_before_seq;
    uint32_t frames;
    bool used;
};
static struct fleet_board_peer_slot s_peers[FLEET_BOARD_PEER_SLOTS];
static int64_t s_receive_window_start;
static uint32_t s_receive_frames;

/* Identity is loaded once and cached: the seed is the node's own durable
 * host key and re-reading it per post would put a file open on the wire
 * path. */
static uint8_t s_seed[32];
static uint8_t s_pubkey[32];
static bool s_identity_ready;
static uint64_t s_identity_epoch;

static void fleet_board_lock_init(void)
{
    zcl_mutex_init(&s_lock);
}

static void fleet_board_lock(void)
{
    /* Connman can enter the send cycle while wire() runs. A plain flag
     * around zcl_mutex_init races and double-inits s_lock. */
    (void)zcl_once_call(&s_lock_once, fleet_board_lock_init);
    zcl_mutex_lock(&s_lock);
}

void boot_fleet_board_wire(struct boot_svc_ctx *svc)
{
    const char *require_pq = getenv("ZCL_FLEET_BOARD_REQUIRE_PQ");
    if (require_pq)
        fleet_board_crypto_policy_set(FLEET_BOARD_CRYPTO_PQ_ONLY);
    fleet_board_lock();
    memory_cleanse(s_seed, sizeof(s_seed));
    memset(s_pubkey, 0, sizeof(s_pubkey));
    s_identity_ready = false;
    ++s_identity_epoch;
    s_svc = svc;
    memset(s_peers, 0, sizeof(s_peers));
    s_receive_window_start = 0;
    s_receive_frames = 0;
    zcl_mutex_unlock(&s_lock);
    /* Outside the lock: this reads the board store and may mint a
     * grant, and neither belongs under a lock the frame path takes.
     * Once per wire, at boot, before a single frame is served. */
    size_t held = boot_fleet_board_grandfather(app_runtime_mesh_db());
    if (held)
        LOG_INFO("fleet.board",
                 "role bootstrap: %zu key(s) this node already stores"
                 " posts from hold the worker role", held);
}

/* Grandfathering. Every key this node is already storing fleet- or
 * legacy-scope posts from (never public-scope ones, which no role gate
 * admitted) gets the role that storing them implied, so a fleet that was
 * gossiping happily yesterday does not stall on a gate that did not exist
 * when those posts arrived. A key the operator revoked keeps no role: the
 * checker's automatic path never re-grants a key its role store already
 * recorded. Nothing here decides anything: the seam's installed checker
 * mints the grant and logs each fingerprint, and a node with no checker (or
 * no operator key to sign with) mints nothing and keeps refusing. */
size_t boot_fleet_board_grandfather(struct node_db *ndb)
{
    uint8_t hosts[FLEET_BOARD_HOST_LIST_MAX][32];
    bool truncated = false;
    int found = db_fleet_board_distinct_hosts(ndb, hosts,
                                              FLEET_BOARD_HOST_LIST_MAX,
                                              &truncated);
    if (truncated) {
        (void)atomic_fetch_add_explicit(&s_grandfather_truncated, 1,
                                        memory_order_relaxed);
        LOG_WARN("fleet.board",
                 "role bootstrap saw more distinct posting keys than it"
                 " can carry: %d granted, bound is %u. The keys past the"
                 " bound hold no role, so their posts are refused until"
                 " `z23 fleet roles grant` names them",
                 found, (unsigned)FLEET_BOARD_HOST_LIST_MAX);
    }
    size_t held = 0;
    for (int i = 0; i < found; i++) {
        if (zcl_fleet_role_grandfather(hosts[i], ZCL_FLEET_ROLE_ORIGIN_BOARD))
            held++;
    }
    return held;
}

void boot_fleet_board_shutdown(void)
{
    fleet_board_lock();
    s_svc = NULL;
    memset(s_peers, 0, sizeof(s_peers));
    s_receive_window_start = 0;
    s_receive_frames = 0;
    memset(s_seed, 0, sizeof(s_seed));
    memset(s_pubkey, 0, sizeof(s_pubkey));
    s_identity_ready = false;
    ++s_identity_epoch;
    zcl_mutex_unlock(&s_lock);
}

static bool fleet_board_identity_install(const char *datadir, uint64_t epoch,
    const uint8_t seed[32], const uint8_t pubkey[32], uint8_t seed_out[32],
    uint8_t pubkey_out[32])
{
    fleet_board_lock();
    bool current = s_identity_epoch == epoch && s_svc && s_svc->datadir &&
                   !strcmp(s_svc->datadir, datadir);
    if (current) {
        memcpy(s_seed, seed, 32);
        memcpy(s_pubkey, pubkey, 32);
        s_identity_ready = true;
        memcpy(seed_out, seed, 32);
        memcpy(pubkey_out, pubkey, 32);
    }
    zcl_mutex_unlock(&s_lock);
    return current;
}

static void fleet_board_identity_why(char *why, size_t cap, const char *prefix,
                                     const char *detail)
{
    if (why && cap) (void)snprintf(why, cap, "%s%s", prefix, detail);
}

static bool fleet_board_identity(uint8_t seed_out[32], uint8_t pubkey_out[32],
                                 char *why, size_t why_capacity,
                                 void (*hook)(void *), void *ctx)
{
    if (!seed_out || !pubkey_out)
        return false;
    memset(seed_out, 0, 32);
    memset(pubkey_out, 0, 32);
    fleet_board_identity_why(why, why_capacity, "", "");
    fleet_board_lock();
    if (s_identity_ready) {
        memcpy(seed_out, s_seed, sizeof(s_seed));
        memcpy(pubkey_out, s_pubkey, sizeof(s_pubkey));
        zcl_mutex_unlock(&s_lock);
        return true;
    }
    char datadir[4096];
    const char *path = s_svc ? s_svc->datadir : NULL;
    int n = path ? snprintf(datadir, sizeof(datadir), "%s", path) : 0;
    uint64_t epoch = s_identity_epoch;
    zcl_mutex_unlock(&s_lock);

    if (n <= 0 || (size_t)n >= sizeof(datadir)) {
        fleet_board_identity_why(why, why_capacity,
            "no datadir: the board signs with the node's own host identity, which lives in the datadir", "");
        return false;
    }
    uint8_t seed[32] = {0}, pubkey[32];
    char err[256] = {0};
    /* The board shares the node's ONE durable online identity rather than
     * minting a board-only key: a reader who can tie a post to a node is the
     * whole value of signing it. */
    if (!vcs_zcode_dht_online_key_load_or_create(datadir, seed, pubkey, err,
                                                 sizeof(err))) {
        memory_cleanse(seed, sizeof(seed));
        fleet_board_identity_why(why, why_capacity, "host identity unavailable: ",
                                 err[0] ? err : "unknown reason");
        return false;
    }
    if (hook) hook(ctx);
    bool current = fleet_board_identity_install(datadir, epoch, seed, pubkey,
                                                seed_out, pubkey_out);
    memory_cleanse(seed, sizeof(seed));
    if (!current) fleet_board_identity_why(why, why_capacity, "board datadir changed", "");
    return current;
}

bool boot_fleet_board_identity(uint8_t seed_out[32], uint8_t pubkey_out[32],
                               char *why, size_t why_capacity)
{
    return fleet_board_identity(seed_out, pubkey_out, why, why_capacity, NULL, NULL);
}

#ifdef ZCL_TESTING
bool boot_fleet_board_identity_test(uint8_t seed_out[32], uint8_t pubkey_out[32],
                                    char *why, size_t why_capacity,
                                    void (*hook)(void *), void *ctx)
{
    return fleet_board_identity(seed_out, pubkey_out, why, why_capacity, hook, ctx);
}
#endif

bool boot_fleet_board_public_identity(uint8_t pubkey_out[32])
{
    if (!pubkey_out)
        return false;
    fleet_board_lock();
    bool ready = s_identity_ready;
    if (ready)
        memcpy(pubkey_out, s_pubkey, sizeof(s_pubkey));
    zcl_mutex_unlock(&s_lock);
    return ready;
}

/* Caller holds s_lock, so a rewire cannot change the selected datadir. */
static bool fleet_board_expected_datadir(const char *expected)
{
    return expected && expected[0] && s_svc && s_svc->datadir &&
           !strcmp(expected, s_svc->datadir);
}

enum vcs_zcode_dht_key_probe boot_fleet_board_identity_probe(
    const char *expected_datadir, uint8_t pubkey_out[32])
{
    if (!pubkey_out) return VCS_DHT_IDENTITY_PROBE_ERROR;
    memset(pubkey_out, 0, 32);
    fleet_board_lock();
    enum vcs_zcode_dht_key_probe result;
    if (!fleet_board_expected_datadir(expected_datadir)) {
        result = VCS_DHT_IDENTITY_PROBE_ERROR;
    } else if (s_identity_ready) {
        memcpy(pubkey_out, s_pubkey, 32);
        result = VCS_DHT_IDENTITY_PRESENT;
    } else {
        result = vcs_zcode_dht_online_key_probe(s_svc->datadir, pubkey_out, NULL, 0);
    }
    zcl_mutex_unlock(&s_lock);
    return result;
}

enum vcs_zcode_dht_key_create boot_fleet_board_identity_create_if_absent(
    const char *expected_datadir, uint8_t pubkey_out[32])
{
    if (!pubkey_out) return VCS_DHT_IDENTITY_CREATE_ERROR;
    memset(pubkey_out, 0, 32);
    uint8_t seed[32] = {0};
    fleet_board_lock();
    enum vcs_zcode_dht_key_create result;
    if (!fleet_board_expected_datadir(expected_datadir)) {
        result = VCS_DHT_IDENTITY_CREATE_ERROR;
    } else if (s_identity_ready) {
        result = VCS_DHT_IDENTITY_PREEXISTING;
    } else {
        result = vcs_zcode_dht_online_key_create_if_absent(
            s_svc->datadir, seed, pubkey_out, NULL, 0);
        if (result == VCS_DHT_IDENTITY_CREATED) {
            memcpy(s_seed, seed, 32);
            memcpy(s_pubkey, pubkey_out, 32);
            s_identity_ready = true;
        }
    }
    zcl_mutex_unlock(&s_lock);
    memory_cleanse(seed, sizeof seed);
    return result;
}

bool boot_fleet_board_datadir_matches(const char *datadir)
{
    if (!datadir || !datadir[0]) return false;
    fleet_board_lock();
    bool matches = s_svc && s_svc->datadir && !strcmp(datadir, s_svc->datadir);
    zcl_mutex_unlock(&s_lock);
    return matches;
}

bool boot_fleet_board_load_existing_identity(uint8_t pubkey_out[32])
{
    if (!pubkey_out) return false;
    if (boot_fleet_board_public_identity(pubkey_out)) return true;
    char datadir[4096], why[256];
    fleet_board_lock();
    const char *path = s_svc ? s_svc->datadir : NULL;
    int n = path ? snprintf(datadir, sizeof(datadir), "%s", path) : 0;
    uint64_t epoch = s_identity_epoch;
    zcl_mutex_unlock(&s_lock);
    if (n <= 0 || (size_t)n >= sizeof(datadir)) return false;
    uint8_t seed[32] = {0}, pubkey[32];
    bool ok = vcs_zcode_dht_online_key_load(datadir, seed, pubkey, why, sizeof(why));
    if (ok) {
        fleet_board_lock();
        if (s_identity_epoch != epoch || !s_svc || !s_svc->datadir ||
            strcmp(s_svc->datadir, datadir)) {
            ok = false;
        } else if (!s_identity_ready) {
            memcpy(s_seed, seed, sizeof(s_seed));
            memcpy(s_pubkey, pubkey, sizeof(s_pubkey));
            s_identity_ready = true;
        }
        if (ok) memcpy(pubkey_out, s_pubkey, 32);
        zcl_mutex_unlock(&s_lock);
    }
    memory_cleanse(seed, sizeof(seed));
    return ok;
}

/* Caller holds the lock. */
static struct fleet_board_peer_slot *fleet_board_slot(int64_t peer_id,
                                                      int64_t now)
{
    struct fleet_board_peer_slot *free_slot = NULL;
    struct fleet_board_peer_slot *stale_slot = NULL;
    for (size_t i = 0; i < FLEET_BOARD_PEER_SLOTS; i++) {
        if (s_peers[i].used && s_peers[i].peer_id == peer_id)
            return &s_peers[i];
        if (!s_peers[i].used && !free_slot)
            free_slot = &s_peers[i];
        if (s_peers[i].used && !stale_slot &&
            now - s_peers[i].last_activity >=
                FLEET_BOARD_SLOT_PROTECT_SECONDS)
            stale_slot = &s_peers[i];
    }
    if (!free_slot && !stale_slot)
        return NULL;
    struct fleet_board_peer_slot *slot = free_slot ? free_slot : stale_slot;
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->peer_id = peer_id;
    slot->window_start = now;
    slot->last_activity = now;
    return slot;
}

/* True when this peer is inside its frame budget for the current window. */
static bool fleet_board_admit(int64_t peer_id, int64_t now)
{
    fleet_board_lock();
    struct fleet_board_peer_slot *slot = fleet_board_slot(peer_id, now);
    if (!slot) {
        zcl_mutex_unlock(&s_lock);
        return false;
    }
    slot->last_activity = now;
    if (now - slot->window_start >= FLEET_BOARD_PEER_WINDOW_SECONDS) {
        slot->window_start = now;
        slot->frames = 0;
    }
    if (now - s_receive_window_start >= FLEET_BOARD_PEER_WINDOW_SECONDS) {
        s_receive_window_start = now;
        s_receive_frames = 0;
    }
    bool ok = slot->frames < FLEET_BOARD_PEER_FRAMES_PER_WINDOW &&
              s_receive_frames < FLEET_BOARD_RECEIVE_FRAMES_PER_WINDOW;
    if (ok) {
        slot->frames++;
        s_receive_frames++;
    }
    zcl_mutex_unlock(&s_lock);
    return ok;
}

static bool fleet_board_announce_due(int64_t peer_id, int64_t now)
{
    fleet_board_lock();
    struct fleet_board_peer_slot *slot = fleet_board_slot(peer_id, now);
    if (slot)
        slot->last_activity = now;
    bool due = slot && now - slot->last_announce >=
                           FLEET_BOARD_ANNOUNCE_PERIOD_SECONDS;
    if (due)
        slot->last_announce = now;
    zcl_mutex_unlock(&s_lock);
    return due;
}

/* Commit an inventory page only if this is still the same peer and page.
 * Sending happens without the board lock, so a reclaimed slot must never
 * inherit a former peer's progress. Caller may reset only after a verified
 * empty page; a non-empty page advances only after its frame was sent. */
static bool fleet_board_inventory_cursor_commit(int64_t peer_id,
                                                int64_t before_seq,
                                                int64_t last_seq,
                                                bool end_page)
{
    fleet_board_lock();
    struct fleet_board_peer_slot *slot = NULL;
    for (size_t i = 0; i < FLEET_BOARD_PEER_SLOTS; i++)
        if (s_peers[i].used && s_peers[i].peer_id == peer_id) {
            slot = &s_peers[i];
            break;
        }
    bool committed = slot && slot->inventory_before_seq == before_seq &&
                     (end_page || last_seq > 0);
    if (committed)
        slot->inventory_before_seq = end_page ? 0 : last_seq;
    zcl_mutex_unlock(&s_lock);
    return committed;
}

static bool fleet_board_inventory_cursor_read(int64_t peer_id,
                                              int64_t *before_seq)
{
    if (!before_seq)
        return false;
    fleet_board_lock();
    bool found = false;
    for (size_t i = 0; i < FLEET_BOARD_PEER_SLOTS; i++)
        if (s_peers[i].used && s_peers[i].peer_id == peer_id) {
            *before_seq = s_peers[i].inventory_before_seq;
            found = true;
            break;
        }
    zcl_mutex_unlock(&s_lock);
    return found;
}

#ifdef ZCL_TESTING
bool boot_fleet_board_admit_for_testing(int64_t peer_id, int64_t now)
{
    return fleet_board_admit(peer_id, now);
}

bool boot_fleet_board_announce_due_for_testing(int64_t peer_id, int64_t now)
{
    return fleet_board_announce_due(peer_id, now);
}

int64_t boot_fleet_board_inventory_cursor_for_testing(int64_t peer_id)
{
    int64_t before_seq = -1;
    return fleet_board_inventory_cursor_read(peer_id, &before_seq)
        ? before_seq : -1;
}

bool boot_fleet_board_inventory_cursor_commit_for_testing(
    int64_t peer_id, int64_t before_seq, int64_t last_seq, bool end_page)
{
    return fleet_board_inventory_cursor_commit(peer_id, before_seq, last_seq,
                                               end_page);
}
#endif

static struct node_db *fleet_board_db(void)
{
    fleet_board_lock();
    struct node_db *ndb = s_svc ? (s_svc->mesh_db ? s_svc->mesh_db : s_svc->node_db) : NULL;
    zcl_mutex_unlock(&s_lock);
    return ndb && ndb->open ? ndb : NULL;
}

static bool fleet_board_send(struct msg_processor *mp, struct p2p_node *node,
                             const uint8_t *frame, size_t frame_len)
{
    if (!mp || !mp->params || !node || !frame || !frame_len)
        return false;
    if (!p2p_node_begin_message(node, "zpkgswm", mp->params->pchMessageStart)) {
        LOG_WARN("net.fleet_board", "begin_message failed for peer %lld",
                 (long long)node->id);
        return false;
    }
    p2p_node_write_message_data(node, frame, frame_len);
    if (!p2p_node_end_message(node)) {
        LOG_WARN("net.fleet_board", "end_message failed for peer %lld",
                 (long long)node->id);
        return false;
    }
    return true;
}

static void fleet_board_offend(struct msg_processor *mp, struct p2p_node *node,
                               enum fleet_board_result why)
{
    if (!mp || !mp->net_mgr || !node)
        return;
    char context[96];
    (void)snprintf(context, sizeof(context), "fleet board: %s",
                   fleet_board_result_string(why));
    peer_scoring_record(mp->net_mgr, node, PEER_OFFENCE_INVALID_PAYLOAD,
                        context);
}

/* Decode has already established that the bytes are a well-formed post. A
 * local quota or storage failure says nothing about the sending peer, so it
 * must be dropped without turning our full board into their offence. */
static bool fleet_board_ingest_refused_locally(enum fleet_board_result result)
{
    return result == FLEET_BOARD_ERR_CAPACITY ||
           result == FLEET_BOARD_ERR_BUSY ||
           result == FLEET_BOARD_ERR_ARGS ||
           /* The append failed inside OUR store. The peer relayed a post
            * that decoded, verified and passed every admission rule, so a
            * database fault on this box must never become their offence. */
           result == FLEET_BOARD_ERR_STORAGE ||
           /* A role is THIS box's decision about the author's key. The peer
            * that relayed the post did nothing wrong and often is not even
            * the author, so scoring it for our own policy would ban the
            * relays a fleet depends on. */
           result == FLEET_BOARD_ERR_ROLE ||
           /* The public quota counts the AUTHOR's key against THIS store.
            * A relay forwarding a busy author's posts is not that author;
            * scoring it banned whole fleet hosts for 24 h. */
           result == FLEET_BOARD_ERR_QUOTA ||
           result == FLEET_BOARD_ERR_WIKI_QUOTA ||
           result == FLEET_BOARD_ERR_WIKI_FULL;
}

uint64_t boot_fleet_board_grandfather_truncated_count(void)
{
    return atomic_load_explicit(&s_grandfather_truncated,
                                memory_order_relaxed);
}

uint64_t boot_fleet_board_role_refused_count(void)
{
    return atomic_load_explicit(&s_role_refused, memory_order_relaxed);
}

/* A peer that resends a post this box refuses locally can do so every second;
 * one line per window, the rest counted, keeps it from filling the log. */
static void fleet_board_log_ingest_dropped(const struct p2p_node *node,
                                           enum fleet_board_result r,
                                           int64_t now)
{
    uint64_t skipped = 0;
    if (boot_fleet_roster_log_due(BOOT_FLEET_ROSTER_LOG_INGEST_DROPPED, now,
                                  &skipped))
        LOG_WARN("net.fleet_board",
                 "dropped post from peer %lld: %s (%llu more since the "
                 "last line)", (long long)node->id,
                 fleet_board_result_string(r), (unsigned long long)skipped);
}

/* Announce this node's newest ids to one peer. The public INV path carries
 * public posts only: a fleet-scoped id announced here would already reveal
 * that a fleet-private post exists, which is exactly what the scope is meant
 * to keep off the public network. Fleet posts move between fleet members
 * over directed paired channels, never over this flood. */
static void fleet_board_announce_to(struct msg_processor *mp,
                                    struct p2p_node *node, int64_t now)
{
    struct node_db *ndb = fleet_board_db();
    if (!ndb)
        return;
    int64_t before_seq = 0;
    if (!fleet_board_inventory_cursor_read(node->id, &before_seq))
        return;
    uint8_t ids[FLEET_BOARD_FRAME_IDS_MAX][32];
    int64_t last_seq = 0;
    int n = db_fleet_board_ids_before(ndb, now, before_seq, true, ids,
                                      FLEET_BOARD_FRAME_IDS_MAX, &last_seq);
    if (n < 0)
        return;
    if (n == 0) {
        (void)fleet_board_inventory_cursor_commit(node->id, before_seq, 0,
                                                  true);
        return;
    }
    uint8_t frame[FLEET_BOARD_FRAME_MAX];
    size_t frame_len = 0;
    if (fleet_board_frame_encode_ids(FLEET_BOARD_FRAME_INV, ids, (size_t)n,
                                     frame, sizeof(frame),
                                     &frame_len) != FLEET_BOARD_OK)
        return;
    if (fleet_board_send(mp, node, frame, frame_len))
        (void)fleet_board_inventory_cursor_commit(node->id, before_seq,
                                                  last_seq, false);
}

void boot_fleet_board_tick(struct msg_processor *mp, struct p2p_node *node,
                           void *ctx)
{
    (void)ctx;
    if (!mp || !node)
        return;
    /* The process-path caller runs before inbound version handling. Do not
     * send board traffic or consume the announce window until negotiation
     * is complete. The send-cycle caller reaches this only once the peer
     * is already eligible, inbound or outbound. */
    enum peer_state state = atomic_load(&node->state);
    if (state < PEER_HANDSHAKE_COMPLETE || state > PEER_SNAPSHOT_RECEIVING ||
        atomic_load(&node->disconnect) ||
        !peer_supports_fast_sync(node->services))
        return;
    int64_t now = (int64_t)platform_time_wall_time_t();
    bool due = fleet_board_announce_due(node->id, now);
    if (due)
        fleet_board_announce_to(mp, node, now);
}

/* INV: ask back for every announced id this node does not hold. */
static void fleet_board_handle_inv(struct msg_processor *mp,
                                   struct p2p_node *node,
                                   const uint8_t (*ids)[32], size_t count,
                                   struct node_db *ndb)
{
    uint8_t wanted[FLEET_BOARD_FRAME_IDS_MAX][32];
    size_t n_wanted = 0;
    for (size_t i = 0; i < count && n_wanted < FLEET_BOARD_FRAME_IDS_MAX; i++) {
        if (!db_fleet_board_have(ndb, ids[i])) {
            memcpy(wanted[n_wanted], ids[i], 32);
            n_wanted++;
        }
    }
    if (!n_wanted)
        return;
    uint8_t frame[FLEET_BOARD_FRAME_MAX];
    size_t frame_len = 0;
    if (fleet_board_frame_encode_ids(FLEET_BOARD_FRAME_GET, wanted, n_wanted,
                                     frame, sizeof(frame),
                                     &frame_len) != FLEET_BOARD_OK)
        return;
    (void)fleet_board_send(mp, node, frame, frame_len);
}

static const uint8_t *fleet_board_public_peer(
    const struct p2p_node *node, struct noise_transport_snapshot *snapshot)
{
    if (!node->transport ||
        !noise_transport_snapshot(node->transport, snapshot))
        return NULL;
    return snapshot->remote_static;
}

/* GET: serve every requested id this node holds, one post per frame. Serving
 * is bounded by the id ceiling the request frame itself carries. A
 * fleet-scoped post is never served on this public path even when asked for
 * by id: the requester learning the id does not make the post public, and
 * fleet carriage is a directed paired-channel affair, not a flood verb. */
static void fleet_board_handle_get(struct msg_processor *mp,
                                   struct p2p_node *node,
                                   const uint8_t (*ids)[32], size_t count,
                                   struct node_db *ndb)
{
    struct noise_transport_snapshot snapshot = {0};
    const uint8_t *peer = fleet_board_public_peer(node, &snapshot);
    for (size_t i = 0; i < count; i++) {
        struct db_fleet_board_post row;
        if (!db_fleet_board_post_find(ndb, ids[i], &row))
            continue;
        if (row.post.scope == FLEET_BOARD_SCOPE_FLEET)
            continue;
        uint8_t frame[FLEET_BOARD_FRAME_PQ_MAX];
        size_t frame_len = 0;
        if (fleet_board_frame_encode_post(&row.post, frame, sizeof(frame),
                                          &frame_len) != FLEET_BOARD_OK)
            continue;
        if (!fleet_board_send(mp, node, frame, frame_len))
            return;
        board_delivery_note_pull(row.post.id, peer, board_now());
    }
}

/* A completed fast-sync peer other than `source`: one the public INV path
 * may talk to. The same test the flood and the periodic announce apply. */
static bool fleet_board_relay_target(const struct p2p_node *peer,
                                     const struct p2p_node *source)
{
    if (!peer || peer == source || peer->id == source->id)
        return false;
    enum peer_state state = atomic_load(&peer->state);
    return state >= PEER_HANDSHAKE_COMPLETE &&
           !atomic_load(&peer->disconnect) &&
           peer_supports_fast_sync(peer->services);
}

/* A public post `source` delivered and this node just stored for the first
 * time: one inventory line naming it to every other peer, now, rather than
 * at each peer's next FLEET_BOARD_ANNOUNCE_PERIOD_SECONDS announce. Never
 * back to the peer it came from. Only a NEW store relays, so each node
 * RELAYS a given id to a given peer at most once whatever the topology: in a
 * cycle the post comes back as already held, stores nothing, and stops. A
 * peer that holds it says nothing; the rest ask for it with GET as before.
 * The relay suppresses nothing else: each peer's periodic announce still
 * walks its inventory cursor over every held public id, this one included,
 * exactly as before.
 *
 * The bound on a peer posting many valid posts: each relay is triggered by
 * one POST frame that fleet_board_admit let in, so a peer causes at most
 * FLEET_BOARD_PEER_FRAMES_PER_WINDOW relays per FLEET_BOARD_PEER_WINDOW_SECONDS
 * and all peers together FLEET_BOARD_RECEIVE_FRAMES_PER_WINDOW; each relay
 * is one id line (one INV frame) per other peer, and only for a post that
 * passed signature, expiry, public quota and capacity checks. */
static void fleet_board_relay(struct msg_processor *mp,
                              const struct p2p_node *source,
                              const uint8_t id[32])
{
    if (!mp || !mp->net_mgr || !mp->params || !source)
        return;
    uint8_t ids[1][32];
    memcpy(ids[0], id, 32);
    uint8_t frame[FLEET_BOARD_FRAME_MAX];
    size_t frame_len = 0;
    if (fleet_board_frame_encode_ids(FLEET_BOARD_FRAME_INV, ids, 1, frame,
                                     sizeof(frame),
                                     &frame_len) != FLEET_BOARD_OK)
        return;
    struct net_manager *nm = mp->net_mgr;
    uint64_t sent = 0;
    zcl_mutex_lock(&nm->cs_nodes);
    for (size_t i = 0; i < nm->num_nodes; i++)
        if (fleet_board_relay_target(nm->nodes[i], source) &&
            fleet_board_send(mp, nm->nodes[i], frame, frame_len))
            sent++;
    zcl_mutex_unlock(&nm->cs_nodes);
    atomic_fetch_add_explicit(&s_relayed, sent, memory_order_relaxed);
}

uint64_t boot_fleet_board_relayed_count(void)
{
    return atomic_load_explicit(&s_relayed, memory_order_relaxed);
}

/* One delivered POST frame: decode, ingest, and decide whose problem a
 * refusal is. Its own function so the multiplexer above stays a dispatch
 * table rather than a place where one leg's policy accumulates. */
static void fleet_board_handle_post(struct msg_processor *mp,
                                    struct p2p_node *node,
                                    const uint8_t *payload, size_t payload_len,
                                    struct node_db *ndb, int64_t now)
{
    struct fleet_board_post post;
    enum fleet_board_result r =
        fleet_board_frame_decode_post(payload, payload_len, &post);
    /* A kind this build does not know is a newer peer speaking, not a
     * broken one: drop the post without scoring whoever relayed it. */
    if (r == FLEET_BOARD_ERR_KIND)
        return;
    if (r != FLEET_BOARD_OK) {
        fleet_board_offend(mp, node, r);
        return;
    }
    bool stored = false;
    /* ZRC 0012 step 2: with an armed roster, a fleet-scope post from a key
     * that is not on it is not accepted, and a roster row is stored only if
     * its seal verifies. Public scope never reaches the roster. The refusal
     * is this box's own policy about the author or the row, so the post is
     * dropped without scoring the relaying peer; the log line is rate
     * limited so a peer that keeps sending cannot fill the log. A head row
     * moves only over authenticated carriage: off this frame path it would
     * cost this thread the head store's lock per replay, for a row the
     * carriage lane brings anyway. */
    r = boot_fleet_roster_is_head_row(&post)
            ? FLEET_BOARD_ERR_SCOPE
            : boot_fleet_roster_screen_post(ndb, &post, now);
    if (r != FLEET_BOARD_OK) {
        uint64_t skipped = 0;
        if (boot_fleet_roster_log_due(BOOT_FLEET_ROSTER_LOG_POST_DROPPED,
                                      now, &skipped))
            LOG_WARN("net.fleet_board",
                     "dropped fleet post from peer %lld: %s (%llu more "
                     "since the last line)", (long long)node->id,
                     fleet_board_result_string(r),
                     (unsigned long long)skipped);
        return;
    }
    r = db_fleet_board_post_ingest(ndb, &post, now, &stored);
    if (r == FLEET_BOARD_ERR_ROLE)
        atomic_fetch_add_explicit(&s_role_refused, 1, memory_order_relaxed);
    if (r != FLEET_BOARD_OK) {
        /* An expired post is stale, not forged: peers legitimately relay
         * one whose ttl ran out in flight. Capacity, storage, role and
         * quota refusal are local receiver state. All other errors remain
         * sender-owned payload failures and keep their scoring
         * consequence. */
        if (fleet_board_ingest_refused_locally(r))
            fleet_board_log_ingest_dropped(node, r, now);
        else if (r != FLEET_BOARD_ERR_EXPIRED)
            fleet_board_offend(mp, node, r);
        return;
    }
    if (!stored)
        return;
    if (boot_fleet_roster_is_row(&post))
        boot_fleet_roster_invalidate();
    char id_hex[65];
    fleet_board_id_to_hex(post.id, id_hex);
    LOG_INFO("net.fleet_board", "stored %s post %.16s from peer %lld",
             fleet_board_kind_name(post.kind), id_hex, (long long)node->id);
    /* Announced only once durable, as a local post is; a fleet-scoped post
     * never rides this public path. */
    if (post.scope != FLEET_BOARD_SCOPE_FLEET)
        fleet_board_relay(mp, node, post.id);
}

bool boot_fleet_board_frame(struct msg_processor *mp, struct p2p_node *node,
                            const uint8_t *payload, size_t payload_len,
                            void *ctx)
{
    (void)ctx;
    bool pq = fleet_board_frame_is_pq(payload, payload_len);
    if (!pq && !fleet_board_frame_is_board(payload, payload_len))
        return false;
    if (!mp || !node)
        return true;

    int64_t now = (int64_t)platform_time_wall_time_t();
    /* Over the per-peer ceiling is a drop, never an offence: a peer that
     * talks too much has not lied, and scoring it would punish a node whose
     * board is simply busier than ours. */
    if (!fleet_board_admit(node->id, now))
        return true;

    struct node_db *ndb = fleet_board_db();
    if (!ndb)
        return true;    /* store not open: the board is quiet, not broken */

    uint8_t type = pq ? FLEET_BOARD_FRAME_POST
                      : fleet_board_frame_type(payload, payload_len);
    if (type == FLEET_BOARD_FRAME_INV || type == FLEET_BOARD_FRAME_GET) {
        uint8_t ids[FLEET_BOARD_FRAME_IDS_MAX][32];
        size_t count = 0;
        uint8_t decoded_type = 0;
        enum fleet_board_result r = fleet_board_frame_decode_ids(
            payload, payload_len, &decoded_type, ids,
            FLEET_BOARD_FRAME_IDS_MAX, &count);
        if (r != FLEET_BOARD_OK) {
            fleet_board_offend(mp, node, r);
            return true;
        }
        if (decoded_type == FLEET_BOARD_FRAME_INV)
            fleet_board_handle_inv(mp, node, ids, count, ndb);
        else
            fleet_board_handle_get(mp, node, ids, count, ndb);
        return true;
    }

    if (type == FLEET_BOARD_FRAME_POST) {
        fleet_board_handle_post(mp, node, payload, payload_len, ndb, now);
        return true;
    }

    fleet_board_offend(mp, node, FLEET_BOARD_ERR_KIND);
    return true;
}

void boot_fleet_board_announce(const uint8_t id[32])
{
    if (!id)
        return;
    fleet_board_lock();
    struct msg_processor *mp = s_svc ? s_svc->msg_processor : NULL;
    zcl_mutex_unlock(&s_lock);
    if (!mp)
        return;
    uint8_t ids[1][32];
    memcpy(ids[0], id, 32);
    uint8_t frame[FLEET_BOARD_FRAME_MAX];
    size_t frame_len = 0;
    if (fleet_board_frame_encode_ids(FLEET_BOARD_FRAME_INV, ids, 1, frame,
                                     sizeof(frame),
                                     &frame_len) != FLEET_BOARD_OK)
        return;
    /* One inventory line to every peer. Peers that already hold the id say
     * nothing; the rest ask for it. */
    msg_processor_flood_message(mp, "zpkgswm", frame, frame_len);
}

static enum fleet_board_result fleet_board_sign_legacy(struct fleet_board_post *post)
{
    if (fleet_board_crypto_policy_get() == FLEET_BOARD_CRYPTO_PQ_ONLY)
        return FLEET_BOARD_ERR_SIGNATURE;
    uint8_t seed[32], pubkey[32];
    char why[256];
    if (!boot_fleet_board_identity(seed, pubkey, why, sizeof(why))) {
        LOG_WARN("fleet.board", "cannot sign a post: %s", why);
        return FLEET_BOARD_ERR_SIGNATURE;
    }
    enum fleet_board_result r = fleet_board_post_sign(post, seed, pubkey);
    memory_cleanse(seed, sizeof(seed));
    return r;
}

static bool fleet_board_pq_room(const struct fleet_board_post *post)
{
    return post->scope == FLEET_BOARD_SCOPE_PUBLIC &&
        (post->kind == FLEET_BOARD_KIND_WIKI ||
         strcmp(post->room, "wiki") == 0 ||
         strcmp(post->room, "apps") == 0 ||
         strcmp(post->room, FLEET_BOARD_ROOM_CONTRIB) == 0);
}

static enum fleet_board_result fleet_board_sign_pq_file(
    struct fleet_board_post *post, const char *path)
{
    struct platform_private_file file;
    if (!platform_private_file_open_observation(path, &file))
        return FLEET_BOARD_ERR_SIGNATURE;
    uint8_t secret[FLEET_BOARD_PQ_SECRET_BYTES] = {0};
    uint64_t size = 0;
    bool ok = platform_private_file_validate_owner_private(&file) &&
              platform_private_file_size(&file, &size) &&
              size == sizeof(secret) &&
              platform_private_file_read_at(&file, secret, sizeof(secret), 0);
    platform_private_file_close(&file);
    enum fleet_board_result r = ok ? fleet_board_post_sign_pq(post, secret)
                                  : FLEET_BOARD_ERR_SIGNATURE;
    memory_cleanse(secret, sizeof(secret));
    return r;
}

static enum fleet_board_result fleet_board_sign_local(struct fleet_board_post *post)
{
    enum fleet_board_result shape = fleet_board_post_validate(post);
    if (shape != FLEET_BOARD_OK)
        return shape;
    const char *path = getenv("ZCL_FLEET_BOARD_PQ_KEY");
    if (path && fleet_board_pq_room(post))
        return fleet_board_sign_pq_file(post, path);
    return fleet_board_sign_legacy(post);
}

static enum fleet_board_result fleet_board_review_prepare(
    struct fleet_board_post *post, bool *typed)
{
    *typed = false;
    if (post->kind != FLEET_BOARD_KIND_WIKI) return FLEET_BOARD_OK;
    struct json_value review;
    enum fleet_wiki_review_status kind = fleet_wiki_review_parse(
        post->text, post->text_len, &review, NULL);
    if (kind == FLEET_WIKI_REVIEW_VALID)
        (void)fleet_board_id_from_hex(json_get_str(json_get(&review, "target")), post->ref);
    json_free(&review);
    if (kind == FLEET_WIKI_REVIEW_INVALID || kind == FLEET_WIKI_REVIEW_ALLOC_FAILED)
        return FLEET_BOARD_ERR_TEXT;
    *typed = kind == FLEET_WIKI_REVIEW_VALID;
    return FLEET_BOARD_OK;
}

static enum fleet_board_result fleet_board_review_publish(
    struct node_db *ndb, struct fleet_board_post *post, int64_t now)
{
    char marker[65];
    fleet_board_id_to_hex(post->id, marker);
    (void)snprintf(post->receipt, sizeof(post->receipt), "review-v1:%s", marker);
    enum fleet_board_result r = fleet_board_sign_local(post);
    if (r != FLEET_BOARD_OK) return r;
    static const uint8_t zero[32];
    const uint8_t *expected = memcmp(post->supersedes, zero, 32) ? post->supersedes : NULL;
    struct db_fleet_board_post out;
    enum fleet_board_result refusal = FLEET_BOARD_OK;
    enum fleet_board_wiki_write_status written =
        db_fleet_board_wiki_write(ndb, post, expected, now, &out, &refusal);
    if (written != FLEET_WIKI_WRITE_OK && written != FLEET_WIKI_WRITE_REPLAY)
        return refusal != FLEET_BOARD_OK ? refusal : FLEET_BOARD_ERR_STORAGE;
    if (written == FLEET_WIKI_WRITE_OK && post->scope != FLEET_BOARD_SCOPE_FLEET)
        boot_fleet_board_announce(out.post.id);
    return FLEET_BOARD_OK;
}


/* Longest a local publish waits for the node's own open transaction or write
 * lock to clear before it reports BOARD_BUSY. Peer ingest never waits. */
#define FLEET_BOARD_PUBLISH_WAIT_MS 100

static bool fleet_board_is_app_offer(const struct fleet_board_post *post)
{
    struct zcl_app_offer offer;
    return post && post->kind == FLEET_BOARD_KIND_OFFER &&
           post->scope == FLEET_BOARD_SCOPE_PUBLIC &&
           strcmp(post->room, "apps") == 0 &&
           zcl_app_offer_parse(post->text, post->text_len, &offer);
}

enum fleet_board_result boot_fleet_board_sign_app_offer(struct fleet_board_post *post)
{
    if (!fleet_board_is_app_offer(post)) return FLEET_BOARD_ERR_ARGS;
    /* Recurring host jobs pin the existing online host identity. */
    return fleet_board_sign_legacy(post);
}

bool boot_fleet_board_validate_app_offer(const struct fleet_board_post *post,
                                         const uint8_t local_host[32])
{
    return local_host && fleet_board_is_app_offer(post) &&
           memcmp(local_host, post->host_pubkey, 32) == 0 &&
           fleet_board_post_verify(post) == FLEET_BOARD_OK;
}

enum fleet_board_result boot_fleet_board_append_app_offer_nowait(
    struct node_db *writer, struct fleet_board_post *post,
    const uint8_t local_host[32], int64_t now, bool *stored)
{
    if (stored) *stored = false;
    if (!post || !local_host || post->kind != FLEET_BOARD_KIND_OFFER ||
        post->scope != FLEET_BOARD_SCOPE_PUBLIC || strcmp(post->room, "apps") ||
        memcmp(local_host, post->host_pubkey, 32) != 0)
        return FLEET_BOARD_ERR_ARGS;
    return db_fleet_board_post_ingest_nowait(writer, post, now, stored);
}

enum fleet_board_result boot_fleet_board_publish(
    struct fleet_board_post *post, int64_t now)
{
    return boot_fleet_board_publish_to(post, now, NULL, NULL);
}

/* After a stored publish: announce a public post, offer a new fleet post to
 * the push queue for every connected peer a pull would serve it to (and the
 * caller's hint), and account for a hint that had nothing to ride. Returns
 * what was done with the hint. */
static enum fleet_board_push_hint fleet_board_after_store(
    const struct fleet_board_post *post, bool stored, const char *push_to)
{
    uint8_t own[32];
    bool have_own = boot_fleet_board_public_identity(own);
    if (post->scope != FLEET_BOARD_SCOPE_FLEET) {
        boot_fleet_board_announce(post->id);
        return push_to ? boot_fleet_board_fleet_push_enqueue_to(
                             post, have_own ? own : NULL, push_to)
                       : FLEET_BOARD_PUSH_HINT_NONE;
    }
    if (stored)
        boot_fleet_board_wake_note();
    if (stored && (have_own || push_to))
        return boot_fleet_board_fleet_push_enqueue_all(
            post, have_own ? own : NULL, push_to);
    return push_to ? boot_fleet_board_fleet_push_hint_unused(push_to)
                   : FLEET_BOARD_PUSH_HINT_NONE;
}

enum fleet_board_result boot_fleet_board_publish_to_detail(
    struct fleet_board_post *post, int64_t now, const char *push_to,
    enum fleet_board_push_hint *hint_out,
    enum fleet_board_quota_cause *quota_cause_out)
{
    enum fleet_board_push_hint unused;
    if (!hint_out)
        hint_out = &unused;
    *hint_out = FLEET_BOARD_PUSH_HINT_NONE;
    if (quota_cause_out)
        *quota_cause_out = FLEET_BOARD_QUOTA_NONE;
    if (!post)
        return FLEET_BOARD_ERR_ARGS;
    struct node_db *ndb = fleet_board_db();
    if (!ndb)
        return FLEET_BOARD_ERR_ARGS;
    bool typed;
    enum fleet_board_result r = fleet_board_review_prepare(post, &typed);
    if (r != FLEET_BOARD_OK) return r;
    r = fleet_board_sign_local(post);
    if (r != FLEET_BOARD_OK)
        return r;
    /* A roster or head row is stored here only if its seal verifies, exactly
     * as it would be off the wire: the local RPC is an ingest path too. */
    if (boot_fleet_roster_is_row(post) ||
        boot_fleet_roster_is_head_row(post)) {
        r = boot_fleet_roster_screen_post(ndb, post, now);
        if (r != FLEET_BOARD_OK)
            return r;
    }

    if (typed) {
        r = fleet_board_review_publish(ndb, post, now);
        if (r == FLEET_BOARD_OK && push_to)
            *hint_out = boot_fleet_board_fleet_push_hint_unused(push_to);
        return r;
    }
    bool stored = false;
    r = db_fleet_board_post_ingest_wait_detail(
        ndb, post, now, FLEET_BOARD_PUBLISH_WAIT_MS, &stored, quota_cause_out);
    if (r != FLEET_BOARD_OK)
        return r;
    if (boot_fleet_roster_is_row(post))
        boot_fleet_roster_invalidate();
    /* Announced only after it is durable: a post the fleet can ask for but
     * this node cannot serve is a promise nobody can keep. A fleet-scoped
     * post is durable here and readable locally, but its id is never flooded
     * on the public inventory path; a new one is offered to the push queue,
     * which the board lane drains (config/boot_fleet_board.h, PUSH). */
    *hint_out = fleet_board_after_store(post, stored, push_to);
    return FLEET_BOARD_OK;
}

enum fleet_board_result boot_fleet_board_publish_to(
    struct fleet_board_post *post, int64_t now, const char *push_to,
    enum fleet_board_push_hint *hint_out)
{
    return boot_fleet_board_publish_to_detail(post, now, push_to, hint_out,
                                              NULL);
}

enum fleet_board_wiki_write_status boot_fleet_board_wiki_write(
    struct fleet_board_post *post, const uint8_t *expected, int64_t now,
    struct db_fleet_board_post *out, enum fleet_board_result *refusal)
{
    struct node_db *ndb = fleet_board_db();
    if (!post || !ndb || !out || !refusal) {
        LOG_WARN("fleet.board", "wiki mutation signing context unavailable");
        return FLEET_WIKI_WRITE_ARGS;
    }
    bool typed;
    *refusal = fleet_board_review_prepare(post, &typed);
    if (*refusal != FLEET_BOARD_OK) return FLEET_WIKI_WRITE_REFUSED;
    *refusal = fleet_board_sign_local(post);
    if (*refusal != FLEET_BOARD_OK) return FLEET_WIKI_WRITE_REFUSED;
    enum fleet_board_wiki_write_status status =
        db_fleet_board_wiki_write(ndb, post, expected, now, out, refusal);
    if (status == FLEET_WIKI_WRITE_OK && post->scope == FLEET_BOARD_SCOPE_FLEET)
        boot_fleet_board_wake_note();
    else if (status == FLEET_WIKI_WRITE_OK)
        boot_fleet_board_announce(out->post.id);
    return status;
}
