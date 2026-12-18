/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The fleet roster and its relay gate. See config/boot_fleet_roster.h
 *          for the contract (ZRC 0012 step 2).
 *
 * The roster is derived, never stored on its own: it is the set of signing
 * keys named by the root-sealed lines held in FLEET-scope roster notes of
 * this node's board store, which db_fleet_board_post_ingest already saves
 * through the ActiveRecord lifecycle. On a box with a root, only a row whose
 * seal verified is stored (boot_fleet_roster_screen_post); a box with no root
 * stores what it is given, and a store can outlive a change of root, so the
 * scan never assumes a stored row verifies. A cached copy lives in memory for a
 * few seconds and is dropped the moment a roster row arrives.
 *
 * Anyone who may post can copy a sealed line, and a copy verifies. So no bound
 * here counts rows: the scan walks every row, the line it has proven costs a
 * hash, and a line it has not is checked in turn. Copies and junk can cost time;
 * they cannot take a genuine line's place.
 *
 * COST. A fleet post from an already-listed peer costs a memcmp over at most
 * BOOT_FLEET_ROSTER_MAX keys: zero signature verifies on the cached path. A
 * roster row costs one Ed25519 verify at ingest, a refused copy none. A rebuild
 * hashes every stored roster note and verifies each DISTINCT line it has not
 * proven, at most BOOT_FLEET_ROSTER_SCAN_ROWS of them, one rebuild at a time. */

#include "config/boot_fleet_roster.h"

#include "config/boot_endpoint_records.h"
#include "config/boot_fleet_board.h"
#include "config/runtime.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/time_compat.h"
#include "crypto/sha256.h"
#include "models/fleet_board_post.h"
#include "util/fleet_roster_check.h"
#include "util/log_macros.h"
#include "util/sync.h"
#include "vcs/zendp_swarm.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define ROSTER_LOG "fleet.roster"

enum snap_state {
    SNAP_UNARMED = 0,
    SNAP_READY,
    SNAP_UNVERIFIABLE,
};

struct roster_snap {
    struct node_db *ndb;
    struct node_db *chain;
    uint64_t generation;
    int64_t built_at;
    bool valid;
    bool disabled;          /* -fleetrostergate=0: not enforced on this box */
    enum snap_state state;
    size_t count;
    struct zcl_fleet_head head; /* the trusted head this snapshot was built
                                 * under: revocation outlives the roster
                                 * notes, so UNARMED still applies it */
    uint8_t keys[BOOT_FLEET_ROSTER_MAX][32];
};

/* The trusted root as seen through the seam and the chain projection. */
struct root_view {
    uint8_t root[32];
    enum zcl_fleet_root_state state;
    bool require;
    bool manager;
};

static zcl_mutex_t g_lock;        /* guards g_snap and g_logged */
static zcl_mutex_t g_build_lock;  /* one rebuild at a time */
static zcl_once_t g_lock_once = ZCL_ONCE_INIT;
static struct roster_snap g_snap;
static enum snap_state g_logged;  /* last state announced (under g_lock) */
static bool g_disabled_logged;    /* under g_lock */
static _Atomic uint64_t g_generation;
static _Atomic int g_gate;
static _Atomic uint64_t g_non_member;
static _Atomic uint64_t g_unverifiable;
static _Atomic uint64_t g_bad_rows;
static _Atomic uint64_t g_verifies;
static _Atomic uint64_t g_rebuilds;
static _Atomic uint64_t g_armed_events;
static _Atomic uint64_t g_lapse_events;
static _Atomic uint64_t g_heads_installed;
static _Atomic uint64_t g_heads_refused;
#ifdef ZCL_TESTING
static _Atomic int g_test_build_delay_ms;
#endif
static _Atomic int64_t g_log_last[BOOT_FLEET_ROSTER_LOG_KINDS];
static _Atomic uint64_t g_log_skipped[BOOT_FLEET_ROSTER_LOG_KINDS];

static void roster_lock_init(void)
{
    zcl_mutex_init(&g_lock);
    zcl_mutex_init(&g_build_lock);
}

static void roster_lock(void)
{
    (void)zcl_once_call(&g_lock_once, roster_lock_init);
    zcl_mutex_lock(&g_lock);
}

static void roster_unlock(void)
{
    zcl_mutex_unlock(&g_lock);
}

static bool build_trylock(void)
{
    (void)zcl_once_call(&g_lock_once, roster_lock_init);
    return zcl_mutex_trylock(&g_build_lock);
}

static void build_lock(void)
{
    (void)zcl_once_call(&g_lock_once, roster_lock_init);
    zcl_mutex_lock(&g_build_lock);
}

static void build_unlock(void)
{
    zcl_mutex_unlock(&g_build_lock);
}

void boot_fleet_roster_set_gate(enum boot_fleet_roster_gate gate)
{
    atomic_store_explicit(&g_gate, (int)gate, memory_order_relaxed);
    boot_fleet_roster_invalidate();
}

enum boot_fleet_roster_gate boot_fleet_roster_gate(void)
{
    int g = atomic_load_explicit(&g_gate, memory_order_relaxed);
    if (g == (int)BOOT_FLEET_ROSTER_GATE_ON)
        return BOOT_FLEET_ROSTER_GATE_ON;
    if (g == (int)BOOT_FLEET_ROSTER_GATE_OFF)
        return BOOT_FLEET_ROSTER_GATE_OFF;
    return BOOT_FLEET_ROSTER_GATE_DEFAULT;
}

bool boot_fleet_roster_is_row(const struct fleet_board_post *post)
{
    return post && post->scope == FLEET_BOARD_SCOPE_FLEET &&
           post->kind == FLEET_BOARD_KIND_NOTE &&
           strcmp(post->agent, BOOT_FLEET_ROSTER_AGENT) == 0;
}

bool boot_fleet_roster_is_head_row(const struct fleet_board_post *post)
{
    return post && post->scope == FLEET_BOARD_SCOPE_FLEET &&
           post->kind == FLEET_BOARD_KIND_NOTE &&
           strcmp(post->agent, BOOT_FLEET_ROSTER_HEAD_AGENT) == 0;
}

void boot_fleet_roster_invalidate(void)
{
    atomic_fetch_add_explicit(&g_generation, 1, memory_order_relaxed);
}

bool boot_fleet_roster_log_due(enum boot_fleet_roster_log_kind kind,
                               int64_t now, uint64_t *skipped)
{
    if ((unsigned)kind >= (unsigned)BOOT_FLEET_ROSTER_LOG_KINDS)
        return false;
    int64_t last = atomic_load_explicit(&g_log_last[kind],
                                        memory_order_relaxed);
    bool inside = last != 0 && now >= last &&
                  now - last < BOOT_FLEET_ROSTER_LOG_WINDOW_S;
    if (inside || !atomic_compare_exchange_strong_explicit(
                      &g_log_last[kind], &last, now, memory_order_relaxed,
                      memory_order_relaxed)) {
        atomic_fetch_add_explicit(&g_log_skipped[kind], 1,
                                  memory_order_relaxed);
        return false;
    }
    uint64_t left = atomic_exchange_explicit(&g_log_skipped[kind], 0,
                                             memory_order_relaxed);
    if (skipped)
        *skipped = left;
    return true;
}

/* Every Ed25519 verify the roster runs goes through here, so the count the
 * tests read is the count the node paid. */
static bool roster_verify(const char *line, const struct root_view *rv,
                          uint8_t signer[32], uint8_t box[32],
                          bool *sealed)
{
    const char *why = NULL;
    atomic_fetch_add_explicit(&g_verifies, 1, memory_order_relaxed);
    return zcl_fleet_roster_verify(line, rv->root, rv->state, rv->require,
                                   signer, box, sealed, &why);
}

/* ── the root, through the seam and the chain ────────────────────────── */

/* Boot and fleet status enter with node.db, carriage with mesh.db. Fold
 * the same board rows and share the same snapshot from either entry.
 * Keep a caller's standalone store when it is outside the runtime. */
static struct node_db *roster_chain(struct node_db *db)
{
    return db && db == app_runtime_mesh_db() ? app_runtime_node_db() : db;
}

static struct node_db *roster_store(struct node_db *db)
{
    if (!db || !db->open) return NULL;
    struct node_db *chain = roster_chain(db);
    if (!chain || !chain->open) return NULL;
    return db == app_runtime_node_db() ? app_runtime_mesh_db() : db;
}

static enum zcl_fleet_root_state roster_anchor_state(struct node_db *ndb,
                                                     const uint8_t root[32])
{
    struct zendp_anchor a;
    /* Only the chain database holds ZID anchor state. */
    ndb = roster_chain(ndb);
    if (!ndb || !ndb->open || !boot_endpoint_anchor_from_db(ndb, root, &a))
        return ZCL_FLEET_ROOT_UNREADABLE;
    switch (a.state) {
    case ZENDP_ANCHOR_ABSENT: return ZCL_FLEET_ROOT_NOT_ANCHORED;
    case ZENDP_ANCHOR_ACTIVE: return ZCL_FLEET_ROOT_ACTIVE;
    case ZENDP_ANCHOR_ROTATED: return ZCL_FLEET_ROOT_ROTATED;
    case ZENDP_ANCHOR_REVOKED: return ZCL_FLEET_ROOT_REVOKED;
    case ZENDP_ANCHOR_UNKNOWN: break;
    }
    return ZCL_FLEET_ROOT_UNREADABLE;
}

/* Fill `rv`. UNARMED: this box trusts no root. READY: `rv` is usable.
 * UNVERIFIABLE: a root is recorded and cannot be read. */
static enum snap_state roster_root_read(struct node_db *ndb,
                                        struct root_view *rv)
{
    bool present = false;
    memset(rv, 0, sizeof *rv);
    if (!zcl_fleet_roster_root(rv->root, &present, &rv->manager)) {
        LOG_WARN(ROSTER_LOG, "the recorded fleet root cannot be read: no "
                 "fleet-scope relay until it can");
        return SNAP_UNVERIFIABLE;
    }
    if (!present)
        return SNAP_UNARMED;
    rv->state = roster_anchor_state(ndb, rv->root);
    rv->require = rv->state != ZCL_FLEET_ROOT_NOT_ANCHORED;
    return SNAP_READY;
}

/* The root as the gate sees it: -fleetrostergate=0 hides it, so nothing is
 * enforced on this box. */
static enum snap_state roster_root_view(struct node_db *ndb,
                                        struct root_view *rv, bool *disabled)
{
    *disabled = boot_fleet_roster_gate() == BOOT_FLEET_ROSTER_GATE_OFF;
    if (*disabled) {
        memset(rv, 0, sizeof *rv);
        return SNAP_UNARMED;
    }
    return roster_root_read(ndb, rv);
}

/* ── the scan ────────────────────────────────────────────────────────── */

/* Lines already proven under a given root and chain state, so a rebuild that
 * finds the same line again (the cache is rebuilt every few seconds and
 * whenever a roster row arrives) does not verify it again. Only a line that
 * verified is remembered, and only for the exact root, chain state and
 * require flag it verified under: a rotation or a revocation changes the
 * state and the memo is not consulted. Guarded by the build lock. */
struct memo_entry {
    uint8_t digest[SHA256_OUTPUT_SIZE];
    uint8_t signer[32];
    uint8_t box[32];        /* the key a roster head revokes, checked on
                             * every use: the head can change under a memo */
};

struct line_memo {
    bool valid;
    uint8_t root[32];
    enum zcl_fleet_root_state state;
    bool require;
    size_t n;
    struct memo_entry e[BOOT_FLEET_ROSTER_SCAN_ROWS];
};

static struct line_memo g_memo;
/* Unproven lines, behind the newest SCAN_NEWEST, that the next rebuild passes
 * over, so rebuilds take turns when more of them are held than one may check.
 * Guarded by the build lock. */
enum { SCAN_NEWEST = BOOT_FLEET_ROSTER_SCAN_ROWS / 2 };
static size_t g_scan_skip;

static bool memo_matches(const struct line_memo *m, const struct root_view *rv)
{
    return m->valid && m->state == rv->state && m->require == rv->require &&
           memcmp(m->root, rv->root, 32) == 0;
}

static const struct memo_entry *memo_find(
    const struct line_memo *m, const uint8_t digest[SHA256_OUTPUT_SIZE])
{
    for (size_t i = 0; i < m->n; i++)
        if (memcmp(m->e[i].digest, digest, SHA256_OUTPUT_SIZE) == 0)
            return &m->e[i];
    return NULL;
}

static void memo_add(struct line_memo *m,
                     const uint8_t digest[SHA256_OUTPUT_SIZE],
                     const uint8_t signer[32], const uint8_t box[32])
{
    if (m->n >= BOOT_FLEET_ROSTER_SCAN_ROWS)
        return;
    memcpy(m->e[m->n].digest, digest, SHA256_OUTPUT_SIZE);
    memcpy(m->e[m->n].signer, signer, 32);
    memcpy(m->e[m->n].box, box, 32);
    m->n++;
}

/* A line this scan will check once the walk is over and the store is let go. */
struct scan_pending {
    uint8_t id[32];
    uint8_t digest[SHA256_OUTPUT_SIZE];
};

struct scan_acc {
    struct node_db *ndb;
    struct roster_snap *snap;
    const struct root_view *rv;
    unsigned sealed;        /* rows whose seal verified */
    unsigned refused;       /* sealed, but the root's chain state refuses */
    unsigned bad;           /* roster-shaped rows that are not sealed */
    unsigned dropped;       /* member keys past the roster bound */
    unsigned copies;        /* republished copies skipped by digest */
    unsigned deferred;      /* unproven rows left for a later rebuild */
    bool memo_ok;           /* g_memo was made under this root and state */
    bool unreadable;        /* a row to check no longer reads back */
    size_t unknown;         /* unproven rows met by the walk */
    size_t proved;          /* of those, proved by this scan: the next walk
                             * no longer numbers them */
    size_t skip;            /* g_scan_skip as this scan began */
    size_t n_pending;
    struct scan_pending pending[BOOT_FLEET_ROSTER_SCAN_ROWS];
    size_t n_seen;
    /* Room for every line the memo can prove and every line pending. */
    uint8_t seen[2 * BOOT_FLEET_ROSTER_SCAN_ROWS][SHA256_OUTPUT_SIZE];
    unsigned revoked;       /* verified, but the head revokes the box */
    struct zcl_fleet_head head; /* loaded once for this rebuild */
    struct line_memo next;  /* what this scan proved, kept for the next */
};

static void snap_add_key(struct scan_acc *acc, const uint8_t key[32])
{
    static const uint8_t none[32];
    struct roster_snap *s = acc->snap;
    if (memcmp(key, none, 32) == 0)
        return;
    for (size_t i = 0; i < s->count; i++)
        if (memcmp(s->keys[i], key, 32) == 0)
            return;
    if (s->count >= BOOT_FLEET_ROSTER_MAX) {
        acc->dropped++;
        return;
    }
    memcpy(s->keys[s->count++], key, 32);
}

/* Has a row with this exact text already been judged in this scan? A line
 * is republished every 10 days and the old copy lives 30, so a roster holds
 * up to three copies of each, and any key may write more; the digest makes each
 * distinct line cost one verify, not one per copy. A line left for a later
 * rebuild takes no slot here. */
static bool scan_seen(const struct scan_acc *acc,
                      const uint8_t digest[SHA256_OUTPUT_SIZE])
{
    for (size_t i = 0; i < acc->n_seen; i++)
        if (memcmp(acc->seen[i], digest, SHA256_OUTPUT_SIZE) == 0)
            return true;
    return false;
}

static void scan_remember(struct scan_acc *acc,
                          const uint8_t digest[SHA256_OUTPUT_SIZE])
{
    if (acc->n_seen < sizeof acc->seen / sizeof acc->seen[0])
        memcpy(acc->seen[acc->n_seen++], digest, SHA256_OUTPUT_SIZE);
}

static void scan_digest(const char *text, size_t len,
                        uint8_t digest[SHA256_OUTPUT_SIZE])
{
    struct sha256_ctx h;
    sha256_init(&h);
    sha256_write(&h, (const unsigned char *)text, len);
    sha256_finalize(&h, digest);
}

/* Is this box key in the head's revoked set? O(revoked), and the head was
 * loaded once for this rebuild. */
static bool head_revokes(const struct zcl_fleet_head *h, const uint8_t box[32])
{
    for (uint32_t i = 0; i < h->count; i++)
        if (memcmp(h->revoked[i], box, 32) == 0)
            return true;
    return false;
}

/* One verified line becomes a member unless the head revokes its box. The
 * memo keeps the line either way: the head can change under it. */
static void scan_member(struct scan_acc *acc, const uint8_t digest[],
                        const uint8_t signer[32], const uint8_t box[32])
{
    memo_add(&acc->next, digest, signer, box);
    if (head_revokes(&acc->head, box) || head_revokes(&acc->head, signer)) {
        acc->revoked++;
        return;
    }
    snap_add_key(acc, signer);
}

/* Does this rebuild check the next unproven line? The newest arrivals always:
 * with a root only sealed rows arrive, so a new line is proven at once whatever
 * older junk is held. Behind them, rebuilds take turns. */
static bool scan_turn(struct scan_acc *acc)
{
    size_t nth = acc->unknown++;
    if (nth < SCAN_NEWEST)
        return true;
    return nth - SCAN_NEWEST >= acc->skip &&
           acc->n_pending < BOOT_FLEET_ROSTER_SCAN_ROWS;
}

/* One stored row, from the walk. A line this root and state already proved is a
 * member here and now; any other waits its turn. The walk holds the store's read
 * open, so nothing is verified under it. */
static bool scan_line(const uint8_t id[32], const char *text, size_t len,
                      void *ctx)
{
    struct scan_acc *acc = ctx;
    uint8_t digest[SHA256_OUTPUT_SIZE];
    if (len == 0 || len >= ZCL_FLEET_ROSTER_LINE_MAX) {
        acc->bad++;
        return true;
    }
    scan_digest(text, len, digest);
    if (scan_seen(acc, digest)) {
        acc->copies++;
        return true;
    }
    const struct memo_entry *known =
        acc->memo_ok ? memo_find(&g_memo, digest) : NULL;
    if (known) {
        scan_remember(acc, digest);
        acc->sealed++;
        scan_member(acc, digest, known->signer, known->box);
        return true;
    }
    if (!scan_turn(acc)) {
        acc->deferred++;
        return true;
    }
    scan_remember(acc, digest);
    memcpy(acc->pending[acc->n_pending].id, id, 32);
    memcpy(acc->pending[acc->n_pending].digest, digest, SHA256_OUTPUT_SIZE);
    acc->n_pending++;
    return true;
}

/* Verify one pending line. Read by id first, which checks the row itself: a row
 * that no longer reads back may be the very row that names a member. */
static void scan_judge(const struct scan_pending *line, struct scan_acc *acc,
                       struct db_fleet_board_post *row)
{
    uint8_t signer[32], box[32];
    bool sealed = false;
    if (!db_fleet_board_post_find(acc->ndb, line->id, row)) {
        acc->unreadable = true;
        return;
    }
    bool ok = roster_verify(row->post.text, acc->rv, signer, box, &sealed);
    if (sealed)
        acc->sealed++;
    if (ok) {
        size_t held = acc->next.n;
        scan_member(acc, line->digest, signer, box);
        acc->proved += acc->next.n - held;
    } else if (sealed)
        acc->refused++;
    else
        acc->bad++;
    memset(signer, 0, sizeof signer);
}

static void scan_report(const struct scan_acc *acc)
{
    if (acc->bad) {
        atomic_fetch_add_explicit(&g_bad_rows, acc->bad,
                                  memory_order_relaxed);
        LOG_WARN(ROSTER_LOG,
                 "fleetboard.roster_signature_invalid: %u roster row(s) "
                 "were not sealed by the fleet root and add nobody",
                 acc->bad);
    }
    if (acc->dropped)
        LOG_WARN(ROSTER_LOG, "the roster holds more than %d members; %u "
                 "were left out", (int)BOOT_FLEET_ROSTER_MAX, acc->dropped);
    if (acc->revoked)
        LOG_WARN(ROSTER_LOG, "fleet_box_revoked: %u sealed roster row(s) "
                 "name a box the roster head revokes and add nobody",
                 acc->revoked);
    if (acc->refused)
        LOG_WARN(ROSTER_LOG, "the roster has %u sealed row(s) but the fleet "
                 "root's chain state refuses them: no fleet-scope relay",
                 acc->refused);
    if (acc->deferred)
        LOG_WARN(ROSTER_LOG, "the roster holds more unproven lines than one "
                 "rebuild checks: %u row(s) wait for a later one, and a member "
                 "among them is not seen until then", acc->deferred);
}

/* Fold the walked and verified rows into the snapshot. The memo of proven lines
 * is replaced by what this scan proved, so it never outlives its rows. */
static enum snap_state scan_fold(const struct root_view *rv,
                                 struct scan_acc *acc)
{
    scan_report(acc);
    size_t turn = acc->skip + (acc->n_pending > SCAN_NEWEST
                                   ? acc->n_pending - SCAN_NEWEST : 0);
    /* A line proved now is a memo hit on the next walk and is not numbered
     * there, so every unproven line behind it moves down by one. */
    size_t left = acc->unknown - acc->proved;
    turn = turn > acc->proved ? turn - acc->proved : 0;
    g_scan_skip = acc->deferred && turn + SCAN_NEWEST < left ? turn : 0;
    acc->next.valid = true;
    memcpy(acc->next.root, rv->root, 32);
    acc->next.state = rv->state;
    acc->next.require = rv->require;
    g_memo = acc->next;
    if (rv->state == ZCL_FLEET_ROOT_REVOKED ||
        rv->state == ZCL_FLEET_ROOT_ROTATED ||
        rv->state == ZCL_FLEET_ROOT_UNREADABLE) {
        LOG_WARN(ROSTER_LOG, "the fleet root is %s on chain: no fleet-scope "
                 "relay, whatever roster notes are held",
                 rv->state == ZCL_FLEET_ROOT_REVOKED ? "revoked"
                 : rv->state == ZCL_FLEET_ROOT_ROTATED ? "rotated"
                                                       : "unreadable");
        return SNAP_UNVERIFIABLE;
    }
    if (acc->refused)
        return SNAP_UNVERIFIABLE;
    if (acc->sealed == 0)
        return acc->deferred ? SNAP_UNVERIFIABLE : SNAP_UNARMED;
    return SNAP_READY;
}

/* Walk every stored roster note, then verify what the walk left pending. False
 * when the store could not be read in full. */
static bool scan_walk(struct node_db *ndb, int64_t now,
                      const struct root_view *rv, struct roster_snap *snap,
                      struct scan_acc *acc, struct db_fleet_board_post *row)
{
    acc->ndb = ndb;
    acc->snap = snap;
    acc->rv = rv;
    acc->memo_ok = memo_matches(&g_memo, rv);
    acc->skip = acc->memo_ok ? g_scan_skip : 0;
    snap->head = acc->head;
    if (!db_fleet_board_fleet_lines(ndb, now, BOOT_FLEET_ROSTER_AGENT,
                                    scan_line, acc))
        return false;
    for (size_t i = 0; i < acc->n_pending; i++)
        scan_judge(&acc->pending[i], acc, row);
    return !acc->unreadable;
}

/* Read every stored roster note and fold the roster rows. A read that fails
 * is UNVERIFIABLE, never "no roster": the store may hold the very rows that
 * name the members. */
static enum snap_state roster_scan(struct node_db *ndb, int64_t now,
                                   const struct root_view *rv,
                                   struct roster_snap *snap)
{
    struct db_fleet_board_post *row = zcl_calloc(1, sizeof *row,
                                                 "fleet_roster_scan");
    struct scan_acc *acc = zcl_calloc(1, sizeof *acc, "fleet_roster_acc");
    if (!row || !acc) {
        free(row);
        free(acc);
        return SNAP_UNVERIFIABLE;
    }
    /* The head is loaded ONCE here, not per peer. A head that exists and
     * cannot be trusted is not "nothing revoked": it admits nobody, by name,
     * until the owner repairs it. */
    zcl_fleet_roster_head(rv->root, &acc->head);
    if (acc->head.state == ZCL_FLEET_HEAD_FAILED) {
        LOG_WARN(ROSTER_LOG, "fleet_head_unreadable: the roster head cannot "
                 "be trusted (unreadable, corrupt, or not sealed by the "
                 "fleet root): no fleet-scope relay until it is repaired");
        free(row);
        free(acc);
        return SNAP_UNVERIFIABLE;
    }
    enum snap_state out = SNAP_UNVERIFIABLE;
    if (!scan_walk(ndb, now, rv, snap, acc, row)) {
        LOG_WARN(ROSTER_LOG, "the roster notes could not be read from the "
                 "board store: no fleet-scope relay until they can");
    } else {
        out = scan_fold(rv, acc);
    }
    free(row);
    free(acc);
    return out;
}

static void roster_build(struct node_db *ndb, int64_t now,
                         struct roster_snap *snap)
{
    struct root_view rv;
    memset(snap, 0, sizeof *snap);
    snap->ndb = ndb;
    snap->chain = roster_chain(ndb);
    snap->generation = atomic_load_explicit(&g_generation,
                                            memory_order_relaxed);
    snap->built_at = now;
    snap->valid = true;
    snap->state = roster_root_view(ndb, &rv, &snap->disabled);
    if (snap->state == SNAP_READY)
        snap->state = roster_scan(ndb, now, &rv, snap);
#ifdef ZCL_TESTING
    /* A test seam: a slow store read, so askers certainly arrive mid-build. */
    int slow = atomic_load_explicit(&g_test_build_delay_ms,
                                    memory_order_relaxed);
    if (slow > 0)
        platform_sleep_ms(slow);
#endif
    atomic_fetch_add_explicit(&g_rebuilds, 1, memory_order_relaxed);
    memset(rv.root, 0, sizeof rv.root);
}

/* Announce a change of state, once per change (called under g_lock). The
 * UNARMED to armed step is INFO with the member count; every way back down
 * is WARN, including the quiet one where the notes simply outlived their
 * TTL. */
static void snap_log_transition(const struct roster_snap *s)
{
    if (s->disabled && !g_disabled_logged) {
        g_disabled_logged = true;
        LOG_WARN(ROSTER_LOG, "the fleet roster gate is switched off on this "
                 "box (-fleetrostergate=0): fleet-scope carriage follows "
                 "pairing and role only");
    }
    if (s->state == g_logged)
        return;
    enum snap_state was = g_logged;
    g_logged = s->state;
    if (s->state == SNAP_READY) {
        atomic_fetch_add_explicit(&g_armed_events, 1, memory_order_relaxed);
        LOG_INFO(ROSTER_LOG, "fleet roster armed: %zu member(s); fleet-scope "
                 "posts now move between roster members only", s->count);
    } else if (s->state == SNAP_UNARMED) {
        if (was == SNAP_READY)
            atomic_fetch_add_explicit(&g_lapse_events, 1,
                                      memory_order_relaxed);
        LOG_WARN(ROSTER_LOG, "fleet roster lapsed to unarmed (%s): "
                 "fleet-scope carriage is pairing plus role again",
                 s->disabled ? "switched off locally"
                             : "no sealed roster row is held; the notes "
                               "expired or were never republished");
    } else {
        LOG_WARN(ROSTER_LOG, "fleet roster is unverifiable: no fleet-scope "
                 "relay until the root and the roster notes can be read");
    }
}

static bool snap_fresh(const struct roster_snap *s, int64_t now)
{
    return now >= s->built_at &&
           now - s->built_at < BOOT_FLEET_ROSTER_TTL_S &&
           s->generation == atomic_load_explicit(&g_generation,
                                                 memory_order_relaxed);
}

static enum boot_fleet_roster_verdict snap_verdict(const struct roster_snap *s,
                                                   const uint8_t key[32])
{
    static const uint8_t none[32];
    if (s->state == SNAP_UNARMED)
        return head_revokes(&s->head, key) ? BOOT_FLEET_ROSTER_NOT_MEMBER
                                           : BOOT_FLEET_ROSTER_UNARMED;
    if (s->state != SNAP_READY)
        return BOOT_FLEET_ROSTER_UNVERIFIABLE;
    if (memcmp(key, none, 32) == 0)
        return BOOT_FLEET_ROSTER_NOT_MEMBER;
    for (size_t i = 0; i < s->count; i++)
        if (memcmp(s->keys[i], key, 32) == 0)
            return BOOT_FLEET_ROSTER_MEMBER;
    return BOOT_FLEET_ROSTER_NOT_MEMBER;
}

/* Look at the cached snapshot. True when it is fresh and *v is its verdict.
 * Otherwise *stale says an older snapshot of this store exists, and *v then
 * holds the verdict it gives. */
static bool snap_peek(struct node_db *ndb, const uint8_t key[32], int64_t now,
                      enum boot_fleet_roster_verdict *v, bool *stale)
{
    roster_lock();
    bool same = g_snap.valid && g_snap.ndb == ndb && g_snap.chain == roster_chain(ndb);
    bool fresh = same && snap_fresh(&g_snap, now);
    *stale = same && !fresh;
    if (fresh || *stale)
        *v = snap_verdict(&g_snap, key);
    roster_unlock();
    return fresh;
}

/* Rebuild and publish the snapshot. The caller holds the build lock. */
static enum boot_fleet_roster_verdict roster_rebuild(
    struct node_db *ndb, const uint8_t key[32], int64_t now)
{
    struct roster_snap *fresh = zcl_calloc(1, sizeof *fresh,
                                           "fleet_roster_snap");
    if (!fresh)
        return BOOT_FLEET_ROSTER_UNVERIFIABLE;
    roster_build(ndb, now, fresh);
    roster_lock();
    g_snap = *fresh;
    snap_log_transition(&g_snap);
    enum boot_fleet_roster_verdict v = snap_verdict(&g_snap, key);
    roster_unlock();
    memset(fresh, 0, sizeof *fresh);
    free(fresh);
    return v;
}

/* Single flight: one thread rebuilds; a thread that finds the rebuild under
 * way answers from the last snapshot of this store (a rebuild is a store read
 * plus a handful of verifies, and the snapshot it replaces is at most one
 * rebuild old); only a thread with no snapshot at all waits for the builder. */
enum boot_fleet_roster_verdict boot_fleet_roster_check(
    struct node_db *ndb, const uint8_t key[32], int64_t now)
{
    enum boot_fleet_roster_verdict v = BOOT_FLEET_ROSTER_UNVERIFIABLE;
    bool stale = false;
    ndb = roster_store(ndb);
    if (!ndb || !key || !ndb->open)
        return BOOT_FLEET_ROSTER_UNVERIFIABLE; /* cannot ask: closed */
    if (snap_peek(ndb, key, now, &v, &stale))
        return v;
    if (!build_trylock()) {
        if (stale)
            return v;
        build_lock();
        build_unlock();
        if (snap_peek(ndb, key, now, &v, &stale) || stale)
            return v;
        return BOOT_FLEET_ROSTER_UNVERIFIABLE; /* the builder failed */
    }
    if (!snap_peek(ndb, key, now, &v, &stale))
        v = roster_rebuild(ndb, key, now);
    build_unlock();
    return v;
}

static bool roster_admits(enum boot_fleet_roster_verdict v)
{
    switch (v) {
    case BOOT_FLEET_ROSTER_UNARMED:
    case BOOT_FLEET_ROSTER_MEMBER:
        return true;
    case BOOT_FLEET_ROSTER_NOT_MEMBER:
        atomic_fetch_add_explicit(&g_non_member, 1, memory_order_relaxed);
        return false;
    case BOOT_FLEET_ROSTER_UNVERIFIABLE:
        break;
    }
    atomic_fetch_add_explicit(&g_unverifiable, 1, memory_order_relaxed);
    return false;
}

bool boot_fleet_roster_admits_peer(struct node_db *ndb, const uint8_t key[32],
                                   int64_t now)
{
    return roster_admits(boot_fleet_roster_check(ndb, key, now));
}

bool boot_fleet_roster_carries_peer(struct node_db *ndb, const uint8_t key[32],
                                    int64_t now)
{
    enum boot_fleet_roster_verdict v = boot_fleet_roster_check(ndb, key, now);
    if (v == BOOT_FLEET_ROSTER_UNARMED)
        return false; /* no roster in force: nothing new is admitted */
    return roster_admits(v);
}

bool boot_fleet_roster_carriage_open(struct node_db *ndb)
{
    struct root_view rv;
    bool disabled = false;
    if (!ndb || !ndb->open || !zcl_fleet_roster_provider_installed())
        return false;
    bool open = roster_root_view(ndb, &rv, &disabled) == SNAP_READY &&
                rv.state != ZCL_FLEET_ROOT_ROTATED &&
                rv.state != ZCL_FLEET_ROOT_REVOKED &&
                rv.state != ZCL_FLEET_ROOT_UNREADABLE;
    memset(rv.root, 0, sizeof rv.root);
    return open;
}

/* One key gets a few rows per line per note lifetime, root or no root, whichever
 * way its dates run. Asked before the seal, so a refused copy costs no verify
 * and, being a final refusal, is not offered again. Stale and not wrong, like an
 * older head. A roster row is stored whoever carries it (the manager's board key
 * cannot be told from the root), so this is by author, not an author rule. */
static enum fleet_board_result roster_copy_screen(
    struct node_db *ndb, const struct fleet_board_post *post)
{
    bool held = false;
    if (!db_fleet_board_copy_near(ndb, post, BOOT_FLEET_ROSTER_COPY_GAP_S,
                                  &held))
        return FLEET_BOARD_ERR_STORAGE;
    return held ? FLEET_BOARD_ERR_EXPIRED : FLEET_BOARD_OK;
}

/* A roster row may be stored only if its seal verifies under the root this
 * box trusts. This is the one place a roster row is judged on its way in:
 * the same screen runs for the mesh stream, a P2P POST and a local publish. */
static enum fleet_board_result roster_row_screen(
    struct node_db *ndb, const struct fleet_board_post *post, int64_t now)
{
    struct root_view rv;
    uint8_t signer[32], box[32];
    bool sealed = false;
    if (!ndb || !ndb->open)
        return FLEET_BOARD_ERR_ARGS;
    if (db_fleet_board_have(ndb, post->id))
        return FLEET_BOARD_OK; /* judged when it was stored */
    if (post->text_len == 0 || post->text_len >= ZCL_FLEET_ROSTER_LINE_MAX) {
        atomic_fetch_add_explicit(&g_bad_rows, 1, memory_order_relaxed);
        return FLEET_BOARD_ERR_SIGNATURE;
    }
    enum fleet_board_result copy = roster_copy_screen(ndb, post);
    if (copy != FLEET_BOARD_OK)
        return copy;
    enum snap_state have_root = roster_root_read(ndb, &rv);
    if (have_root == SNAP_UNARMED)
        return FLEET_BOARD_OK; /* no root: this box gates nothing, so the row
                                * is an ordinary note, as before this step;
                                * the scan judges it if a root appears, and
                                * takes turns past any that do not verify */
    if (have_root != SNAP_READY) {
        /* A root is recorded and cannot be read: not stored now, offered
         * again when this box can tell. */
        atomic_fetch_add_explicit(&g_unverifiable, 1, memory_order_relaxed);
        return FLEET_BOARD_ERR_ROLE;
    }
    bool ok = roster_verify(post->text, &rv, signer, box, &sealed);
    memset(signer, 0, sizeof signer);
    memset(box, 0, sizeof box);
    memset(rv.root, 0, sizeof rv.root);
    (void)now;
    if (ok)
        return FLEET_BOARD_OK;
    if (sealed) {
        atomic_fetch_add_explicit(&g_unverifiable, 1, memory_order_relaxed);
        return FLEET_BOARD_ERR_ROLE;
    }
    atomic_fetch_add_explicit(&g_bad_rows, 1, memory_order_relaxed);
    return FLEET_BOARD_ERR_SIGNATURE;
}

/* What this box's head store said, as the board's refusal. */
static enum fleet_board_result head_offer_result(enum zcl_fleet_head_offer offer)
{
    switch (offer) {
    case ZCL_FLEET_HEAD_OFFER_INSTALLED:
        atomic_fetch_add_explicit(&g_heads_installed, 1, memory_order_relaxed);
        boot_fleet_roster_invalidate();
        LOG_INFO(ROSTER_LOG, "a newer roster head arrived on the board and is "
                 "now this box's head");
        return FLEET_BOARD_OK;
    case ZCL_FLEET_HEAD_OFFER_HELD:
        return FLEET_BOARD_OK;
    case ZCL_FLEET_HEAD_OFFER_STALE:
        return FLEET_BOARD_ERR_EXPIRED; /* an older head is stale, not wrong */
    case ZCL_FLEET_HEAD_OFFER_RETRY:
        return FLEET_BOARD_ERR_BUSY;
    case ZCL_FLEET_HEAD_OFFER_REFUSED:
        break;
    }
    return FLEET_BOARD_ERR_SIGNATURE;
}

/* A root this box can use, as far as a head row goes. SCOPE when there is none
 * or the gate is off: such a box is outside the fleet, and a refusal it could
 * retry would keep a sweep walking the peer's whole store for a row it will
 * never take; a later join finds the head at the next republish, or first on
 * the roster lane. A root the chain refuses can clear, as for a roster row. */
static enum fleet_board_result head_root_read(struct node_db *ndb,
                                              struct root_view *rv)
{
    bool disabled = false;
    enum snap_state have_root = roster_root_view(ndb, rv, &disabled);
    if (have_root == SNAP_UNARMED)
        return FLEET_BOARD_ERR_SCOPE;
    if (have_root != SNAP_READY || rv->state == ZCL_FLEET_ROOT_ROTATED ||
        rv->state == ZCL_FLEET_ROOT_REVOKED ||
        rv->state == ZCL_FLEET_ROOT_UNREADABLE) {
        atomic_fetch_add_explicit(&g_unverifiable, 1, memory_order_relaxed);
        return FLEET_BOARD_ERR_ROLE;
    }
    return FLEET_BOARD_OK;
}

/* Judged before the board's id check, on purpose: a row held from before this
 * box could apply it (an upgrade) is applied the next time it is offered, and
 * offering the head already held changes nothing. */
static enum fleet_board_result head_row_screen(
    struct node_db *ndb, const struct fleet_board_post *post)
{
    struct root_view rv;
    if (!ndb || !ndb->open)
        return FLEET_BOARD_ERR_ARGS;
    enum fleet_board_result r = FLEET_BOARD_ERR_SIGNATURE;
    if (post->text_len > 0 && post->text_len < ZCL_FLEET_HEAD_LINE_MAX &&
        strlen(post->text) == post->text_len) {
        r = head_root_read(ndb, &rv);
        if (r == FLEET_BOARD_OK)
            r = head_offer_result(
                zcl_fleet_roster_head_offer(post->text, rv.root));
        memset(rv.root, 0, sizeof rv.root);
    }
    if (r != FLEET_BOARD_OK)
        atomic_fetch_add_explicit(&g_heads_refused, 1, memory_order_relaxed);
    return r;
}

enum fleet_board_result boot_fleet_roster_screen_post(
    struct node_db *ndb, const struct fleet_board_post *post, int64_t now)
{
    if (!post)
        return FLEET_BOARD_ERR_ARGS;
    if (post->scope != FLEET_BOARD_SCOPE_FLEET)
        return FLEET_BOARD_OK;
    if (boot_fleet_roster_is_row(post))
        return roster_row_screen(ndb, post, now);
    if (boot_fleet_roster_is_head_row(post))
        return head_row_screen(ndb, post);
    return boot_fleet_roster_admits_peer(ndb, post->host_pubkey, now)
               ? FLEET_BOARD_OK : FLEET_BOARD_ERR_ROLE;
}

bool boot_fleet_roster_admits_post(struct node_db *ndb,
                                   const struct fleet_board_post *post,
                                   int64_t now)
{
    return boot_fleet_roster_screen_post(ndb, post, now) == FLEET_BOARD_OK;
}

void boot_fleet_roster_counts(struct boot_fleet_roster_counts *out)
{
    if (!out)
        return;
    out->non_member = atomic_load_explicit(&g_non_member,
                                           memory_order_relaxed);
    out->unverifiable = atomic_load_explicit(&g_unverifiable,
                                             memory_order_relaxed);
    out->bad_rows = atomic_load_explicit(&g_bad_rows, memory_order_relaxed);
    out->verifies = atomic_load_explicit(&g_verifies, memory_order_relaxed);
    out->rebuilds = atomic_load_explicit(&g_rebuilds, memory_order_relaxed);
    out->armed_events = atomic_load_explicit(&g_armed_events,
                                             memory_order_relaxed);
    out->lapse_events = atomic_load_explicit(&g_lapse_events,
                                             memory_order_relaxed);
    out->heads_installed = atomic_load_explicit(&g_heads_installed,
                                                memory_order_relaxed);
    out->heads_refused = atomic_load_explicit(&g_heads_refused,
                                              memory_order_relaxed);
}

/* ── the manager's half: publish the local roster onto the board ─────── */

struct pub_lines {
    char (*lines)[ZCL_FLEET_ROSTER_LINE_MAX];
    size_t n;
};

static void pub_collect(const char *line, void *user)
{
    struct pub_lines *p = user;
    size_t len = strlen(line);
    if (p->n >= BOOT_FLEET_ROSTER_MAX || len == 0 ||
        len >= ZCL_FLEET_ROSTER_LINE_MAX)
        return;
    memcpy(p->lines[p->n], line, len + 1u);
    p->n++;
}

/* Is `line` already carried by a live note of this box's own written less than
 * one republish period ago? A note lives FLEET_BOARD_TTL_MAX and is written again
 * once its newest copy is older than BOOT_FLEET_ROSTER_REPUBLISH_S, so one copy
 * is always live while the manager's node runs. `notes` are this box's own (see
 * pub_held): a copy someone else wrote may be held nowhere but here. */
static bool pub_already_carried(const struct db_fleet_board_post *notes, int n,
                                const char *line, size_t len, int64_t now)
{
    for (int i = 0; i < n; i++) {
        const struct fleet_board_post *p = &notes[i].post;
        if (p->text_len == len && memcmp(p->text, line, len) == 0 &&
            (int64_t)p->created_at + BOOT_FLEET_ROSTER_REPUBLISH_S > now)
            return true;
    }
    return false;
}

/* Write one note under `agent` unless a young live copy of this exact line is
 * already on the board. True when a row was written. */
static bool pub_one(const struct db_fleet_board_post *notes,
                    int n_notes, const char *agent, const char *line,
                    int64_t now)
{
    size_t len = strlen(line);
    if (len == 0 || len >= FLEET_BOARD_TEXT_MAX) {
        LOG_WARN(ROSTER_LOG, "a roster line of %zu characters cannot be "
                 "carried (the board text bound is %d)", len,
                 (int)FLEET_BOARD_TEXT_MAX);
        return false;
    }
    if (pub_already_carried(notes, n_notes, line, len, now))
        return false;
    struct fleet_board_post *post = zcl_calloc(1, sizeof *post,
                                               "fleet_roster_post");
    if (!post)
        return false;
    post->kind = FLEET_BOARD_KIND_NOTE;
    post->scope = FLEET_BOARD_SCOPE_FLEET;
    post->created_at = (uint64_t)now;
    post->ttl = FLEET_BOARD_TTL_MAX;
    (void)snprintf(post->agent, sizeof post->agent, "%s", agent);
    post->text_len = (uint32_t)len;
    memcpy(post->text, line, len + 1u);
    enum fleet_board_result r = boot_fleet_board_publish(post, now);
    if (r != FLEET_BOARD_OK)
        LOG_WARN(ROSTER_LOG, "roster row not published: %s",
                 fleet_board_result_string(r));
    memset(post, 0, sizeof *post);
    free(post);
    return r == FLEET_BOARD_OK;
}

/* The notes under `agent` this box itself wrote that this store still holds,
 * newest first. Nothing another key writes takes a place on this page. No
 * identity to sign with is no copy held: the write then fails and says why. */
static int pub_held(struct node_db *ndb, const char *agent, int64_t now,
                    struct db_fleet_board_post *rows, size_t cap)
{
    struct fleet_board_filter filter;
    uint8_t seed[32];
    char why[256];
    memset(&filter, 0, sizeof filter);
    filter.kind = FLEET_BOARD_KIND_NOTE;
    filter.scope_set = true;
    filter.scope = FLEET_BOARD_SCOPE_FLEET;
    (void)snprintf(filter.agent, sizeof filter.agent, "%s", agent);
    filter.host_set = boot_fleet_board_identity(seed, filter.host_pubkey, why,
                                                sizeof why);
    memset(seed, 0, sizeof seed);
    return filter.host_set ? db_fleet_board_list(ndb, &filter, now, rows, cap)
                           : 0;
}

bool boot_fleet_roster_newest_head_row(struct node_db *ndb, int64_t now,
                                       struct db_fleet_board_post *out)
{
    return db_fleet_board_fleet_newest_of_agent(
        ndb, now, BOOT_FLEET_ROSTER_HEAD_AGENT, out);
}


/* A line the manager may publish: sealed by the root it trusts, accepted by
 * the root's chain state, and naming a board signing key. */
static bool pub_line_ok(const char *line, const struct root_view *rv)
{
    static const uint8_t none[32];
    uint8_t signer[32], box[32];
    bool sealed = false;
    bool ok = roster_verify(line, rv, signer, box, &sealed) &&
              memcmp(signer, none, 32) != 0;
    memset(signer, 0, sizeof signer);
    return ok;
}

static size_t pub_pass(struct node_db *ndb, const struct root_view *rv,
                       const struct pub_lines *p, int64_t now)
{
    struct db_fleet_board_post *held = zcl_calloc(
        BOOT_FLEET_ROSTER_SCAN_ROWS, sizeof *held, "fleet_roster_held");
    size_t wrote = 0;
    if (!held)
        return 0;
    int n = pub_held(ndb, BOOT_FLEET_ROSTER_AGENT, now, held,
                     BOOT_FLEET_ROSTER_SCAN_ROWS);
    for (size_t i = 0; i < p->n && wrote < BOOT_FLEET_ROSTER_PUBLISH_PER_PASS;
         i++) {
        if (pub_line_ok(p->lines[i], rv) &&
            pub_one(held, n, BOOT_FLEET_ROSTER_AGENT, p->lines[i], now))
            wrote++;
    }
    free(held);
    return wrote;
}

/* Write `line` unless one of the newest head rows is a young copy of it. Heads
 * come rarely, so the newest few are enough; missing an older copy costs one
 * extra row. */
static bool pub_head_row(struct node_db *ndb, const char *line, int64_t now)
{
    enum { HEAD_HELD_ROWS = 16 };
    struct db_fleet_board_post *held =
        zcl_calloc(HEAD_HELD_ROWS, sizeof *held, "fleet_head_held");
    if (!held)
        return false;
    int n = pub_held(ndb, BOOT_FLEET_ROSTER_HEAD_AGENT, now, held,
                     HEAD_HELD_ROWS);
    bool wrote = pub_one(held, n, BOOT_FLEET_ROSTER_HEAD_AGENT, line, now);
    free(held);
    return wrote;
}

/* The head this box holds, as one row. Copies under older sequences stay until
 * their TTL; they are refused everywhere a newer head is held. */
static size_t pub_head(struct node_db *ndb, const struct root_view *rv,
                       int64_t now)
{
    char *line = zcl_malloc(ZCL_FLEET_HEAD_LINE_MAX, "fleet_head_line");
    uint64_t skipped = 0;
    size_t wrote = 0;
    if (!line)
        return 0;
    enum zcl_fleet_head_line state =
        zcl_fleet_roster_head_line(rv->root, line, ZCL_FLEET_HEAD_LINE_MAX);
    if (state == ZCL_FLEET_HEAD_LINE_OK && pub_head_row(ndb, line, now))
        wrote = 1;
    if (state == ZCL_FLEET_HEAD_LINE_TOO_LONG &&
        boot_fleet_roster_log_due(BOOT_FLEET_ROSTER_LOG_HEAD_UNCARRIED, now,
                                  &skipped))
        LOG_WARN(ROSTER_LOG, "fleet_head_too_large: the roster head is too long "
                 "for one board row (%u characters), so it does not reach other "
                 "boxes by carriage: paste it into `fleet import` on each (%llu "
                 "more since the last line)", (unsigned)ZCL_FLEET_HEAD_LINE_MAX,
                 (unsigned long long)skipped);
    free(line);
    return wrote;
}

size_t boot_fleet_roster_publish(struct node_db *ndb, int64_t now)
{
    struct root_view rv;
    struct pub_lines p = { NULL, 0 };
    size_t wrote = 0;
    /* Opt-in: without -fleetrostergate nothing is ever published. */
    if (boot_fleet_roster_gate() != BOOT_FLEET_ROSTER_GATE_ON)
        return 0;
    if (!ndb || !ndb->open || now <= 0 ||
        !zcl_fleet_roster_provider_installed())
        return 0;
    if (roster_root_read(ndb, &rv) != SNAP_READY || !rv.manager)
        return 0;
    /* The head first, so a box reading this pass in order has it first. */
    wrote = pub_head(ndb, &rv, now);
    p.lines = zcl_calloc(BOOT_FLEET_ROSTER_MAX, ZCL_FLEET_ROSTER_LINE_MAX,
                         "fleet_roster_lines");
    if (p.lines && zcl_fleet_roster_each_line(pub_collect, &p))
        wrote += pub_pass(ndb, &rv, &p, now);
    free(p.lines);
    memset(rv.root, 0, sizeof rv.root);
    if (wrote)
        boot_fleet_roster_invalidate();
    return wrote;
}

/* ── dialling the owner's other machines ─────────────────────────────── */

struct walk_acc {
    const struct root_view *rv;
    const struct zcl_fleet_head *head;
    void (*visit)(const struct boot_fleet_roster_machine *m, void *user);
    void *user;
    size_t n;
};

/* One roster line: hand it to the visitor when it verifies under the root,
 * names a box the head does not revoke, and its endpoint parses. */
static void walk_line(const char *line, void *user)
{
    struct walk_acc *a = user;
    uint8_t signer[32];
    struct boot_fleet_roster_machine m;
    bool sealed = false;
    memset(&m, 0, sizeof m);
    if (roster_verify(line, a->rv, signer, m.box, &sealed) &&
        !head_revokes(a->head, m.box) && !head_revokes(a->head, signer) &&
        zcl_fleet_roster_endpoint(line, a->rv->root, m.onion, sizeof m.onion,
                                  &m.self)) {
        (void)zcl_fleet_roster_machine_name(line, a->rv->root, m.name,
                                            sizeof m.name);
        (void)zcl_fleet_roster_enrolled_at(line, a->rv->root, &m.enrolled_at);
        a->visit(&m, a->user);
        a->n++;
    }
    memset(signer, 0, sizeof signer);
}

/* The distinct stored lines the scan has proven. */
struct walk_lines {
    struct line_memo proven;
    char (*line)[ZCL_FLEET_ROSTER_LINE_MAX];
    size_t n;
};

/* Only a proven line counts toward the bound, so rows that do not verify cannot
 * use it up, and the memo holds no more lines than the bound. */
static bool walk_collect(const uint8_t id[32], const char *text, size_t len,
                         void *ctx)
{
    struct walk_lines *w = ctx;
    uint8_t digest[SHA256_OUTPUT_SIZE];
    (void)id;
    if (len == 0 || len >= ZCL_FLEET_ROSTER_LINE_MAX)
        return true;
    scan_digest(text, len, digest);
    if (!memo_find(&w->proven, digest))
        return true;
    for (size_t i = 0; i < w->n; i++)
        if (strcmp(w->line[i], text) == 0)
            return true;
    memcpy(w->line[w->n++], text, len + 1u);
    return w->n < BOOT_FLEET_ROSTER_SCAN_ROWS;
}

/* What the scan has proven under this root and state, brought up to date first:
 * asking about no key runs a rebuild if one is due. */
static bool walk_proven(struct node_db *ndb, int64_t now,
                        const struct root_view *rv, struct line_memo *out)
{
    static const uint8_t none[32];
    (void)boot_fleet_roster_check(ndb, none, now);
    build_lock();
    bool ok = memo_matches(&g_memo, rv);
    if (ok)
        *out = g_memo;
    build_unlock();
    return ok;
}

/* The same lines enforcement folds, read from the board store: the roster notes
 * the manager published, so a box that never imported a line still sees them.
 * A line the scan has not reached yet is dialled once it has. Each is verified
 * here too, after the store is let go: its endpoint comes from the same check. */
static void walk_board_rows(struct node_db *ndb, int64_t now,
                            struct walk_acc *a)
{
    struct walk_lines *w = zcl_calloc(1, sizeof *w, "fleet_roster_dial_walk");
    if (w)
        w->line = zcl_calloc(BOOT_FLEET_ROSTER_SCAN_ROWS, sizeof *w->line,
                             "fleet_roster_dial_lines");
    if (w && w->line && walk_proven(ndb, now, a->rv, &w->proven) &&
        db_fleet_board_fleet_lines(ndb, now, BOOT_FLEET_ROSTER_AGENT,
                                   walk_collect, w))
        for (size_t i = 0; i < w->n; i++)
            walk_line(w->line[i], a);
    if (w)
        free(w->line);
    free(w);
}

size_t boot_fleet_roster_each_machine(
    struct node_db *ndb, int64_t now,
    void (*visit)(const struct boot_fleet_roster_machine *m, void *user),
    void *user)
{
    struct root_view rv;
    bool disabled = false;
    size_t n = 0;
    ndb = roster_store(ndb);
    if (!ndb || !ndb->open || !visit || !zcl_fleet_roster_provider_installed())
        return 0;
    if (roster_root_view(ndb, &rv, &disabled) != SNAP_READY)
        return 0;
    struct walk_acc *a = zcl_calloc(1, sizeof *a, "fleet_roster_walk");
    struct zcl_fleet_head *head = zcl_calloc(1, sizeof *head,
                                             "fleet_roster_walk_head");
    if (a && head) {
        zcl_fleet_roster_head(rv.root, head);
        /* A head that cannot be trusted admits nobody, here as in the gate. */
        if (head->state != ZCL_FLEET_HEAD_FAILED) {
            a->rv = &rv;
            a->head = head;
            a->visit = visit;
            a->user = user;
            (void)zcl_fleet_roster_each_line(walk_line, a);
            walk_board_rows(ndb, now, a);
            n = a->n;
        }
    }
    free(a);
    free(head);
    memset(rv.root, 0, sizeof rv.root);
    return n;
}

struct dial_acc {
    void (*dial)(const char *host, int port);
    size_t n;
    char onions[BOOT_FLEET_ROSTER_MAX][BOOT_FLEET_ROSTER_ONION_MAX];
};

/* Dial an other machine's onion once per pass. */
static void dial_visit(const struct boot_fleet_roster_machine *m, void *user)
{
    struct dial_acc *a = user;
    if (a->n >= BOOT_FLEET_ROSTER_MAX || m->self || !m->onion[0])
        return;
    for (size_t i = 0; i < a->n; i++)
        if (strcmp(a->onions[i], m->onion) == 0)
            return;
    memcpy(a->onions[a->n++], m->onion, sizeof m->onion);
    a->dial(m->onion, 0);
}

size_t boot_fleet_roster_dial(struct node_db *ndb, int64_t now,
                              void (*dial)(const char *host, int port))
{
    struct dial_acc *a = NULL;
    size_t n = 0;
    if (!ndb || !dial || !zcl_fleet_roster_provider_installed())
        return 0;
    a = zcl_calloc(1, sizeof *a, "fleet_roster_dial");
    if (!a)
        return 0;
    a->dial = dial;
    (void)boot_fleet_roster_each_machine(ndb, now, dial_visit, a);
    n = a->n;
    LOG_INFO(ROSTER_LOG, "fleet roster: dialling %zu other machine(s) "
             "by onion", n);
    free(a);
    return n;
}

#ifdef ZCL_TESTING
void boot_fleet_roster_test_reset(void)
{
    build_lock(); /* build lock first, as the rebuild takes them */
    roster_lock();
    memset(&g_snap, 0, sizeof g_snap);
    memset(&g_memo, 0, sizeof g_memo);
    g_scan_skip = 0;
    g_logged = SNAP_UNARMED;
    g_disabled_logged = false;
    roster_unlock();
    build_unlock();
    atomic_store_explicit(&g_gate, (int)BOOT_FLEET_ROSTER_GATE_DEFAULT,
                          memory_order_relaxed);
    atomic_store_explicit(&g_non_member, 0, memory_order_relaxed);
    atomic_store_explicit(&g_unverifiable, 0, memory_order_relaxed);
    atomic_store_explicit(&g_bad_rows, 0, memory_order_relaxed);
    atomic_store_explicit(&g_verifies, 0, memory_order_relaxed);
    atomic_store_explicit(&g_rebuilds, 0, memory_order_relaxed);
    atomic_store_explicit(&g_armed_events, 0, memory_order_relaxed);
    atomic_store_explicit(&g_test_build_delay_ms, 0, memory_order_relaxed);
    atomic_store_explicit(&g_lapse_events, 0, memory_order_relaxed);
    atomic_store_explicit(&g_heads_installed, 0, memory_order_relaxed);
    atomic_store_explicit(&g_heads_refused, 0, memory_order_relaxed);
    for (int i = 0; i < (int)BOOT_FLEET_ROSTER_LOG_KINDS; i++) {
        atomic_store_explicit(&g_log_last[i], 0, memory_order_relaxed);
        atomic_store_explicit(&g_log_skipped[i], 0, memory_order_relaxed);
    }
    boot_fleet_roster_invalidate();
}
#endif

#ifdef ZCL_TESTING
void boot_fleet_roster_test_build_delay_ms(int ms)
{
    atomic_store_explicit(&g_test_build_delay_ms, ms, memory_order_relaxed);
}
#endif
