// one-result-type-ok:target-admission-is-input-validation — the one bool
// export here is mesh_observation_collect_add_target(), whose false means
// the string is not a usable onion or the bounded target table is full.
// Both are named, non-exceptional states of a fixed-size table; neither is
// a fallible operation with a cause to format.
/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * mesh_observation_collect.c — the READER side's fetcher.
 *
 * It fetches /observation.json from a fixed set of onion targets and
 * publishes each outcome in that target's slot. It reaches no conclusion:
 * mesh_observation_compose() does that, and any reader may run it over the
 * same slots and get the same answer.
 *
 * WHY ITS OWN THREAD
 * ------------------
 * The dedicated collector queues the round's probes without waiting for
 * individual peers, then processes completed replies against one monotonic
 * deadline. Tor's callback copies only bounded replies and leaves parsing
 * to the collector. The shared tick runner never waits for a peer.
 *
 * WHAT A SLOW OR DARK TARGET COSTS
 * --------------------------------
 * Exactly one thing: coverage. A spent budget records DEADLINE_EXPIRED with
 * elapsed_us beside deadline_us and nothing else. There is no failure
 * counter here, no strike, no backoff penalty framed as a judgement, and no
 * path by which "this box was slow" becomes "this box was wrong". Lower
 * coverage moves a reader's conclusion toward UNVERIFIED, which is the true
 * statement.
 */

#include "services/mesh_observation.h"

#include "base/log_macros.h"
#include "net/tor_integration.h"
#include "platform/time_compat.h"
#include "supervisors/domains.h"
#include "util/supervisor.h"
#include "util/sync.h"
#include "util/thread_registry.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

/* Shared round budget, published with every measurement it bounds. Generous on
 * purpose: a rendezvous circuit to a seek-bound box is slow, and the only
 * consequence of a slow answer here must be that the answer is late. */
#define MESH_OBS_FETCH_DEADLINE_SECS 45
#define MESH_OBS_FETCH_US ((int64_t)MESH_OBS_FETCH_DEADLINE_SECS * 1000000)
#define MESH_OBS_COLLECT_ROUND_SECS  60
/* Comfortably larger than one fetch plus one whole sleep round, so the
 * liveness contract can only fire on a genuinely wedged worker — never on a
 * seek-bound box whose peers answer slowly. */
#define MESH_OBS_COLLECT_DEADLINE_SEC 600
/* Ten whole rounds (fetch budget + sleep), in microseconds. Supervision
 * timing only — it never reaches a published observation. */
#define MESH_OBS_COLLECT_QUIET_US                                      \
    ((int64_t)(MESH_OBS_FETCH_DEADLINE_SECS + MESH_OBS_COLLECT_ROUND_SECS) \
     * 10 * 1000 * 1000)

enum mc_probe_state {
    MC_IDLE, MC_PENDING, MC_READY, MC_ABANDONED,
};

struct mc_probe {
    enum mc_probe_state state;
    int64_t started;
    int64_t finished;
    int status;
    size_t len;
    bool body_present;
    uint8_t body[MESH_OBS_DOC_MAX];
};

static struct {
    zcl_mutex_t lock;                 /* LEAF */
    struct mesh_obs_slot slots[MESH_OBS_SLOTS_MAX];
    struct mc_probe probes[MESH_OBS_SLOTS_MAX];
    int         slot_count;

    _Atomic bool stop_requested;
    _Atomic long long loop_ticks;
    /* Rounds that FILED an outcome. This, not loop_ticks, is the progress
     * marker: a loop that spins forever fetching nothing must not be able
     * to claim credit for the spinning. */
    _Atomic long long rounds_filed;
    _Atomic int supervisor_id;
    bool        thread_running;
    pthread_t   thread;
    bool        started;
} g_mc;

static pthread_once_t g_mc_once = PTHREAD_ONCE_INIT;
static struct liveness_contract g_mc_contract;

static void mc_lock_init(void)
{
    zcl_mutex_init(&g_mc.lock);
}

static void mc_ensure_lock(void)
{
    pthread_once(&g_mc_once, mc_lock_init);
}

/* Accept a 56-character base32 onion with an optional ".onion" suffix. */
static bool mc_normalise_onion(const char *in, char out[MESH_OBS_ONION_MAX])
{
    if (!in)
        return false;   // raw-return-ok:input-validation
    size_t n = strnlen(in, MESH_OBS_ONION_MAX);
    if (n != 56 && (n != 62 || strcmp(in + 56, ".onion") != 0))
        return false;   // raw-return-ok:input-validation
    for (size_t i = 0; i < 56; i++) {
        char c = in[i];
        if (!(c >= 'a' && c <= 'z') && !(c >= '2' && c <= '7'))
            return false;   // raw-return-ok:input-validation
    }
    memcpy(out, in, 56);
    memcpy(out + 56, ".onion", sizeof(".onion"));
    return true;
}

bool mesh_observation_collect_add_target(const char *onion)
{
    char norm[MESH_OBS_ONION_MAX] = {0};
    if (!mc_normalise_onion(onion, norm))
        return false;   // raw-return-ok:not-a-usable-onion-is-input-validation

    mc_ensure_lock();
    zcl_mutex_lock(&g_mc.lock);
    for (int i = 0; i < g_mc.slot_count; i++) {
        if (strcmp(g_mc.slots[i].onion, norm) == 0) {
            zcl_mutex_unlock(&g_mc.lock);
            return true;
        }
    }
    bool added = g_mc.slot_count < MESH_OBS_SLOTS_MAX;
    if (added) {
        struct mesh_obs_slot *s = &g_mc.slots[g_mc.slot_count++];
        memcpy(s->onion, norm, sizeof(s->onion));
    }
    zcl_mutex_unlock(&g_mc.lock);
    return added;
}

/* Seed targets from the onion peers THIS node is already talking to.
 *
 * There is no designated box, no hardcoded address and no operator list
 * anywhere in this path: a node reads observation records from the peers it
 * happens to have, so removing any one of them costs coverage and nothing
 * else. The set is bounded and does not evict, which means a long-lived
 * node keeps the first MESH_OBS_SLOTS_MAX onion peers it ever saw; that
 * is a known limitation, not a preference — it is bounded memory, and no
 * target has any standing the others lack. */
static void mc_seed_from_self(void)
{
    struct mesh_observation rec;
    if (!mesh_observation_snapshot(&rec))
        return;
    int n = rec.edge_count;
    if (n < 0)
        n = 0;
    if (n > MESH_OBS_EDGES_MAX)
        n = MESH_OBS_EDGES_MAX;
    int unadmitted = 0;
    for (int i = 0; i < n; i++) {
        if (!rec.edges[i].peer_onion[0])
            continue;
        /* Never fetch our own document over the network — we already have
         * it in memory, and the composer takes it as an ordinary slot. */
        if (rec.self.onion[0] &&
            strcmp(rec.edges[i].peer_onion, rec.self.onion) == 0)
            continue;
        if (!mesh_observation_collect_add_target(rec.edges[i].peer_onion))
            unadmitted++;
    }
    if (unadmitted > 0)
        LOG_INFO("mesh_observation", "%d peer targets outside collector coverage",
                  unadmitted);
}

/* What one round achieved. Three states, never two: the difference between
 * "there is positively nothing to fetch" and "I could not file anything" is
 * exactly what a progress detector needs, and collapsing them is how a
 * worker reports itself healthy while achieving nothing forever. */
enum mc_round_outcome {
    MC_ROUND_NO_TARGETS = 0, /* this node has observed no onion peer yet */
    MC_ROUND_FILED,          /* an outcome was filed against a slot */
    MC_ROUND_UNFILED,        /* a target was chosen and nothing was filed */
};

/* A probe stays reserved even after we stop waiting, until Tor gives back
 * its callback. A stuck transport can occupy at most one request per slot. */
static void mc_fetch_done(int status, const uint8_t *body, size_t len, void *ctx)
{
    struct mc_probe *p = ctx;
    int64_t finished = platform_time_monotonic_us();
    zcl_mutex_lock(&g_mc.lock);
    if (p->state == MC_ABANDONED) {
        p->state = MC_IDLE;
    } else {
        p->status = status;
        p->finished = finished;
        p->len = len;
        p->body_present = body != NULL;
        if (status == 200 && body && len > 0 && len <= sizeof(p->body) &&
            finished >= p->started && finished - p->started < MESH_OBS_FETCH_US)
            memcpy(p->body, body, len);
        p->state = MC_READY;
    }
    zcl_mutex_unlock(&g_mc.lock);
}

typedef typeof(tor_integration_fetch_onion) *mc_dispatch_fn;

static int mc_dispatch(const char *onion, const char *path,
                       tor_fetch_callback_fn callback, void *ctx, int timeout)
{
    if (!tor_integration_is_enabled())
        return -1;   // raw-return-ok:the-collector-files-transport-unavailable
    return tor_integration_fetch_onion(onion, path, callback, ctx, timeout);
}

static bool mc_begin(int i, int64_t started, mc_dispatch_fn dispatch, int timeout)
{
    struct mc_probe *p = &g_mc.probes[i];
    zcl_mutex_lock(&g_mc.lock);
    if (p->state != MC_IDLE) {
        zcl_mutex_unlock(&g_mc.lock);
        return false;   // raw-return-ok:callback-still-owns-this-slot
    }
    p->started = started;
    p->state = MC_PENDING;
    zcl_mutex_unlock(&g_mc.lock);
    if (dispatch(g_mc.slots[i].onion, "/observation.json", mc_fetch_done, p,
                 timeout) != 0)
        mc_fetch_done(-1, NULL, 0, p);
    return true;
}

static void mc_set_outcome(struct mesh_obs_slot *s, enum mesh_obs_outcome fetch,
                           const char *reason)
{
    s->fetch = fetch;
    snprintf(s->refusal, sizeof(s->refusal), "%s", reason);
}

static void mc_read_response(struct mesh_obs_slot *s, const struct mc_probe *p)
{
    if (p->status <= 0) {
        mc_set_outcome(s, MESH_OBS_NOT_PROBED, "transport_unavailable");
    } else if (p->status != 200) {
        mc_set_outcome(s, MESH_OBS_REFUSED, "http_status");
    } else if (p->len > sizeof(p->body)) {
        mc_set_outcome(s, MESH_OBS_REFUSED, "document_too_large");
    } else if (!p->body_present || p->len == 0) {
        mc_set_outcome(s, MESH_OBS_REFUSED, "empty_body");
    } else if (mesh_observation_parse_json((const char *)p->body, p->len,
                                           &s->rec, s->refusal)) {
        s->parsed = true;
        s->fetch = MESH_OBS_CONFIRMED;
    } else if (s->refusal[0]) {
        s->fetch = MESH_OBS_REFUSED;
    } else {
        mc_set_outcome(s, MESH_OBS_NOT_PROBED, "parse_unavailable");
    }
}

static int64_t mc_round_now(int64_t *last)
{
    if (*last < 0)
        return *last;
    int64_t now = platform_time_monotonic_us();
    /* A backward sample invalidates the remaining budget for this round. */
    *last = now >= *last ? now : -1;
    return *last;
}

static bool mc_finish(int i, int64_t started, int64_t now)
{
    bool stop = atomic_load(&g_mc.stop_requested);
    struct mc_probe *p = &g_mc.probes[i];
    zcl_mutex_lock(&g_mc.lock);
    bool ready = p->state == MC_READY;
    if (!ready && !stop && now >= started && now - started < MESH_OBS_FETCH_US) {
        zcl_mutex_unlock(&g_mc.lock);
        return false;   // raw-return-ok:probe-still-pending
    }
    if (!ready)
        p->state = MC_ABANDONED;
    zcl_mutex_unlock(&g_mc.lock);

    struct mesh_obs_slot slot = {0};
    memcpy(slot.onion, g_mc.slots[i].onion, sizeof(slot.onion));
    slot.fetched_unix = platform_time_wall_unix();
    slot.deadline_us = MESH_OBS_FETCH_US;
    int64_t finished = ready ? p->finished : now;
    slot.elapsed_us = finished >= started ? finished - started : -1;
    if (slot.elapsed_us < 0)
        mc_set_outcome(&slot, MESH_OBS_NOT_PROBED, "clock_unavailable");
    else if (slot.elapsed_us >= slot.deadline_us)
        mc_set_outcome(&slot, MESH_OBS_DEADLINE, "");
    else if (ready)
        mc_read_response(&slot, p);
    else
        mc_set_outcome(&slot, MESH_OBS_NOT_PROBED, "collection_stopped");

    zcl_mutex_lock(&g_mc.lock);
    g_mc.slots[i] = slot;
    if (ready)
        p->state = MC_IDLE;
    zcl_mutex_unlock(&g_mc.lock);
    return true;
}

static int mc_start_round(bool active[MESH_OBS_SLOTS_MAX], int count,
                          int64_t started, int64_t *last, mc_dispatch_fn dispatch)
{
    int pending = 0;
    for (int i = 0; i < count && !atomic_load(&g_mc.stop_requested); i++) {
        int64_t now = mc_round_now(last);
        if (now < started || now - started >= MESH_OBS_FETCH_US)
            break;
        int64_t remaining = MESH_OBS_FETCH_US - (now - started);
        int timeout = (int)((remaining + 999999) / 1000000);
        active[i] = mc_begin(i, started, dispatch, timeout);
        pending += active[i];
    }
    return pending;
}

static enum mc_round_outcome mc_round(mc_dispatch_fn dispatch)
{
    mc_seed_from_self();
    zcl_mutex_lock(&g_mc.lock);
    int count = g_mc.slot_count;
    zcl_mutex_unlock(&g_mc.lock);
    if (count == 0)
        return MC_ROUND_NO_TARGETS;   // raw-return-ok:no-observed-onion-peer

    int64_t started = platform_time_monotonic_us();
    if (started <= 0) {
        LOG_WARN("mesh_observation", "collection skipped: monotonic clock unavailable");
        return MC_ROUND_UNFILED;
    }

    bool active[MESH_OBS_SLOTS_MAX] = {0};
    int64_t last = started;
    int pending = mc_start_round(active, count, started, &last, dispatch);
    if (pending == 0)
        return MC_ROUND_UNFILED;
    while (pending > 0) {
        for (int i = 0; i < count; i++) {
            if (active[i] && mc_finish(i, started, mc_round_now(&last))) {
                active[i] = false;
                pending--;
            }
        }
        if (pending > 0) {
            int64_t now = mc_round_now(&last);
            if (now >= started && now - started < MESH_OBS_FETCH_US) {
                int64_t left_ms = (MESH_OBS_FETCH_US - (now - started) + 999) / 1000;
                platform_sleep_ms(left_ms < 20 ? (int)left_ms : 20);
            }
        }
    }
    return MC_ROUND_FILED;
}

#ifdef ZCL_TESTING
void mesh_observation_collect_round_for_test(mc_dispatch_fn dispatch);
void mesh_observation_collect_reset_for_test(void);

void mesh_observation_collect_round_for_test(mc_dispatch_fn dispatch)
{
    mc_ensure_lock();
    (void)mc_round(dispatch);
}

/* The fixture completes all outstanding callbacks before resetting. */
void mesh_observation_collect_reset_for_test(void)
{
    zcl_mutex_lock(&g_mc.lock);
    g_mc.slot_count = 0;
    memset(g_mc.slots, 0, sizeof(g_mc.slots));
    memset(g_mc.probes, 0, sizeof(g_mc.probes));
    zcl_mutex_unlock(&g_mc.lock);
}
#endif

int mesh_observation_collect_snapshot(struct mesh_obs_slot *out, size_t max)
{
    if (!out || max == 0)
        return 0;
    mc_ensure_lock();
    zcl_mutex_lock(&g_mc.lock);
    int n = (size_t)g_mc.slot_count < max ? g_mc.slot_count : (int)max;
    memcpy(out, g_mc.slots, (size_t)n * sizeof(*out));
    zcl_mutex_unlock(&g_mc.lock);
    return n;
}

/* A liveness tick only. It says "the thread is alive", which is a different
 * claim from "the thread achieved something", and the two must never share
 * one call — that conflation is what lets 13000 fruitless runs read
 * healthy. Progress is reported by mc_report_round() and nowhere else. */
static void mc_heartbeat(void)
{
    supervisor_child_id id =
        (supervisor_child_id)atomic_load(&g_mc.supervisor_id);
    if (id == SUPERVISOR_INVALID_ID)
        return;
    supervisor_tick(id);
}

/* Translate one round's outcome into the progress vocabulary.
 *
 *   FILED       → progress. Confirmed, refused and deadline-expired are all
 *                 filed outcomes: a named refusal IS the work.
 *   NO_TARGETS  → idle, and this is the ONLY idle path. It is positively
 *                 established: this node has observed no onion peer to ask,
 *                 so there is legitimately nothing to fetch.
 *   UNFILED     → neither. A target was chosen and no slot took it, which
 *                 is the wedged shape the detector exists to surface.
 */
static void mc_report_round(enum mc_round_outcome o)
{
    supervisor_child_id id =
        (supervisor_child_id)atomic_load(&g_mc.supervisor_id);
    if (id == SUPERVISOR_INVALID_ID)
        return;
    switch (o) {
    case MC_ROUND_FILED:
        supervisor_progress(id,
                            (int64_t)atomic_fetch_add(&g_mc.rounds_filed, 1)
                                + 1);
        break;
    case MC_ROUND_NO_TARGETS:
        supervisor_progress_idle(id);
        break;
    case MC_ROUND_UNFILED:
        break;
    }
}

/* The stall callback WARNS and returns. It does not restart the collector,
 * it does not feed the systemd watchdog, and it does not grade any peer: a
 * fetch that outlives its budget is that peer's document arriving late, not
 * this worker being wedged. The deadline below is sized so an entire
 * MESH_OBS_FETCH_DEADLINE_SECS fetch plus a full sleep round fits inside it
 * several times over, precisely so a slow box never trips it. */
static void mc_on_stall(struct liveness_contract *c)
{
    (void)c;
    LOG_WARN("mesh_observation",
             "Network observation collection has not reported progress recently (ticks=%lld). Check the node logs if this continues.",
             (long long)atomic_load(&g_mc.loop_ticks));
}

static void *mc_thread_fn(void *arg)
{
    (void)arg;
    while (!atomic_load(&g_mc.stop_requested)) {
        atomic_fetch_add(&g_mc.loop_ticks, 1);
        mc_heartbeat();
        enum mc_round_outcome outcome = mc_round(mc_dispatch);
        mc_heartbeat();
        mc_report_round(outcome);
        for (int slept = 0;
             slept < MESH_OBS_COLLECT_ROUND_SECS * 5 &&
             !atomic_load(&g_mc.stop_requested);
             slept++) {
            platform_sleep_ms(200);
            if ((slept % 25) == 0)
                mc_heartbeat();
        }
    }
    return NULL;
}

struct zcl_result mesh_observation_collect_register(void)
{
    if (g_mc.started)
        return ZCL_OK;
    mc_ensure_lock();
    atomic_store(&g_mc.stop_requested, false);
    atomic_store(&g_mc.loop_ticks, 0);
    atomic_store(&g_mc.rounds_filed, 0);
    atomic_store(&g_mc.supervisor_id, SUPERVISOR_INVALID_ID);
    g_mc.thread_running = true;
    int rc = thread_registry_spawn("zcl_mesh_obs_collect", mc_thread_fn, NULL,
                                   &g_mc.thread);
    if (rc != 0) {
        g_mc.thread_running = false;
        return ZCL_ERR(-4,
                       "mesh_observation: Could not start network observation collection (%d). Check available system resources before trying again.", rc);
    }

    if (supervisor_start()) {
        liveness_contract_init(&g_mc_contract, "net.mesh_obs_collect");
        atomic_store(&g_mc_contract.period_secs, 0); /* self-heartbeats */
        atomic_store(&g_mc_contract.deadline_secs,
                     MESH_OBS_COLLECT_DEADLINE_SEC);
        g_mc_contract.on_stall = mc_on_stall;
        supervisor_domains_init();
        supervisor_child_id id =
            supervisor_register_in_domain(g_net_sup, &g_mc_contract);
        if (id == SUPERVISOR_INVALID_ID) {
            LOG_WARN("mesh_observation",
                     "Network observation collection is running without progress monitoring: collector supervisor registration declined. Check the node logs for details.");
        } else {
            atomic_store(&g_mc.supervisor_id, (int)id);
            /* ARMED. A node with no observed onion peer reports idle and
             * stays quiet legitimately; every other frozen-marker state is
             * a real wedge. The window fits several whole rounds — one
             * fetch budget plus a full sleep — so a slow box is never
             * called stuck for being slow, and none of this timing reaches
             * a published observation. */
            supervisor_set_progress_max_quiet(id, MESH_OBS_COLLECT_QUIET_US);
        }
    } else {
        LOG_WARN("mesh_observation", "Network observation collection is running without progress monitoring: supervisor_start declined (collector). Check the node logs for details.");
    }

    g_mc.started = true;
    return ZCL_OK;
}

void mesh_observation_collect_unregister(void)
{
    if (!g_mc.started)
        return;
    atomic_store(&g_mc.stop_requested, true);
    atomic_store(&g_mc_contract.deadline_secs, 0); /* silence on shutdown */
    if (g_mc.thread_running) {
        pthread_join(g_mc.thread, NULL);
        g_mc.thread_running = false;
    }
    g_mc.started = false;
}
