/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The two dumpstate subsystems of the mesh observation surface:
 *
 *   mesh_observation — THIS node's own record, rendered through the SAME
 *                      emitter the onion mount uses, so the operator view
 *                      and the served document can never disagree.
 *   mesh_compose     — what THIS reader DERIVES from the records it
 *                      collected, recomputed against our own chain.
 *
 * Neither emits a `_health` rollup, and that is deliberate. The rollup's
 * own shape reports all_ok over zero reporting dumpers; feeding a surface
 * built to refuse vacuous passes into a rollup that grants them would undo
 * the point. The tri-state (unverified / agreeing / disagreeing /
 * split_view) with its coverage counts IS the report.
 */

#include "controllers/observation_site_controller.h"

#include "services/mesh_observation.h"
#include "services/sync_monitor.h"
#include "json/json.h"
#include "chain/chain.h"
#include "core/arith_uint256.h"
#include "core/uint256.h"
#include "platform/time_compat.h"
#include "util/sync.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <pthread.h>
#include <string.h>

static bool finish_dump(struct json_value *out, struct json_value *doc, bool ok)
{
    if (ok) {
        json_free(out);
        *out = *doc;
    } else {
        json_free(doc);
    }
    return ok;
}

bool mesh_observation_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    if (!out)
        return false;
    struct json_value doc = {0};
    json_set_object(&doc);
    struct mesh_observation rec;
    if (!mesh_observation_snapshot(&rec)) {
        /* R4: no sample is UNVERIFIED, and it says so in the same
         * vocabulary a reader uses. It is NOT an empty healthy record. */
        bool ok = json_push_kv_str(&doc, "schema", MESH_OBS_SCHEMA) &&
            json_push_kv_bool(&doc, "sampled", false) &&
            json_push_kv_str(&doc, "unavailable_reason", "no_sample_yet");
        return finish_dump(out, &doc, ok);
    }
    bool ok = mesh_observation_emit_json(&rec, &doc) &&
        json_push_kv_bool(&doc, "sampled", true);
    return finish_dump(out, &doc, ok);
}

/* ── the reader's own chain, for RECOMPUTATION ──────────────────────── */

static bool reader_hash_at(void *ctx, int64_t height,
                           char outh[MESH_OBS_HEXHASH])
{
    (void)ctx;
    outh[0] = '\0';
    if (height < 0)
        return false;
    struct main_state *ms = sync_monitor_main_state();
    if (!ms)
        return false;
    struct block_index *bi = active_chain_at(&ms->chain_active, (int)height);
    if (!bi || !bi->phashBlock)
        return false;
    uint256_get_hex(bi->phashBlock, outh);
    return true;
}

/* The slot array is ~85 KB. It lives here as one fixed static guarded by a
 * leaf mutex rather than on a caller's stack, and nothing about it grows. */
static struct mesh_obs_slot g_slots[MESH_OBS_SLOTS_MAX + 1];
static pthread_mutex_t g_slots_lock = PTHREAD_MUTEX_INITIALIZER;

/* Render slot coverage in the supplied order for callers without a clock. */
void mesh_observation_push_slot_coverage_json(struct json_value *out,
                                              const struct mesh_obs_slot *slots,
                                              size_t n)
{
    if (!out)
        return;
    struct json_value arr = {0};
    json_set_array(&arr);
    bool ok = true;
    for (size_t i = 0; slots && i < n && ok; i++)
        ok = mesh_observation_append_slot_json(&arr, &slots[i],
              mesh_observation_freshness(&slots[i], 0, 0));
    if (ok && !json_push_kv(out, "records", &arr)) {
        json_free(&arr);
        return;
    }
    json_free(&arr);
}

static bool push_coverage(struct json_value *doc, const struct mesh_conclusion *c)
{
    struct json_value cov = {0};
    json_set_object(&cov);
    bool ok = json_push_kv_int(&cov, "records_offered", c->records_offered) &&
        json_push_kv_int(&cov, "records_parsed", c->records_parsed) &&
        json_push_kv_int(&cov, "records_fresh", c->records_fresh) &&
        json_push_kv_int(&cov, "records_stale", c->records_stale) &&
        json_push_kv_int(&cov, "records_future_skew", c->records_future_skew) &&
        json_push_kv_int(&cov, "records_unknown_time", c->records_unknown_time) &&
        json_push_kv_int(&cov, "records_silent", c->records_silent) &&
        json_push_kv_int(&cov, "records_not_probed", c->records_not_probed) &&
        json_push_kv_int(&cov, "records_malformed", c->records_malformed) &&
        json_push_kv(doc, "coverage", &cov);
    json_free(&cov);
    return ok;
}

static bool push_agreement(struct json_value *doc, const struct mesh_conclusion *c)
{
    struct json_value ag = {0};
    json_set_object(&ag);
    bool ok = json_push_kv_int(&ag, "agree_at_anchor", c->agree_at_anchor) &&
        json_push_kv_int(&ag, "disagree_at_anchor", c->disagree_at_anchor) &&
        json_push_kv_int(&ag, "no_common_height", c->no_common_height) &&
        json_push_kv_int(&ag, "checked_height", c->checked_height) &&
        json_push_kv_str(&ag, "reader_hash_at_checked", c->reader_hash_at_checked) &&
        json_push_kv(doc, "agreement", &ag);
    json_free(&ag);
    return ok;
}

static bool push_adjacency(struct json_value *doc, const struct mesh_conclusion *c)
{
    struct json_value adj = {0};
    json_set_object(&adj);
    bool ok = json_push_kv_int(&adj, "edges_asserted", c->edges_asserted) &&
        json_push_kv_int(&adj, "edges_reciprocated", c->edges_reciprocated) &&
        json_push_kv_int(&adj, "edges_one_sided", c->edges_one_sided) &&
        json_push_kv_int(&adj, "edges_contradicted", c->edges_contradicted) &&
        json_push_kv(doc, "adjacency", &adj);
    json_free(&adj);
    return ok;
}

static bool push_conclusion(struct json_value *doc, const struct mesh_conclusion *c,
                            int64_t reader_tip_height)
{
    return push_coverage(doc, c) &&
        json_push_kv_int(doc, "distinct_identities", c->distinct_identities) &&
        json_push_kv_int(doc, "min_independent_required", c->min_independent_required) &&
        json_push_kv_str(doc, "min_independent_meaning",
                         "coverage_threshold_not_an_anti_sybil_bar") &&
        push_agreement(doc, c) &&
        push_adjacency(doc, c) &&
        json_push_kv_str(doc, "max_chainwork_hex", c->max_chainwork_hex) &&
        json_push_kv_bool(doc, "reader_holds_max_chainwork", c->reader_holds_max_chainwork) &&
        json_push_kv_int(doc, "reader_tip_height", reader_tip_height) &&
        json_push_kv_str(doc, "state", mesh_state_name(c->state)) &&
        json_push_kv_str(doc, "basis", c->basis);
}

bool mesh_observation_compose_dump_state_json(struct json_value *out,
                                              const char *key)
{
    (void)key;
    if (!out)
        return false;
    struct mesh_reader_chain reader = {0};
    reader.hash_at = reader_hash_at;
    reader.tip_height = -1;
    struct main_state *ms = sync_monitor_main_state();
    if (ms) {
        struct block_index *tip = active_chain_cached_tip(&ms->chain_active);
        if (tip) {
            reader.tip_height = (int64_t)tip->nHeight;
            arith_uint256_get_hex(&tip->nChainWork, reader.tip_chainwork_hex);
        }
    }

    struct mesh_compose_budget budget;
    mesh_compose_budget_defaults(&budget);
    struct mesh_conclusion c;
    struct json_value doc = {0};

    pthread_mutex_lock(&g_slots_lock);
    memset(g_slots, 0, sizeof(g_slots));
    int n = 0;
    /* Slot 0 is OUR OWN record. It carries no privilege whatsoever — the
     * fold is a commutative tally over slots and the height walk is over
     * heights, so removing it or reordering it changes nothing but
     * coverage. It is here because a reader's own observation is one
     * observation, not because it is the reference. */
    if (mesh_observation_snapshot(&g_slots[0].rec)) {
        memcpy(g_slots[0].onion, g_slots[0].rec.self.onion,
               sizeof(g_slots[0].onion));
        g_slots[0].fetch = MESH_OBS_CONFIRMED;
        g_slots[0].parsed = true;
        g_slots[0].fetched_unix = g_slots[0].rec.self.sampled_unix;
        n = 1;
    }
    size_t room = (size_t)(MESH_OBS_SLOTS_MAX + 1 - n);
    n += mesh_observation_collect_snapshot(&g_slots[n], room);

    int64_t now = platform_time_wall_unix();
    mesh_observation_compose(g_slots, (size_t)n, &reader, &budget, now, &c);
    bool ok = mesh_observation_compose_compute_json(g_slots, (size_t)n,
                                                   budget.freshness_secs, now, &doc);
    pthread_mutex_unlock(&g_slots_lock);

    ok = ok && push_conclusion(&doc, &c, reader.tip_height);
    return finish_dump(out, &doc, ok);
}
