// one-result-type-ok:json-dump-bool — E2 (one way out): the sole remaining
// Dump-state export: quorum_oracle_dump_state_json.
// introspection dumper. The dump convention (CLAUDE.md "Adding state
// introspection") mandates a bool return (false = couldn't populate), not
// struct zcl_result; every other fallible surface in this file already
// returns zcl_result.

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Quorum oracle — see services/quorum_oracle_service.h for the contract.
 *
 * Today three sources are wired:
 *   - QO_SRC_LOCAL:     active_chain_at(height) → blockhash
 *   - QO_SRC_ZCLASSICD: zclassicd_oracle_probe(height)
 *   - QO_SRC_PEER:      recent z23 peer header votes
 *
 * Peers contribute at most one source result to the outer quorum. */

#include "platform/time_compat.h"
#include "services/quorum_oracle_service.h"
#include "services/oracle_policy.h"
#include "services/zclassicd_oracle_service.h"

#include "base/hex.h"
#include "chain/chain.h"
#include "core/uint256.h"
#include "controllers/wallet_helpers.h"
#include "json/json.h"
#include "util/log_macros.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

#define QO_DEFAULT_MIN_AGREE 2
#define QO_PEER_VOTE_TTL_US INT64_C(1800000000)

struct qo_peer_vote {
    struct qo_peer_vote_view view;
    int64_t monotonic_us;
};

struct qo_time {
    int64_t wall_unix;
    int64_t monotonic_us;
};

static struct qo_time qo_now(void)
{
    return (struct qo_time){
        .wall_unix = platform_time_wall_unix(),
        .monotonic_us = platform_time_monotonic_us(),
    };
}

static struct {
    pthread_mutex_t lock;
    bool   initialized;
    int    min_agree;

    _Atomic int64_t total_probes;
    _Atomic int64_t total_matches;
    _Atomic int64_t total_splits;
    _Atomic int64_t total_no_data;
    _Atomic int     last_height;
    _Atomic int64_t last_probe_unix;
    _Atomic int     last_verdict;
    _Atomic int     last_agreeing_sources;
    char last_winning_hash[65];
    char last_split_a[65];
    char last_split_b[65];

    struct qo_peer_vote peer_votes[QO_PEER_VOTE_VIEW_MAX];
    size_t peer_vote_cursor;
} g_qo = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
};

static const char *qo_source_name(enum quorum_oracle_source s)
{
    switch (s) {
    case QO_SRC_LOCAL:     return "local";
    case QO_SRC_ZCLASSICD: return "zclassicd";
    case QO_SRC_PEER:      return "zclassic23_peer";
    default:               return "unknown";
    }
}

static const char *qo_verdict_name(enum quorum_oracle_verdict v)
{
    switch (v) {
    case QO_VERDICT_NO_DATA:      return "no_data";
    case QO_VERDICT_QUORUM_MATCH: return "quorum_match";
    case QO_VERDICT_QUORUM_SPLIT: return "quorum_split";
    default:                      return "unknown";
    }
}

static bool qo_normalize_hash(const char *hex, char out[65])
{
    uint8_t digest[32];
    if (!hex)
        return false;
    size_t len = 0;
    while (len < 64 && hex[len] != '\0')
        len++;
    if (len != 64 || hex[len] != '\0' ||
        !zcl_hex_decode(hex, digest, sizeof(digest)))
        return false;
    zcl_hex_encode(digest, sizeof(digest), out);
    return true;
}

static bool qo_peer_vote_live(const struct qo_peer_vote *vote, struct qo_time now)
{
    return vote->view.peer_id != 0 && vote->view.unix_time <= now.wall_unix &&
           vote->monotonic_us <= now.monotonic_us &&
           now.monotonic_us - vote->monotonic_us <= QO_PEER_VOTE_TTL_US;
}

static size_t qo_peer_slot(uint32_t peer_id)
{
    for (size_t i = 0; i < QO_PEER_VOTE_VIEW_MAX; i++) {
        /* The identity is a single 32-bit word, compared in full. */
        if (g_qo.peer_votes[i].view.peer_id == peer_id)
            return i;
    }
    return QO_PEER_VOTE_VIEW_MAX;
}

static void qo_init_locked(const struct quorum_oracle_config *cfg)
{
    if (g_qo.initialized)
        return;
    g_qo.min_agree = cfg ? cfg->min_agree : QO_DEFAULT_MIN_AGREE;
    g_qo.initialized = true;
}

void quorum_oracle_record_peer_header_vote(uint32_t peer_id,
                                           int height,
                                           const char hash_hex[65])
{
    struct qo_peer_vote vote = {.view = {.peer_id = peer_id, .height = height}};
    if (peer_id == 0 || height < 0 || !qo_normalize_hash(hash_hex, vote.view.hash_hex))
        return;

    pthread_mutex_lock(&g_qo.lock);
    struct qo_time now = qo_now();
    if (now.wall_unix <= 0 || now.monotonic_us < 0) {
        pthread_mutex_unlock(&g_qo.lock);
        return;
    }
    vote.view.unix_time = now.wall_unix;
    vote.monotonic_us = now.monotonic_us;
    qo_init_locked(NULL);
    size_t slot = qo_peer_slot(peer_id);
    /* One slot is the latest accepted-header evidence for one peer. The old
     * per-(peer,height) ring let one chatty peer or a bounded historical
     * repair occupy every slot and evict unrelated peers long before the
     * advertised TTL. A lower page proves history availability, not a lower
     * current tip, and must neither downgrade nor refresh the live vote. */
    if (slot != QO_PEER_VOTE_VIEW_MAX &&
        height < g_qo.peer_votes[slot].view.height) {
        pthread_mutex_unlock(&g_qo.lock);
        return;
    }
    if (slot == QO_PEER_VOTE_VIEW_MAX)
        slot = g_qo.peer_vote_cursor++ % QO_PEER_VOTE_VIEW_MAX;
    g_qo.peer_votes[slot] = vote;
    pthread_mutex_unlock(&g_qo.lock);
}

void quorum_oracle_init(const struct quorum_oracle_config *cfg)
{
    pthread_mutex_lock(&g_qo.lock);
    qo_init_locked(cfg);
    pthread_mutex_unlock(&g_qo.lock);
}

static void qo_probe_local(int height,
                            struct quorum_oracle_source_result *out)
{
    struct main_state *ms = wallet_rpc_main_state();
    if (!ms) return;
    struct block_index *bi = active_chain_at(&ms->chain_active, height);
    if (!bi || !bi->phashBlock) return;
    uint256_get_hex(bi->phashBlock, out->hash_hex);
    out->present = true;
}

static void qo_probe_zclassicd(int height,
                                struct quorum_oracle_source_result *out)
{
    struct zclassicd_oracle_probe_result r;
    if (!zclassicd_oracle_probe(height, &r).ok) return;
    out->present = true;
    out->error = r.error || !qo_normalize_hash(r.their_hash, out->hash_hex);
}

struct qo_agreement {
    const char *hash;
    const char *tied_hash;
    int count;
};

static struct qo_agreement qo_find_agreement(const char *const hashes[], size_t n)
{
    struct qo_agreement best = {0};
    for (size_t i = 0; i < n; i++) {
        if (!hashes[i])
            continue;
        /* The first occurrence sees the whole group. Later occurrences
         * of that digest have smaller suffix counts and cannot tie it. */
        int count = 1;
        for (size_t j = i + 1; j < n; j++) {
            if (hashes[j] && strcmp(hashes[i], hashes[j]) == 0)
                count++;
        }
        if (count > best.count)
            best = (struct qo_agreement){.hash = hashes[i], .count = count};
        else if (count == best.count)
            best.tied_hash = hashes[i];
    }
    return best;
}

static void qo_probe_peer(int height, const char *local_hash,
                          struct quorum_oracle_source_result *out,
                          char tied_hash[65])
{
    const char *hashes[QO_PEER_VOTE_VIEW_MAX] = {0};
    pthread_mutex_lock(&g_qo.lock);
    struct qo_time now = qo_now();
    for (size_t i = 0; i < QO_PEER_VOTE_VIEW_MAX; i++) {
        const struct qo_peer_vote *vote = &g_qo.peer_votes[i];
        if (vote->view.height == height && qo_peer_vote_live(vote, now))
            hashes[i] = vote->view.hash_hex;
    }
    struct qo_agreement best = qo_find_agreement(hashes, QO_PEER_VOTE_VIEW_MAX);
    if (best.hash) {
        /* Rolling anchor counts present hashes. Expose a dissenting hash
         * on a tie so its evidence count includes the peer source. */
        if (best.tied_hash && strcmp(best.hash, local_hash) == 0) {
            const char *local = best.hash;
            best.hash = best.tied_hash;
            best.tied_hash = local;
        }
        if (best.tied_hash)
            memcpy(tied_hash, best.tied_hash, sizeof(out->hash_hex));
        memcpy(out->hash_hex, best.hash, sizeof(out->hash_hex));
        out->peer_count = best.count;
        out->present = true;
    }
    pthread_mutex_unlock(&g_qo.lock);
}

static void qo_find_first_disagreement(const char *const hashes[QO_SRC_NUM],
                                       const char **a, const char **b)
{
    for (size_t i = 0; i < QO_SRC_NUM; i++) {
        if (!hashes[i])
            continue;
        if (!*a) {
            *a = hashes[i];
        } else if (strcmp(*a, hashes[i]) != 0) {
            *b = hashes[i];
            return;
        }
    }
}

static void qo_publish_probe(const struct quorum_oracle_result *out,
                             const char *a, const char *b)
{
    pthread_mutex_lock(&g_qo.lock);
    atomic_fetch_add(&g_qo.total_probes, 1);
    atomic_store(&g_qo.last_height, out->height);
    atomic_store(&g_qo.last_probe_unix, platform_time_wall_unix());
    atomic_store(&g_qo.last_verdict, out->verdict);
    atomic_store(&g_qo.last_agreeing_sources, out->agreeing_sources);
    switch (out->verdict) {
    case QO_VERDICT_NO_DATA:
        atomic_fetch_add(&g_qo.total_no_data, 1);
        break;
    case QO_VERDICT_QUORUM_MATCH:
        atomic_fetch_add(&g_qo.total_matches, 1);
        memcpy(g_qo.last_winning_hash, out->winning_hash_hex,
               sizeof(g_qo.last_winning_hash));
        g_qo.last_split_a[0] = '\0';
        g_qo.last_split_b[0] = '\0';
        break;
    case QO_VERDICT_QUORUM_SPLIT:
        atomic_fetch_add(&g_qo.total_splits, 1);
        if (a && b) {
            memcpy(g_qo.last_split_a, a, sizeof(g_qo.last_split_a));
            memcpy(g_qo.last_split_b, b, sizeof(g_qo.last_split_b));
            g_qo.last_winning_hash[0] = '\0';
        }
        break;
    }
    pthread_mutex_unlock(&g_qo.lock);
}

struct zcl_result quorum_oracle_probe(int height, struct quorum_oracle_result *out)
{
    if (!out)
        return ZCL_ERR(-1, "quorum_oracle_probe: NULL out");
    memset(out, 0, sizeof(*out));
    out->height = height;
    if (height < 0)
        return ZCL_ERR(-2, "quorum_oracle_probe: negative height %d", height);

    pthread_mutex_lock(&g_qo.lock);
    qo_init_locked(NULL);
    int min_agree = g_qo.min_agree;
    pthread_mutex_unlock(&g_qo.lock);
    if (min_agree < 1 || min_agree > QO_SRC_NUM)
        return ZCL_ERR(-3, "quorum_oracle_probe: min_agree %d outside 1..%d",
                       min_agree, QO_SRC_NUM);

    qo_probe_local(height, &out->by_source[QO_SRC_LOCAL]);
    qo_probe_zclassicd(height, &out->by_source[QO_SRC_ZCLASSICD]);
    char tied_peer_hash[65] = {0};
    const struct quorum_oracle_source_result *local = &out->by_source[QO_SRC_LOCAL];
    struct quorum_oracle_source_result *peer = &out->by_source[QO_SRC_PEER];
    qo_probe_peer(height, local->hash_hex, peer, tied_peer_hash);

    const char *hashes[QO_SRC_NUM] = {0};
    for (size_t i = 0; i < QO_SRC_PEER; i++) {
        const struct quorum_oracle_source_result *source = &out->by_source[i];
        if (source->present && !source->error)
            hashes[i] = source->hash_hex;
    }
    if (!tied_peer_hash[0] && peer->present)
        hashes[QO_SRC_PEER] = peer->hash_hex;
    struct qo_agreement best = qo_find_agreement(hashes, QO_SRC_NUM);
    const char *a = NULL;
    const char *b = NULL;
    out->agreeing_sources = best.count;
    if (tied_peer_hash[0]) {
        out->verdict = QO_VERDICT_QUORUM_SPLIT;
        a = peer->hash_hex;
        b = tied_peer_hash;
    } else if (best.count == 0) {
        out->verdict = QO_VERDICT_NO_DATA;
    } else if (!best.tied_hash && best.count >= min_agree) {
        memcpy(out->winning_hash_hex, best.hash, sizeof(out->winning_hash_hex));
        out->verdict = QO_VERDICT_QUORUM_MATCH;
    } else {
        out->verdict = QO_VERDICT_QUORUM_SPLIT;
        qo_find_first_disagreement(hashes, &a, &b);
    }
    qo_publish_probe(out, a, b);
    if (b) {
        oracle_policy_record_disagreement(height, a, b);
        LOG_INFO("quorum_oracle", "[quorum_oracle] split at h=%d: %s vs %s", height, a, b);
    }
    return ZCL_OK;
}

static bool qo_dump_probe_state(struct json_value *out)
{
    enum quorum_oracle_verdict verdict = atomic_load(&g_qo.last_verdict);
    if (!json_push_kv_int(out, "min_agree", g_qo.min_agree) ||
        !json_push_kv_int(out, "total_probes", atomic_load(&g_qo.total_probes)) ||
        !json_push_kv_int(out, "total_matches", atomic_load(&g_qo.total_matches)) ||
        !json_push_kv_int(out, "total_splits", atomic_load(&g_qo.total_splits)) ||
        !json_push_kv_int(out, "total_no_data", atomic_load(&g_qo.total_no_data)) ||
        !json_push_kv_int(out, "last_height", atomic_load(&g_qo.last_height)) ||
        !json_push_kv_int(out, "last_probe_unix", atomic_load(&g_qo.last_probe_unix)) ||
        !json_push_kv_str(out, "last_verdict", qo_verdict_name(verdict)) ||
        !json_push_kv_int(out, "last_agreeing_sources", atomic_load(&g_qo.last_agreeing_sources)))
        return false;

    if (g_qo.last_winning_hash[0])
        return json_push_kv_str(out, "last_winning_hash", g_qo.last_winning_hash);
    if (!g_qo.last_split_a[0])
        return true;

    struct json_value split = {0};
    json_set_object(&split);
    bool ok = json_push_kv_str(&split, "hash_a", g_qo.last_split_a) &&
              json_push_kv_str(&split, "hash_b", g_qo.last_split_b) &&
              json_push_kv(out, "last_split", &split);
    json_free(&split);
    return ok;
}

static bool qo_dump_peer_vote(struct json_value *votes,
                              const struct qo_peer_vote_view *vote, int64_t age_seconds)
{
    struct json_value item = {0};
    json_set_object(&item);
    bool ok = json_push_kv_int(&item, "source_id", vote->peer_id) &&
              json_push_kv_str(&item, "source_class", qo_source_name(QO_SRC_PEER)) &&
              json_push_kv_int(&item, "height", vote->height) &&
              json_push_kv_str(&item, "hash", vote->hash_hex) &&
              json_push_kv_int(&item, "ttl_age_seconds", age_seconds) &&
              json_push_back(votes, &item);
    json_free(&item);
    return ok;
}

static bool qo_dump_peer_votes(struct json_value *out)
{
    struct qo_time now = qo_now();
    struct json_value votes = {0};
    json_set_array(&votes);
    bool ok = true;
    for (size_t i = 0; i < QO_PEER_VOTE_VIEW_MAX && ok; i++) {
        const struct qo_peer_vote *vote = &g_qo.peer_votes[i];
        if (qo_peer_vote_live(vote, now))
            ok = qo_dump_peer_vote(&votes, &vote->view,
                                   (now.monotonic_us - vote->monotonic_us) / 1000000);
    }
    ok = ok && json_push_kv_int(out, "live_peer_votes", (int64_t)json_size(&votes)) &&
         json_push_kv(out, "peer_votes", &votes);
    json_free(&votes);
    return ok;
}

static bool qo_dump_sources(struct json_value *out)
{
    struct json_value sources = {0};
    json_set_array(&sources);
    bool ok = true;
    for (int i = 0; i < QO_SRC_NUM && ok; i++) {
        struct json_value src = {0};
        json_set_object(&src);
        ok = json_push_kv_int(&src, "id", i) &&
             json_push_kv_str(&src, "source_class", qo_source_name((enum quorum_oracle_source)i)) &&
             json_push_kv_str(&src, "status", "wired") &&
             json_push_back(&sources, &src);
        json_free(&src);
    }
    ok = ok && json_push_kv(out, "sources", &sources) &&
         json_push_kv_str(out, "source_local", "wired") &&
         json_push_kv_str(out, "source_zclassicd", "wired") &&
         json_push_kv_str(out, "source_peer", "wired");
    json_free(&sources);
    return ok;
}

bool quorum_oracle_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    if (!out) return false;
    json_set_object(out);
    pthread_mutex_lock(&g_qo.lock);
    bool ok = qo_dump_probe_state(out) && qo_dump_peer_votes(out);
    pthread_mutex_unlock(&g_qo.lock);
    if (ok && qo_dump_sources(out))
        return true;

    json_set_null(out);
    return false;
}

#ifdef ZCL_TESTING
void quorum_oracle_config_reset_for_test(void)
{
    pthread_mutex_lock(&g_qo.lock);
    g_qo.initialized = false;
    g_qo.min_agree = 0;
    pthread_mutex_unlock(&g_qo.lock);
}

void quorum_oracle_peer_votes_reset_for_test(void)
{
    pthread_mutex_lock(&g_qo.lock);
    memset(g_qo.peer_votes, 0, sizeof(g_qo.peer_votes));
    g_qo.peer_vote_cursor = 0;
    pthread_mutex_unlock(&g_qo.lock);
}
#endif

/* ── Read-only peer-vote copy-out (see the header) ────────────────────────
 *
 * Pure copy-out under g_qo.lock, a documented leaf. It reads the vote
 * register and nothing else: no tally, no verdict, no counter, no policy
 * call. An observation surface may republish these rows as peer CLAIMS,
 * labelled as claims; it may not treat them as agreement. */
int quorum_oracle_peer_votes_snapshot(struct qo_peer_vote_view *out,
                                      size_t max)
{
    if (!out || max == 0)
        return 0;
    int n = 0;
    pthread_mutex_lock(&g_qo.lock);
    struct qo_time now = qo_now();
    for (size_t i = 0; i < QO_PEER_VOTE_VIEW_MAX && (size_t)n < max; i++) {
        if (!qo_peer_vote_live(&g_qo.peer_votes[i], now))
            continue;
        out[n++] = g_qo.peer_votes[i].view;
    }
    pthread_mutex_unlock(&g_qo.lock);
    return n;
}
