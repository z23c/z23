/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Fleet board store: the per-key quota counts. Read-only queries that say
 * which of a key's two ceilings (rolling window, stored rows) a new post
 * would exceed. See models/fleet_board_post.h. The decisions they feed, and
 * every write, are in fleet_board_post.c.
 *
 * ar-validate-skip:read-only-queries — this file never writes a row. */

#include "models/fleet_board_post.h"
#include "models/fleet_board_post_internal.h"

#include "json/json.h"
#include "models/query_builder.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <string.h>

#ifdef ZCL_TESTING
static int64_t s_test_ephemeral_stored_max;

void db_fleet_board_test_set_ephemeral_stored_max(int64_t stored_max)
{
    s_test_ephemeral_stored_max = stored_max > 0 ? stored_max : 0;
}
#endif

static int64_t board_ephemeral_stored_max(void)
{
#ifdef ZCL_TESTING
    if (s_test_ephemeral_stored_max > 0)
        return s_test_ephemeral_stored_max;
#endif
    return FLEET_BOARD_FLEET_EPHEMERAL_STORED_MAX;
}

static bool board_presence_id_zero(const uint8_t id[32])
{
    uint8_t acc = 0;
    for (size_t i = 0; i < 32; ++i)
        acc |= id[i];
    return acc == 0;
}

static bool board_presence_plain_role(const struct fleet_board_post *post,
                                      char role_out[FLEET_BOARD_AGENT_MAX + 1])
{
    if (strncmp(post->text, "presence.v1;", 12) != 0)
        return false;
    const char *p = post->text + 12;
    while ((p = strstr(p, "role=")) != NULL) {
        if (p[-1] == ' ' || p[-1] == ';') {
            p += 5;
            size_t n = 0;
            while (p[n] && p[n] != ';' && p[n] != '\r' && p[n] != '\n' &&
                   n < FLEET_BOARD_AGENT_MAX)
                n++;
            while (n > 0 && p[n - 1] == ' ')
                n--;
            if (n > 0) {
                memcpy(role_out, p, n);
                role_out[n] = '\0';
                return true;
            }
            break;
        }
        p += 5;
    }
    (void)snprintf(role_out, FLEET_BOARD_AGENT_MAX + 1, "%s", post->agent);
    return true;
}

static bool board_presence_json_match(const struct json_value *v,
                                      char role_out[FLEET_BOARD_AGENT_MAX + 1])
{
    const char *kind = json_get_str(json_get(v, "kind"));
    const struct json_value *to_v = json_get(v, "to");
    const char *to = to_v ? json_get_str(to_v) : NULL;
    const char *ref = json_get_str(json_get(v, "ref"));
    const char *body = json_get_str(json_get(v, "body"));
    if (to_v && (!to || strcmp(to, "*") != 0))
        return false;
    if (!kind || strcmp(kind, "note") != 0 ||
        !ref || strncmp(ref, "presence-", 9) != 0 || !ref[9] ||
        !body || strncmp(body, "presence.v1;", 12) != 0)
        return false;
    (void)snprintf(role_out, FLEET_BOARD_AGENT_MAX + 1, "%s", ref + 9);
    return true;
}

static bool board_presence_json_role(const struct fleet_board_post *post,
                                     size_t text_len,
                                     char role_out[FLEET_BOARD_AGENT_MAX + 1])
{
    if ((unsigned char)post->text[0] != 0x7bu ||
        !strstr(post->text, "presence.v1;"))
        return false;
    struct json_value v;
    json_init(&v);
    bool ok = json_read(&v, post->text, text_len) && v.type == JSON_OBJ &&
              board_presence_json_match(&v, role_out);
    json_free(&v);
    return ok;
}

bool fleet_board_post_presence_role(const struct fleet_board_post *post,
                                    char role_out[FLEET_BOARD_AGENT_MAX + 1])
{
    if (role_out)
        role_out[0] = '\0';
    if (!post || post->scope != FLEET_BOARD_SCOPE_FLEET ||
        post->kind != FLEET_BOARD_KIND_NOTE ||
        post->ttl == 0 || post->ttl > FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX ||
        !board_presence_id_zero(post->ref))
        return false;
    size_t tlen = post->text_len ? post->text_len : strlen(post->text);
    if (tlen == 0 || tlen > FLEET_BOARD_WIKI_TEXT_MAX)
        return false;
    char tmp[FLEET_BOARD_AGENT_MAX + 1] = {0};
    char *dst = role_out ? role_out : tmp;
    return board_presence_plain_role(post, dst) ||
           board_presence_json_role(post, tlen, dst);
}

struct board_key_usage {
    int64_t windowed;
    int64_t resident;
    int64_t ephemeral_windowed;
    int64_t ephemeral_resident;
};

static void board_key_add_ephemeral_counts(struct qb *q, int64_t since)
{
    const struct qb_int_pred win_preds[3] = {
        { .column = QB_C_fleet_board_posts_received_at, .op = QB_GT,
          .value = since },
        { .column = QB_C_fleet_board_posts_kind, .op = QB_EQ,
          .value = FLEET_BOARD_KIND_NOTE },
        { .column = QB_C_fleet_board_posts_ttl, .op = QB_LE,
          .value = FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX },
    };
    const struct qb_int_pred res_preds[2] = {
        { .column = QB_C_fleet_board_posts_kind, .op = QB_EQ,
          .value = FLEET_BOARD_KIND_NOTE },
        { .column = QB_C_fleet_board_posts_ttl, .op = QB_LE,
          .value = FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX },
    };
    qb_select_count_where_ints(q, win_preds, 3);
    qb_select_count_where_ints(q, res_preds, 2);
}

/* One capped count of this key's rows in one scope. `since < 0` drops the
 * time floor. Neither leg filters out expired rows: the window leg counts
 * every arrival because a burst is a burst even if every post in it expires
 * in a minute, and the resident leg counts every stored row because an
 * expired row this node has not reclaimed yet is still bytes this node is
 * carrying for the key. For short-lived FLEET notes (`ephemeral`), the same
 * single aggregate also returns the downward-only ephemeral window and
 * resident sub-counts. Caller holds the board lock; a query error refuses
 * rather than reporting an empty count. */
static bool board_key_counts(struct node_db *ndb,
                             const uint8_t host_pubkey[32], uint16_t scope,
                             bool wiki, bool ephemeral, int64_t since,
                             struct board_key_usage *usage, bool need_resident)
{
    struct qb q;
    qb_select(&q, QB_T_fleet_board_posts);
    /* With both limits in play the time predicate belongs to just the
     * first count. A WHERE here would hide old rows from the ceiling. */
    if (need_resident && since >= 0)
        qb_select_count_where_int(&q, QB_C_fleet_board_posts_received_at, QB_GT, since);
    else
        qb_select_count_star(&q);
    int nvals = 1;
    if (need_resident) {
        qb_select_count_star(&q);
        nvals = 2;
        if (ephemeral) {
            board_key_add_ephemeral_counts(&q, since);
            nvals = 4;
        }
    }
    qb_where_blob(&q, QB_C_fleet_board_posts_host_pubkey, QB_EQ, host_pubkey,
                 32);
    qb_where_int(&q, QB_C_fleet_board_posts_scope, QB_EQ, scope);
    qb_where_int(&q, QB_C_fleet_board_posts_kind, wiki ? QB_EQ : QB_NE,
                 FLEET_BOARD_KIND_WIKI);
    if (!need_resident && since >= 0)
        qb_where_int(&q, QB_C_fleet_board_posts_received_at, QB_GT, since);
    int64_t vals[4] = {0};
    if (!fleet_board_aggregates_checked_n(ndb, &q, vals, nvals))
        return false; // raw-return-ok:fleet_board_aggregates_checked_n logs the failure
    usage->windowed = vals[0];
    usage->resident = nvals >= 2 ? vals[1] : 0;
    usage->ephemeral_windowed = nvals == 4 ? vals[2] : 0;
    usage->ephemeral_resident = nvals == 4 ? vals[3] : 0;
    return true;
}

bool fleet_board_key_count(struct node_db *ndb,
                           const uint8_t host_pubkey[32], uint16_t scope,
                           bool wiki, int64_t since, int64_t *out)
{
    struct board_key_usage usage = {0};
    if (!out || !board_key_counts(ndb, host_pubkey, scope, wiki, false, since,
                                  &usage, false))
        return false;
    *out = usage.windowed;
    return true;
}

/* This key's stored bundle rows in one scope, expired or not. */
static bool fleet_board_key_bundle_count(struct node_db *ndb,
                                         const uint8_t host_pubkey[32],
                                         uint16_t scope, int64_t *out)
{
    struct qb q;
    qb_select(&q, QB_T_fleet_board_posts);
    qb_select_count_star(&q);
    qb_where_blob(&q, QB_C_fleet_board_posts_host_pubkey, QB_EQ, host_pubkey,
                 32);
    qb_where_int(&q, QB_C_fleet_board_posts_scope, QB_EQ, scope);
    qb_where_int(&q, QB_C_fleet_board_posts_kind, QB_EQ,
                 FLEET_BOARD_KIND_BUNDLE);
    return fleet_board_aggregate_checked(ndb, &q, out);
}

/* Two independent per-key ceilings, a rolling-window rate and a resident
 * stored-row count, counted over the key's rows in the post's own scope.
 * For a PUBLIC post, which carries no role grant at all, this is the only
 * anti-flood check it gets. A FLEET post passes the role gate first and
 * then this too: a grant says the key may write here, not that it may fill
 * the store every other key shares — and a paired peer's pull carries
 * other keys' posts in bulk. `received_at` drives the window, not the
 * post's own signed `created_at` — the signer chooses the latter, this
 * node chooses the former, so a flood cannot buy a fresh window by lying
 * about its clock.
 *
 * The two legs ask different questions on purpose. The window leg asks "is
 * this key bursting?" and counts every arrival inside the window. The
 * resident leg asks "how much of this node's finite, forever-carried store
 * is this key holding?" — which is every row still on disk for that key,
 * expired or not, because an unreclaimed row costs this node exactly what
 * a live one costs it. db_fleet_board_reclaim_expired is what hands those
 * slots back; this ceiling does not depend on it having run, so a node
 * that opts out of boot maintenance is still bounded.
 *
 * A wiki revision is counted against the wiki ceilings over the key's wiki
 * rows alone; every other kind is counted against the burst ceiling and the
 * scope's resident ceiling (FLEET_BOARD_FLEET_QUOTA_STORED_MAX for
 * role-granted FLEET scope, FLEET_BOARD_PUBLIC_QUOTA_STORED_MAX for PUBLIC
 * scope) over the key's non-wiki rows. The wiki stored leg is not decided
 * here: it is decided under the board write lock by fleet_board_wiki_room,
 * because a key at its ceiling may still replace its own superseded
 * revisions. */
enum board_quota fleet_board_bundle_quota(struct node_db *ndb,
                                          const struct fleet_board_post *post)
{
    if (post->kind != FLEET_BOARD_KIND_BUNDLE)
        return BOARD_QUOTA_OK;
    int64_t bundles = 0;
    if (!fleet_board_key_bundle_count(ndb, post->host_pubkey, post->scope,
                                      &bundles)) {
        LOG_WARN("fleet.board", "Cannot check how many bundle posts are "
                 "stored for this author. Please try posting again shortly.");
        return BOARD_QUOTA_ERROR;
    }
    return bundles >= FLEET_BOARD_BUNDLE_QUOTA_STORED_MAX ? BOARD_QUOTA_BUNDLE
                                                          : BOARD_QUOTA_OK;
}

static bool board_post_is_ephemeral_fleet(const struct fleet_board_post *post)
{
    return post->scope == FLEET_BOARD_SCOPE_FLEET &&
           post->kind == FLEET_BOARD_KIND_NOTE &&
           post->ttl <= FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX;
}

enum board_quota fleet_board_key_quota(struct node_db *ndb,
                                        const struct fleet_board_post *post,
                                        int64_t now)
{
    const bool wiki = post->kind == FLEET_BOARD_KIND_WIKI;
    const bool fleet = post->scope == FLEET_BOARD_SCOPE_FLEET;
    const bool ephemeral = board_post_is_ephemeral_fleet(post);
    const int64_t window_max =
        wiki ? fleet_board_wiki_window_max()
             : (fleet ? FLEET_BOARD_FLEET_QUOTA_WINDOW_MAX
                      : FLEET_BOARD_PUBLIC_QUOTA_WINDOW_MAX);
    struct board_key_usage usage = {0};
    int64_t since = now - (int64_t)FLEET_BOARD_PUBLIC_QUOTA_WINDOW_SECONDS;
    if (!board_key_counts(ndb, post->host_pubkey, post->scope, wiki, ephemeral,
                          since, &usage, !wiki)) {
        LOG_WARN("fleet.board", "Cannot check this author's board "
                 "posting activity. Please try posting again shortly.");
        return BOARD_QUOTA_ERROR;
    }
    if (usage.windowed >= window_max)
        return BOARD_QUOTA_WINDOW;
    if (wiki)
        return BOARD_QUOTA_OK;
    const int64_t stored_max =
        fleet ? FLEET_BOARD_FLEET_QUOTA_STORED_MAX
              : FLEET_BOARD_PUBLIC_QUOTA_STORED_MAX;
    const bool presence = ephemeral && fleet_board_post_presence_role(post, NULL);
    if (usage.resident >= stored_max && !presence)
        return BOARD_QUOTA_STORED;
    if (ephemeral &&
        usage.ephemeral_windowed >= FLEET_BOARD_FLEET_EPHEMERAL_WINDOW_MAX)
        return BOARD_QUOTA_EPHEMERAL_WINDOW;
    if (ephemeral &&
        usage.ephemeral_resident >= board_ephemeral_stored_max() && !presence)
        return BOARD_QUOTA_EPHEMERAL_STORED;
    return fleet_board_bundle_quota(ndb, post);
}

static enum fleet_board_result board_presence_quota_fail(
    enum fleet_board_quota_cause cause,
    enum fleet_board_quota_cause *cause_out)
{
    if (cause_out)
        *cause_out = cause;
    return FLEET_BOARD_ERR_QUOTA;
}

enum fleet_board_result fleet_board_presence_room(
    struct node_db *ndb, const struct fleet_board_post *post, int64_t now,
    bool *evict, uint8_t victim[32], enum fleet_board_quota_cause *cause_out)
{
    *evict = false;
    if (!board_post_is_ephemeral_fleet(post))
        return FLEET_BOARD_OK;
    char role[FLEET_BOARD_AGENT_MAX + 1];
    if (!fleet_board_post_presence_role(post, role))
        return FLEET_BOARD_OK;
    struct board_key_usage usage = {0};
    int64_t since = now - (int64_t)FLEET_BOARD_PUBLIC_QUOTA_WINDOW_SECONDS;
    if (!board_key_counts(ndb, post->host_pubkey, FLEET_BOARD_SCOPE_FLEET,
                          false, true, since, &usage, true))
        return FLEET_BOARD_ERR_STORAGE;
    if (usage.windowed >= FLEET_BOARD_FLEET_QUOTA_WINDOW_MAX)
        return board_presence_quota_fail(FLEET_BOARD_QUOTA_WINDOW, cause_out);
    if (usage.ephemeral_windowed >= FLEET_BOARD_FLEET_EPHEMERAL_WINDOW_MAX)
        return board_presence_quota_fail(FLEET_BOARD_QUOTA_EPHEMERAL_WINDOW,
                                         cause_out);
    bool at_stored = usage.resident >= FLEET_BOARD_FLEET_QUOTA_STORED_MAX;
    bool at_ephem = usage.ephemeral_resident >= board_ephemeral_stored_max();
    if (!at_stored && !at_ephem)
        return FLEET_BOARD_OK;
    if (!fleet_board_presence_find_victim(ndb, post, role, now, victim))
        return board_presence_quota_fail(
            at_stored ? FLEET_BOARD_QUOTA_STORED_FLEET
                      : FLEET_BOARD_QUOTA_EPHEMERAL_STORED,
            cause_out);
    *evict = true;
    return FLEET_BOARD_OK;
}

enum fleet_board_quota_cause fleet_board_quota_cause_for(
    enum board_quota q, const struct fleet_board_post *post)
{
    if (!post || post->kind == FLEET_BOARD_KIND_WIKI)
        return FLEET_BOARD_QUOTA_NONE;
    switch (q) {
    case BOARD_QUOTA_WINDOW:
        return FLEET_BOARD_QUOTA_WINDOW;
    case BOARD_QUOTA_STORED:
        return post->scope == FLEET_BOARD_SCOPE_FLEET
                   ? FLEET_BOARD_QUOTA_STORED_FLEET
                   : FLEET_BOARD_QUOTA_STORED_PUBLIC;
    case BOARD_QUOTA_BUNDLE:
        return FLEET_BOARD_QUOTA_STORED_BUNDLE;
    case BOARD_QUOTA_EPHEMERAL_WINDOW:
        return FLEET_BOARD_QUOTA_EPHEMERAL_WINDOW;
    case BOARD_QUOTA_EPHEMERAL_STORED:
        return FLEET_BOARD_QUOTA_EPHEMERAL_STORED;
    default:
        return FLEET_BOARD_QUOTA_NONE;
    }
}

const char *fleet_board_quota_cause_name(enum fleet_board_quota_cause cause)
{
    switch (cause) {
    case FLEET_BOARD_QUOTA_WINDOW:
        return "window";
    case FLEET_BOARD_QUOTA_STORED_PUBLIC:
        return "stored_public";
    case FLEET_BOARD_QUOTA_STORED_FLEET:
        return "stored_fleet";
    case FLEET_BOARD_QUOTA_STORED_BUNDLE:
        return "stored_bundle";
    case FLEET_BOARD_QUOTA_EPHEMERAL_WINDOW:
        return "ephemeral_window";
    case FLEET_BOARD_QUOTA_EPHEMERAL_STORED:
        return "ephemeral_stored";
    case FLEET_BOARD_QUOTA_NONE:
    default:
        return NULL;
    }
}

bool db_fleet_board_has_reclaimable(struct node_db *ndb, int64_t now)
{
    if (!ndb || !ndb->open || !ndb->db)
        return false;
    struct qb q;
    qb_select(&q, QB_T_fleet_board_posts);
    qb_select_count_star(&q);
    qb_where_int(&q, QB_C_fleet_board_posts_expires_at, QB_LE, now);
    qb_where_int(&q, QB_C_fleet_board_posts_kind, QB_NE,
                 FLEET_BOARD_KIND_WIKI);
    qb_where_int(&q, QB_C_fleet_board_posts_received_at, QB_LE,
                 now - (int64_t)FLEET_BOARD_PUBLIC_QUOTA_WINDOW_SECONDS);
    int64_t count = 0;
    return fleet_board_aggregate_checked(ndb, &q, &count) && count > 0;
}
