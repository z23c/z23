/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed scan of an offline board or a live list envelope. */
#include "native_contrib_next_priv.h"

#include <string.h>

enum { CN_CLAIMS_MAX = 32, CN_CAND_MAX = 64 };

struct cn_bag {
    struct zcl_contrib_job *jobs;
    const struct cn_post **posts;
    size_t n;
    size_t cap;
};

static bool cn_one_post(const struct json_value *obj, struct cn_post *out)
{
    const struct json_value *created, *body;
    const char *id, *kind, *author, *ref;
    if (!obj || obj->type != JSON_OBJ) return false;
    id = NULL;
    kind = NULL;
    author = NULL;
    if (!cn_req(json_get(obj, "id"), &id)) return false;
    if (!cn_req(json_get(obj, "kind"), &kind)) return false;
    if (!cn_req(json_get(obj, "author_pubkey"), &author)) return false;
    created = json_get(obj, "created_at");
    body = json_get(obj, "body");
    if (!created || created->type != JSON_INT) return false;
    if (!body || body->type != JSON_OBJ) return false;
    if (!cn_kind(kind) || !cn_ref_of(obj, &ref)) return false;
    out->id = id;
    out->kind = kind;
    out->author = author;
    out->ref = ref;
    out->created = created->val.i;
    out->body = body;
    return true;
}

static bool cn_offline_posts(const struct json_value *doc, struct cn_post *out,
                             size_t cap, size_t *n_out, int64_t *now)
{
    const struct json_value *now_v, *posts;
    size_t i, count;
    if (!doc || doc->type != JSON_OBJ) return false;
    now_v = json_get(doc, "now");
    posts = json_get(doc, "posts");
    if (!now_v || now_v->type != JSON_INT || now_v->val.i <= 0) return false;
    if (!posts || posts->type != JSON_ARR) return false;
    count = posts->num_children;
    if (count > cap) return false;
    for (i = 0; i < count; i++)
        if (!cn_one_post(json_at(posts, i), &out[i])) return false;
    *n_out = count;
    *now = now_v->val.i;
    return true;
}

static bool cn_posts_ready(const struct json_value *doc, struct cn_post *out,
                           size_t *n_out, int64_t *now,
                           const struct json_value *bodies)
{
    if (!doc || doc->type != JSON_OBJ || !out || !n_out || !now) return false;
    return bodies && bodies->type == JSON_ARR;
}

bool zcl_contrib_next_posts(const struct json_value *doc, struct cn_post *out,
                            size_t cap, size_t *n_out, int64_t *now,
                            struct json_value *text_bodies)
{
    if (!cn_posts_ready(doc, out, n_out, now, text_bodies)) return false;
    if (zcl_contrib_next_is_live(doc))
        return zcl_contrib_next_live_posts(doc, out, cap, n_out, now,
                                            text_bodies);
    return cn_offline_posts(doc, out, cap, n_out, now);
}

static bool cn_pinned(const struct zcl_contrib_worker_policy *policy,
                      const char *author)
{
    size_t i;
    if (!cn_hex64(author)) return false;
    for (i = 0; i < policy->pinned_count; i++)
        if (strcmp(policy->pinned_maintainers[i], author) == 0) return true;
    return false;
}

static bool cn_need_ok(const struct cn_post *post)
{
    if (!cn_hex64(post->id)) return false;
    return post->created > 0;
}

static bool cn_landed(const struct zcl_contrib_worker_policy *policy,
                      const struct cn_post *posts, size_t n, const char *need)
{
    size_t i;
    for (i = 0; i < n; i++) {
        struct zcl_contrib_verdict verdict;
        char err[32];
        if (strcmp(posts[i].kind, "result") != 0) continue;
        if (!posts[i].ref[0] || strcmp(posts[i].ref, need) != 0) continue;
        if (!cn_pinned(policy, posts[i].author)) continue;
        if (!zcl_contrib_verdict_parse(posts[i].body, &verdict, err, sizeof err))
            continue;
        if (verdict.status == ZCL_CONTRIB_STATUS_LANDED) return true;
    }
    return false;
}

static int cn_need_open(const struct zcl_contrib_worker_policy *policy,
                        const struct cn_post *posts, size_t n,
                        const struct cn_post *post,
                        const struct zcl_contrib_job *job, int64_t now)
{
    char reason[64];
    if (job->expires_at <= now) return 0;
    if (cn_landed(policy, posts, n, post->id)) return 0;
    if (!zcl_contrib_policy_matches_job(policy, post->author, job, reason,
                                        sizeof reason))
        return -1;
    return 1;
}

static bool cn_claim_one(const struct cn_post *post, const char *need,
                         struct zcl_contrib_claim_candidate *out)
{
    struct zcl_contrib_claim claim;
    char err[32];
    if (strcmp(post->kind, "claim") != 0) return false;
    if (post->ref[0] && strcmp(post->ref, need) != 0) return false;
    if (!cn_hex64(post->author)) return false;
    if (!zcl_contrib_claim_parse(post->body, &claim, err, sizeof err))
        return false;
    if (strcmp(claim.need_post_id, need) != 0) return false;
    memset(out, 0, sizeof *out);
    out->claim = claim;
    memcpy(out->claimant_pubkey_hex, post->author, 65);
    out->claim_created_at = post->created;
    out->active_leases_for_key = 0;
    out->max_leases_for_key = 4;
    return true;
}

static bool cn_claims(const struct cn_post *posts, size_t n, const char *need,
                      struct zcl_contrib_claim_candidate *out, size_t *count)
{
    size_t i, got = 0;
    for (i = 0; i < n; i++) {
        struct zcl_contrib_claim_candidate tmp;
        if (!cn_claim_one(&posts[i], need, &tmp)) continue;
        if (got >= CN_CLAIMS_MAX) return false;
        out[got++] = tmp;
    }
    *count = got;
    return true;
}

static bool cn_held_by_other(const struct zcl_contrib_job *job, const char *need,
                             int64_t created, int64_t now,
                             const struct zcl_contrib_claim_candidate *cs,
                             size_t count, const char *claimant)
{
    int winner = zcl_contrib_select_winner(job, need, created, now, cs, count);
    if (winner < 0) return false;
    if (claimant[0] && strcmp(cs[winner].claimant_pubkey_hex, claimant) == 0)
        return false;
    return true;
}

static int cn_lease(struct zcl_command_reply *reply, const struct cn_post *posts,
                    size_t n, const struct cn_post *post,
                    const struct zcl_contrib_job *job, int64_t now,
                    const char *claimant)
{
    struct zcl_contrib_claim_candidate *cands;
    size_t count = 0;
    cands = zcl_reply_alloc(reply, CN_CLAIMS_MAX * sizeof *cands,
                            "contrib.next.claims");
    if (!cands) return -1;
    if (!cn_claims(posts, n, post->id, cands, &count)) return 0;
    if (cn_held_by_other(job, post->id, post->created, now, cands, count,
                         claimant))
        return 0;
    return 1;
}

static bool cn_reserved_us(const struct zcl_contrib_job *job, const char *claimant)
{
    if (!claimant[0] || !job->reserved_for[0]) return false;
    return strcmp(job->reserved_for, claimant) == 0;
}

static bool cn_better(const struct cn_pick *cur, bool reserved,
                      const struct zcl_contrib_job *job, int64_t created)
{
    if (!cur->set) return true;
    if (reserved != cur->reserved_us) return reserved;
    if (job->difficulty != cur->job.difficulty)
        return job->difficulty < cur->job.difficulty;
    if (job->est_tokens != cur->job.est_tokens)
        return job->est_tokens < cur->job.est_tokens;
    return created < cur->created_at;
}

static void cn_keep(struct cn_pick *pick, const struct cn_post *post,
                    const struct zcl_contrib_job *job, bool reserved)
{
    pick->set = true;
    pick->reserved_us = reserved;
    pick->created_at = post->created;
    memcpy(pick->need_id, post->id, 65);
    pick->job = *job;
}

static int cn_push(struct cn_bag *bag, const struct cn_post *post,
                   const struct zcl_contrib_job *job)
{
    if (!bag || bag->n >= bag->cap) return -1;
    bag->jobs[bag->n] = *job;
    bag->posts[bag->n] = post;
    bag->n++;
    return 0;
}

static int cn_consider(struct zcl_command_reply *reply,
                       const struct zcl_contrib_worker_policy *policy,
                       const struct cn_post *posts, size_t n,
                       const struct cn_post *post, int64_t now,
                       const char *claimant, struct cn_counts *counts,
                       struct cn_bag *bag)
{
    struct zcl_contrib_job job;
    char err[64];
    int open, lease;
    memset(&job, 0, sizeof job);
    if (strcmp(post->kind, "need") != 0) return 0;
    counts->scanned++;
    if (!cn_need_ok(post)) {
        counts->policy++;
        return 0;
    }
    if (!cn_pinned(policy, post->author)) {
        counts->unpinned++;
        return 0;
    }
    if (!zcl_contrib_job_parse(post->body, &job, err, sizeof err)) {
        counts->policy++;
        return 0;
    }
    open = cn_need_open(policy, posts, n, post, &job, now);
    if (open < 0) {
        counts->policy++;
        return 0;
    }
    if (open == 0) {
        counts->completed++;
        return 0;
    }
    lease = cn_lease(reply, posts, n, post, &job, now, claimant);
    if (lease < 0) return -1;
    if (lease == 0) {
        counts->claimed++;
        return 0;
    }
    /* Policy refusals stay in counts->policy. Denied areas, difficulty,
     * forbidden paths and foreign reservations stay in the bag so the
     * router can count them in choice.drops. */
    return cn_push(bag, post, &job);
}

static bool cn_router_keeps(const struct zcl_contrib_worker_policy *policy,
                            const char *who, const struct zcl_contrib_job *job,
                            int64_t now)
{
    struct zcl_contrib_router_choice one;
    memset(&one, 0, sizeof one);
    if (zcl_contrib_router_pick(policy, who, job, 1, NULL, 0, now, &one) != 1)
        return false;
    return one.best_index == 0;
}

static void cn_legacy_area(const struct cn_bag *bag, int area, int64_t now,
                           const char *who,
                           const struct zcl_contrib_worker_policy *policy,
                           struct cn_pick *pick)
{
    size_t i;
    for (i = 0; i < bag->n; i++) {
        bool reserved;
        if ((int)bag->jobs[i].area != area) continue;
        if (!cn_router_keeps(policy, who, &bag->jobs[i], now)) continue;
        reserved = cn_reserved_us(&bag->jobs[i], who);
        if (!cn_better(pick, reserved, &bag->jobs[i], bag->posts[i]->created))
            continue;
        cn_keep(pick, bag->posts[i], &bag->jobs[i], reserved);
    }
}

/* A stored mask of 0 is the zeroed init default. Omitted JSON means S|M|L,
 * so route that file as the full mask. */
static const struct zcl_contrib_worker_policy *
cn_open_diff(const struct zcl_contrib_worker_policy *policy,
             struct zcl_contrib_worker_policy *scratch)
{
    if (policy->allowed_difficulties != 0) return policy;
    memset(scratch, 0, sizeof *scratch);
    *scratch = *policy;
    scratch->allowed_difficulties = ZCL_CONTRIB_DIFF_BITS_ALL;
    return scratch;
}

/* No area_weights: the router still names the area (equal shares, then
 * jitter). Jobs inside that area keep the historical order so an unweighted
 * board does not reshuffle on the claimant. Explicit weights take the
 * router's job, which is what lets anti-herd split one area. */
static void cn_apply(const struct zcl_contrib_worker_policy *policy,
                     const struct cn_bag *bag, int64_t now, const char *who,
                     struct cn_pick *pick)
{
    struct zcl_contrib_worker_policy scratch;
    const struct zcl_contrib_worker_policy *use;
    struct zcl_contrib_router_choice choice;
    int rc;
    int area;
    memset(&scratch, 0, sizeof scratch);
    memset(&choice, 0, sizeof choice);
    use = cn_open_diff(policy, &scratch);
    rc = zcl_contrib_router_pick(use, who, bag->jobs, bag->n, NULL, 0, now,
                                 &choice);
    pick->choice = choice;
    pick->set = false;
    if (rc != 1 || choice.best_index < 0 ||
        (size_t)choice.best_index >= bag->n)
        return;
    area = (int)bag->jobs[choice.best_index].area;
    if (use->area_weight_count == 0) {
        cn_legacy_area(bag, area, now, who, use, pick);
        return;
    }
    cn_keep(pick, bag->posts[choice.best_index],
            &bag->jobs[choice.best_index],
            cn_reserved_us(&bag->jobs[choice.best_index], who));
}

int zcl_contrib_next_scan(struct zcl_command_reply *reply,
                   const struct zcl_contrib_worker_policy *policy,
                   const struct cn_post *posts, size_t n, int64_t now,
                   const char *claimant, struct cn_counts *counts,
                   struct cn_pick *pick)
{
    struct zcl_contrib_job *jobs;
    const struct cn_post *slot[CN_CAND_MAX];
    struct cn_bag bag;
    const char *who;
    size_t i;
    if (!reply || !policy || !counts || !pick) return -1;
    jobs = zcl_reply_alloc(reply, CN_CAND_MAX * sizeof *jobs,
                           "contrib.next.jobs");
    if (!jobs) return -1;
    memset(slot, 0, sizeof slot);
    memset(&bag, 0, sizeof bag);
    bag.jobs = jobs;
    bag.posts = slot;
    bag.cap = CN_CAND_MAX;
    who = claimant ? claimant : "";
    for (i = 0; i < n; i++) {
        int rc = cn_consider(reply, policy, posts, n, &posts[i], now, who,
                             counts, &bag);
        if (rc < 0) return -1;
    }
    cn_apply(policy, &bag, now, who, pick);
    return 0;
}

