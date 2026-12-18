/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: choose a disjoint, area-balanced set of volunteer jobs. */
#include "command/native_dev_contrib_feeder_priv.h"

#include <string.h>

static_assert(FEED_CARDS_MAX == 64, "feeder card cap matches harvest and CLI");
static_assert(sizeof(struct feed_mem) < 1024u * 1024u, "feeder scratch");

size_t zcl_dev_contrib_feeder_scratch_size(void)
{
    return sizeof(struct feed_mem);
}

static bool feed_release(struct feed_mem *m, bool ok)
{
    json_free(&m->doc);
    return ok;
}

static bool feed_norm(const char *s, char *dst, size_t cap, size_t *n)
{
    size_t len;
    if (!s || !s[0] || !dst || cap < 2) return false;
    len = strlen(s);
    if (len >= cap) return false;
    memcpy(dst, s, len + 1);
    if (dst[len - 1] == '/') {
        len--;
        dst[len] = '\0';
    }
    if (len == 0) return false;
    *n = len;
    return true;
}

static bool feed_overlap(const char *a, const char *b)
{
    char ba[ZCL_CONTRIB_PATH_MAX + 1];
    char bb[ZCL_CONTRIB_PATH_MAX + 1];
    size_t na = 0;
    size_t nb = 0;
    size_t n;
    if (!feed_norm(a, ba, sizeof ba, &na) || !feed_norm(b, bb, sizeof bb, &nb))
        return false;
    if (na == nb && memcmp(ba, bb, na) == 0) return true;
    n = na < nb ? na : nb;
    if (memcmp(ba, bb, n) != 0) return false;
    if (na == nb) return false;
    return (na < nb ? bb[n] : ba[n]) == '/';
}

static bool feed_author_ok(const struct feed_mem *m, const char *author)
{
    int i;
    if (m->npins == 0) return true;
    for (i = 0; i < m->npins; i++)
        if (strcmp(m->pins[i], author) == 0) return true;
    return false;
}

static bool feed_landed(const struct feed_mem *m, const char *id)
{
    int i;
    if (!id || !id[0]) return false;
    for (i = 0; i < m->nposts; i++) {
        const struct feed_post *p = &m->posts[i];
        if (strcmp(p->kind, "result") != 0) continue;
        if (strcmp(p->status, "landed") != 0) continue;
        if (!feed_author_ok(m, p->author)) continue;
        if (strcmp(p->card_id, id) == 0) return true;
    }
    return false;
}

static bool feed_post_open(const struct feed_post *p, const struct feed_mem *m,
                           int64_t now)
{
    if (strcmp(p->kind, "need") != 0) return false;
    if (p->expires_at <= now) return false;
    if (feed_landed(m, p->card_id)) return false;
    if (!feed_author_ok(m, p->author)) return false;
    return true;
}

static bool feed_open_id(const struct feed_mem *m, const char *id, int64_t now)
{
    int i;
    for (i = 0; i < m->nposts; i++) {
        if (!feed_post_open(&m->posts[i], m, now)) continue;
        if (strcmp(m->posts[i].card_id, id) == 0) return true;
    }
    return false;
}

static void feed_tally(struct feed_mem *m, struct zcl_dev_contrib_feeder_out *out)
{
    int i;
    for (i = 0; i < m->ncards; i++) {
        struct feed_card *c = &m->cards[i];
        if (c->klass == FEED_RESTRICTED) {
            out->rejected_restricted++;
            continue;
        }
        if (c->klass == FEED_INVALID) {
            out->rejected_invalid++;
            continue;
        }
        if (c->klass != FEED_POOL && c->klass != FEED_FILTER) continue;
        if (feed_landed(m, c->card_id)) {
            c->klass = FEED_LANDED;
            out->skipped_landed++;
            continue;
        }
        if (feed_open_id(m, c->card_id, out->now)) {
            c->klass = FEED_OPEN;
            out->skipped_already_open++;
            continue;
        }
    }
    for (i = 0; i < m->nposts; i++)
        if (feed_post_open(&m->posts[i], m, out->now)) out->currently_open++;
}

static int feed_card_area(const struct feed_mem *m, const char *id)
{
    int i;
    for (i = 0; i < m->ncards; i++) {
        if (!m->cards[i].job.card_id[0]) continue;
        if (strcmp(m->cards[i].job.card_id, id) == 0)
            return (int)m->cards[i].job.area;
    }
    return -1;
}

static void feed_note_area(struct feed_mem *m, int area)
{
    if (area >= 0 && area < ZCL_CONTRIB_AREA_COUNT) m->areas[area]++;
}

static void feed_seed_areas(struct feed_mem *m, int64_t now)
{
    int i;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) m->areas[i] = 0;
    for (i = 0; i < m->nposts; i++) {
        int area;
        if (!feed_post_open(&m->posts[i], m, now)) continue;
        area = m->posts[i].area;
        if (area < 0) area = feed_card_area(m, m->posts[i].card_id);
        feed_note_area(m, area);
    }
}

static bool feed_better(const struct feed_mem *m, int ia, int ib)
{
    const struct feed_card *a = &m->cards[ia];
    const struct feed_card *b = &m->cards[ib];
    int aa = m->areas[a->job.area];
    int ba = m->areas[b->job.area];
    if (a->priority != b->priority) return a->priority < b->priority;
    if (aa != ba) return aa < ba;
    if (a->job.difficulty != b->job.difficulty)
        return a->job.difficulty < b->job.difficulty;
    return strcmp(a->job.card_id, b->job.card_id) < 0;
}

static int feed_area_cap(int target_open)
{
    if (target_open < 8) return target_open;
    return target_open / 3;
}

static int feed_pick(const struct feed_mem *m, int area_cap)
{
    int i;
    int best = -1;
    int fallback = -1;
    for (i = 0; i < m->ncards; i++) {
        if (m->cards[i].klass != FEED_POOL) continue;
        if (fallback < 0 || feed_better(m, i, fallback)) fallback = i;
        if (m->areas[m->cards[i].job.area] >= area_cap) continue;
        if (best < 0 || feed_better(m, i, best)) best = i;
    }
    return best >= 0 ? best : fallback;
}

static bool feed_hit_posts(const struct feed_mem *m, const char *path, int64_t now)
{
    int i, j;
    for (i = 0; i < m->nposts; i++) {
        if (!feed_post_open(&m->posts[i], m, now)) continue;
        for (j = 0; j < m->posts[i].npaths; j++)
            if (feed_overlap(path, m->posts[i].paths[j])) return true;
    }
    return false;
}

static bool feed_hit_jobs(const struct zcl_dev_contrib_feeder_out *out, const char *path)
{
    int i, j;
    for (i = 0; i < out->emitted_count; i++) {
        for (j = 0; j < (int)out->jobs[i].owned_path_count; j++)
            if (feed_overlap(path, out->jobs[i].owned_paths[j])) return true;
    }
    return false;
}

static bool feed_card_conflict(const struct feed_mem *m, const struct feed_card *c,
                               const struct zcl_dev_contrib_feeder_out *out)
{
    size_t i;
    for (i = 0; i < c->job.owned_path_count; i++) {
        if (feed_hit_posts(m, c->job.owned_paths[i], out->now)) return true;
        if (feed_hit_jobs(out, c->job.owned_paths[i])) return true;
    }
    return false;
}

static void feed_select(struct feed_mem *m, struct zcl_dev_contrib_feeder_out *out)
{
    int need = out->target_open - out->currently_open;
    int guard = m->ncards + 1;
    int area_cap = feed_area_cap(out->target_open);
    if (need <= 0) return;
    feed_seed_areas(m, out->now);
    while (out->emitted_count < need && guard > 0) {
        int pick = feed_pick(m, area_cap);
        guard--;
        if (pick < 0) return;
        if (feed_card_conflict(m, &m->cards[pick], out)) {
            m->cards[pick].klass = FEED_CONFLICT;
            out->skipped_path_conflict++;
            continue;
        }
        if (out->emitted_count >= ZCL_DEV_CONTRIB_FEEDER_JOBS_MAX) return;
        out->jobs[out->emitted_count] = m->cards[pick].job;
        out->emitted_count++;
        m->cards[pick].klass = FEED_EMITTED;
        feed_note_area(m, (int)m->cards[pick].job.area);
    }
}

static bool feed_json_fail(struct json_value *dst, struct json_value *arr)
{
    json_free(arr);
    json_free(dst);
    json_init(dst);
    return false;
}

static bool feed_json_nums(struct json_value *dst,
                           const struct zcl_dev_contrib_feeder_out *out)
{
    if (!json_push_kv_int(dst, "now", out->now)) return false;
    if (!json_push_kv_int(dst, "target_open", out->target_open)) return false;
    if (!json_push_kv_int(dst, "currently_open", out->currently_open)) return false;
    if (!json_push_kv_int(dst, "emitted_count", out->emitted_count)) return false;
    if (!json_push_kv_int(dst, "skipped_landed", out->skipped_landed)) return false;
    if (!json_push_kv_int(dst, "skipped_already_open", out->skipped_already_open))
        return false;
    if (!json_push_kv_int(dst, "skipped_path_conflict", out->skipped_path_conflict))
        return false;
    if (!json_push_kv_int(dst, "rejected_restricted", out->rejected_restricted))
        return false;
    return json_push_kv_int(dst, "rejected_invalid", out->rejected_invalid);
}

static bool feed_json_jobs(struct json_value *arr,
                           const struct zcl_dev_contrib_feeder_out *out)
{
    int i;
    for (i = 0; i < out->emitted_count; i++) {
        struct json_value one;
        json_init(&one);
        if (!zcl_contrib_job_to_json(&out->jobs[i], &one) || !json_push_back(arr, &one)) {
            json_free(&one);
            return false;
        }
        json_free(&one);
    }
    return true;
}

bool zcl_dev_contrib_feeder_to_json(const struct zcl_dev_contrib_feeder_out *out,
                                    struct json_value *dst)
{
    struct json_value arr;
    if (!out || !out->ok || !dst) return false;
    json_init(&arr);
    json_set_object(dst);
    json_set_array(&arr);
    if (!json_push_kv_str(dst, "schema", "zcl.contrib_feeder.v1"))
        return feed_json_fail(dst, &arr);
    if (!json_push_kv_str(dst, "base_commit", out->base_commit))
        return feed_json_fail(dst, &arr);
    if (!feed_json_nums(dst, out)) return feed_json_fail(dst, &arr);
    if (!feed_json_jobs(&arr, out)) return feed_json_fail(dst, &arr);
    if (!json_push_kv(dst, "jobs", &arr)) return feed_json_fail(dst, &arr);
    json_free(&arr);
    return true;
}

bool zcl_dev_contrib_feeder_run(const struct zcl_dev_contrib_feeder_in *req,
                                struct zcl_dev_contrib_feeder_out *out,
                                void *scratch, size_t scratch_len)
{
    struct feed_mem *m;
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!req || !scratch || scratch_len < sizeof(struct feed_mem))
        return feed_fail(out, "no_memory");
    m = scratch;
    memset(m, 0, sizeof *m);
    json_init(&m->doc);
    if (!zcl_dev_contrib_feeder_load(m, req, out)) return feed_release(m, false);
    feed_tally(m, out);
    feed_select(m, out);
    out->ok = true;
    return feed_release(m, true);
}
