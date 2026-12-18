/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znm_internal.h"

#include <math.h>
#include <string.h>

static bool unit(double x)
{
    return isfinite(x) && x >= 0.0 && x <= 1.0;
}

static bool kind_valid(znm_kind kind)
{
    switch (kind) {
    case ZNM_WITNESSED_EVENT:
    case ZNM_CONVERSATION:
    case ZNM_FAVOR:
    case ZNM_OFFENSE:
    case ZNM_TRADE:
    case ZNM_LOCATION_FACT:
    case ZNM_RUMOR:
    case ZNM_CORE_FACT:
        return true;
    }
    return false;
}

bool znm_episode_valid_(const znm_episode *e)
{
    if (!e) return false;
    return isfinite(e->timestamp_s) && isfinite(e->last_access_s) &&
           isfinite(e->valence) && e->valence >= -1.0 && e->valence <= 1.0 &&
           unit(e->salience) && isfinite(e->half_life_s) && e->half_life_s > 0.0 &&
           unit(e->confidence) && kind_valid(e->kind);
}

static bool ids_unique(const znm_store *s)
{
    for (size_t i = 0; i < s->count; ++i)
        for (size_t j = i + 1; j < s->count; ++j)
            if (s->episodes[i].episode_id == s->episodes[j].episode_id)
                return false;
    return true;
}

bool znm_store_valid_(const znm_store *s)
{
    if (!s || !s->episodes) return false;
    if (!s->capacity || s->capacity > UINT32_MAX || s->count > s->capacity ||
        s->capacity > SIZE_MAX / sizeof(*s->episodes)) return false;
    for (size_t i = 0; i < s->count; ++i) {
        if (!znm_episode_valid_(&s->episodes[i])) return false;
        if (s->episodes[i].kind == ZNM_RUMOR && s->episodes[i].pinned_core)
            return false;
    }
    return ids_unique(s);
}

bool znm_overlap_(const void *a, size_t an, const void *b, size_t bn)
{
    if (!an || !bn) return false;
    uintptr_t ap = (uintptr_t)a, bp = (uintptr_t)b;
    if (an > UINTPTR_MAX - ap || bn > UINTPTR_MAX - bp) return true;
    return ap < bp + bn && bp < ap + an;
}

znm_status znm_store_init(znm_store *s, znm_episode *episodes, size_t capacity)
{
    if (!s || !episodes || !capacity) return ZNM_INVALID_ARG;
    if (capacity > UINT32_MAX || capacity > SIZE_MAX / sizeof(*episodes))
        return ZNM_CAPACITY;
    if (znm_overlap_(s, sizeof(*s), episodes, capacity * sizeof(*episodes)))
        return ZNM_ALIAS;
    memset(episodes, 0, capacity * sizeof(*episodes));
    memset(s, 0, sizeof(*s));
    s->episodes = episodes;
    s->capacity = capacity;
    return ZNM_OK;
}

static size_t find_id(const znm_store *s, uint64_t id)
{
    for (size_t i = 0; i < s->count; ++i)
        if (s->episodes[i].episode_id == id) return i;
    return s->count;
}

static double strength(const znm_episode *e, double now_s)
{
    double elapsed = now_s > e->last_access_s ? now_s - e->last_access_s : 0.0;
    double factor = 1.0 + (double)e->rehearsals;
    return e->salience * exp2(-elapsed / e->half_life_s / factor);
}

znm_status znm_decay_eval(const znm_episode *e, double now_s, double *out)
{
    if (!e || !out) return ZNM_INVALID_ARG;
    if (!znm_episode_valid_(e) || !isfinite(now_s)) return ZNM_OUT_OF_RANGE;
    if (znm_overlap_(e, sizeof(*e), out, sizeof(*out))) return ZNM_ALIAS;
    *out = strength(e, now_s);
    return ZNM_OK;
}

static void reinforce(znm_episode *e, double now_s)
{
    if (now_s > e->last_access_s) e->last_access_s = now_s;
    if (e->rehearsals < UINT32_MAX) ++e->rehearsals;
    e->salience += (1.0 - e->salience) * 0.25;
}

znm_status znm_rehearse(znm_store *s, uint64_t id, double now_s)
{
    if (!s) return ZNM_INVALID_ARG;
    if (!znm_store_valid_(s) || !isfinite(now_s)) return ZNM_OUT_OF_RANGE;
    size_t i = find_id(s, id);
    if (i == s->count) return ZNM_NOT_FOUND;
    reinforce(&s->episodes[i], now_s);
    return ZNM_OK;
}

static void increment(uint64_t *counter)
{
    if (*counter < UINT64_MAX) ++*counter;
}

static bool eviction_slot(const znm_store *s, const znm_episode *incoming,
                          size_t *out)
{
    size_t best = s->capacity;
    double weakest = 0.0;
    for (size_t i = 0; i < s->count; ++i) {
        const znm_episode *e = &s->episodes[i];
        if (e->pinned_core) continue;
        double current = strength(e, incoming->last_access_s);
        if (best == s->capacity || current < weakest ||
            (current == weakest && e->episode_id > s->episodes[best].episode_id)) {
            best = i;
            weakest = current;
        }
    }
    if (best == s->capacity || strength(incoming, incoming->last_access_s) <= weakest)
        return false;
    *out = best;
    return true;
}

znm_status znm_record(znm_store *s, const znm_episode *episode)
{
    if (!s || !episode) return ZNM_INVALID_ARG;
    if (episode->kind == ZNM_RUMOR && episode->pinned_core) return ZNM_INVALID_ARG;
    if (!znm_store_valid_(s) || !znm_episode_valid_(episode)) return ZNM_OUT_OF_RANGE;
    size_t bytes = s->capacity * sizeof(*s->episodes);
    if (znm_overlap_(s, sizeof(*s), episode, sizeof(*episode)) ||
        znm_overlap_(episode, sizeof(*episode), s->episodes, bytes)) return ZNM_ALIAS;
    znm_episode item = *episode;
    if (item.kind == ZNM_RUMOR && item.confidence > ZNM_RUMOR_CONFIDENCE_MAX)
        item.confidence = ZNM_RUMOR_CONFIDENCE_MAX;
    if (find_id(s, item.episode_id) != s->count) return ZNM_DUPLICATE;
    size_t slot = s->count;
    if (s->count == s->capacity && !eviction_slot(s, &item, &slot)) {
        increment(&s->dropped_low_salience);
        return ZNM_DROPPED_LOW_SALIENCE;
    }
    if (s->count == s->capacity) increment(&s->evicted);
    else ++s->count;
    s->episodes[slot] = item;
    increment(&s->recorded);
    return ZNM_OK;
}

znm_status znm_share_rumor(znm_store *s, const znm_episode *source)
{
    if (!s || !source) return ZNM_INVALID_ARG;
    if (!znm_store_valid_(s) || !znm_episode_valid_(source)) return ZNM_OUT_OF_RANGE;
    size_t bytes = s->capacity * sizeof(*s->episodes);
    if (znm_overlap_(s, sizeof(*s), source, sizeof(*source)) ||
        znm_overlap_(source, sizeof(*source), s->episodes, bytes)) return ZNM_ALIAS;
    znm_episode item = *source;
    item.kind = ZNM_RUMOR;
    item.pinned_core = false;
    item.confidence *= 0.5;
    item.valence *= 0.5;
    size_t i = find_id(s, item.episode_id);
    if (i == s->count) return znm_record(s, &item);
    if (s->episodes[i].kind != ZNM_RUMOR) return ZNM_DUPLICATE;
    znm_episode updated = s->episodes[i];
    reinforce(&updated, item.last_access_s);
    updated.confidence = fmax(updated.confidence, item.confidence);
    if (fabs(item.valence) > fabs(updated.valence)) updated.valence = item.valence;
    s->episodes[i] = updated;
    increment(&s->rumors_reinforced);
    return ZNM_OK;
}

static bool matches(const znm_episode *e, uint64_t subject, uint64_t location,
                    uint32_t mask)
{
    return (!subject || e->subject_id == subject) &&
           (!location || e->location_id == location) &&
           (!mask || ((uint32_t)e->kind & mask));
}

static bool selected(const znm_episode *out, size_t count, uint64_t id)
{
    for (size_t i = 0; i < count; ++i)
        if (out[i].episode_id == id) return true;
    return false;
}

static bool better(double score, uint64_t id, double best_score, uint64_t best_id)
{
    return score > best_score || (score == best_score && id < best_id);
}

static bool select_next(const znm_store *s, double now_s, uint64_t subject,
                        uint64_t location, uint32_t mask, znm_episode *out,
                        size_t used)
{
    size_t best = s->capacity;
    double best_score = 0.0;
    for (size_t i = 0; i < s->count; ++i) {
        const znm_episode *e = &s->episodes[i];
        if (!matches(e, subject, location, mask) || selected(out, used, e->episode_id))
            continue;
        double score = strength(e, now_s) * e->confidence;
        if (best == s->capacity || better(score, e->episode_id, best_score,
                                         s->episodes[best].episode_id)) {
            best = i;
            best_score = score;
        }
    }
    if (best == s->capacity) return false;
    out[used] = s->episodes[best];
    return true;
}

static bool query_alias(const znm_store *s, const znm_episode *out, size_t capacity,
                        const size_t *out_count)
{
    size_t out_bytes = capacity * sizeof(*out);
    size_t bank_bytes = s->capacity * sizeof(*s->episodes);
    return znm_overlap_(out, out_bytes, s, sizeof(*s)) ||
           znm_overlap_(out, out_bytes, s->episodes, bank_bytes) ||
           znm_overlap_(out_count, sizeof(*out_count), out, out_bytes) ||
           znm_overlap_(out_count, sizeof(*out_count), s, sizeof(*s)) ||
           znm_overlap_(out_count, sizeof(*out_count), s->episodes, bank_bytes);
}

znm_status znm_query(const znm_store *s, double now_s, uint64_t subject,
                     uint64_t location, uint32_t mask, znm_episode *out,
                     size_t capacity, size_t *out_count)
{
    if (!s || !out || !out_count) return ZNM_INVALID_ARG;
    if (!capacity || capacity > SIZE_MAX / sizeof(*out)) return ZNM_CAPACITY;
    if (!znm_store_valid_(s) || !isfinite(now_s) || (mask & ~ZNM_KIND_ALL))
        return ZNM_OUT_OF_RANGE;
    if (query_alias(s, out, capacity, out_count)) return ZNM_ALIAS;
    size_t used = 0;
    while (used < capacity && select_next(s, now_s, subject, location, mask, out, used))
        ++used;
    *out_count = used;
    return ZNM_OK;
}

znm_status znm_subject_sentiment(const znm_store *s, uint64_t subject,
                                 double now_s, double *out)
{
    if (!s || !out) return ZNM_INVALID_ARG;
    if (!znm_store_valid_(s) || !isfinite(now_s)) return ZNM_OUT_OF_RANGE;
    size_t bytes = s->capacity * sizeof(*s->episodes);
    if (znm_overlap_(out, sizeof(*out), s, sizeof(*s)) ||
        znm_overlap_(out, sizeof(*out), s->episodes, bytes)) return ZNM_ALIAS;
    double sentiment = 0.0;
    for (size_t i = 0; i < s->count; ++i) {
        const znm_episode *e = &s->episodes[i];
        if (e->subject_id != subject) continue;
        sentiment += e->valence * strength(e, now_s) * e->confidence;
    }
    *out = fmax(-1.0, fmin(1.0, sentiment));
    return ZNM_OK;
}

znm_status znm_consolidate(znm_store *s, double now_s, double floor)
{
    if (!s) return ZNM_INVALID_ARG;
    if (!znm_store_valid_(s) || !isfinite(now_s) || !unit(floor))
        return ZNM_OUT_OF_RANGE;
    size_t kept = 0;
    for (size_t i = 0; i < s->count; ++i) {
        znm_episode e = s->episodes[i];
        if (e.pinned_core || strength(&e, now_s) >= floor)
            s->episodes[kept++] = e;
    }
    uint64_t removed = (uint64_t)(s->count - kept);
    while (s->count > kept) memset(&s->episodes[--s->count], 0, sizeof(*s->episodes));
    if (UINT64_MAX - s->consolidated < removed) s->consolidated = UINT64_MAX;
    else s->consolidated += removed;
    return ZNM_OK;
}
